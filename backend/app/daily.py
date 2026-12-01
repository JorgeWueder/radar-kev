"""Flujo diario sin n8n, para despliegues donde no cabe (Render): mismos pasos y mismas funciones que usa el workflow
(`n8n/workflows/radar_diario.json`), sin el enriquecimiento con IA. Si cambia el workflow, revisar este archivo."""

import logging
import uuid
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.api import internal
from app.services import feeds

log = logging.getLogger(__name__)


def run_daily(db: Session, trigger: str = "cron", force: bool = False) -> dict[str, Any]:
    """Idempotente como el workflow: si hoy ya hubo una ejecución correcta, no hace nada (salvo `force`)."""
    started = internal.start_run(internal.StartIn(trigger=trigger, force=force, n8n_execution_id=None), db)
    if started["skipped"]:
        return {"status": "skipped", "run_id": started["run_id"]}
    run_id = uuid.UUID(started["run_id"])
    step = "descarga de KEV"
    try:
        payload = feeds.fetch_kev()
        step = "ingesta de KEV"
        internal.kev_ingest(payload, run_id, db)
        step = "EPSS"
        cves = internal.inventory_cves(db)["cves"]
        if cves:
            try:
                items = feeds.fetch_epss(cves)
            except Exception:  # noqa: BLE001 (la API de EPSS falló: se usa el CSV diario, como en n8n)
                try:
                    internal.epss_fallback(internal.RunRef(run_id=run_id), db)
                except HTTPException:
                    pass  # ya quedó anotado en la ejecución; se cruza con los últimos datos
            else:
                internal.epss_ingest(internal.EpssIn(run_id=run_id, items=items), db)
        step = "cruce"
        result = internal.run_correlation(internal.RunRef(run_id=run_id), db)
        if result["new_matches"]:
            step = "alertas y tickets"
            internal.alerts_dispatch(internal.DispatchIn(run_id=run_id, matches=result["new_matches"]), db)
        finished = internal.finish_run(run_id, db)
    except Exception as e:  # noqa: BLE001 (cualquier fallo queda registrado en la ejecución)
        log.exception("Falló el flujo diario en %s", step)
        db.rollback()
        internal.fail_run(run_id, internal.FailIn(node=step, message=f"{e.__class__.__name__}: {e}"), db)
        return {"status": "failed", "run_id": str(run_id), "step": step}
    return {"status": finished["status"], "run_id": str(run_id), "new_matches": len(result["new_matches"])}
