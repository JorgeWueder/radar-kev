"""Genera lo que la app de Streamlit lee: modelos del protocolo con embargo (v3), evaluación, explicabilidad y calibración.

No repite la búsqueda de hiperparámetros: toma los elegidos en cada experimento (`articulo/protocolo/resultados/f4/*.json`),
reajusta el modelo final con la misma función (`training.fit_predict`) y comprueba que las métricas de validación y prueba
sean las registradas. Si no coinciden, se detiene.

Se ejecuta dentro del contenedor del backend, desde la raíz del repositorio:

    docker compose run --rm --no-deps -v "${PWD}:/repo" -w /repo -e PYTHONPATH=/repo/backend backend python streamlit_app/build_artifacts.py
"""

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn

from app.ml import algorithms as algs
from app.ml import assess, training
from app.ml import dataset as ds
from app.ml import explain as xp
from app.ml import inference as inf
from app.ml.experiment import sha256
from app.ml.metrics import evaluate

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "articulo" / "protocolo" / "resultados" / "f4"
DATASET = ROOT / "datasets" / "kev90_v3_embargo.csv.gz"
OUT = ROOT / "streamlit_app" / "artifacts"
MODELS = {
    "emb_logreg": "Regresión logística",
    "emb_random_forest": "Random forest",
    "emb_hgb": "Gradient boosting",
    "emb_hgb_con_version": "Gradient boosting · con versión de EPSS",
    "emb_hgb_sin_epss": "Gradient boosting · sin EPSS",
    "emb_hgb_sin_cvss": "Gradient boosting · sin CVSS",
}
TOLERANCE = 1e-4


def dump(name: str, data: Any) -> None:
    def plain(v: Any) -> Any:
        return v.item() if isinstance(v, np.generic) else str(v)

    (OUT / name).write_text(json.dumps(data, ensure_ascii=False, default=plain), encoding="utf-8")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    df = ds.load(DATASET)
    digest = sha256(DATASET)
    dev = df[df["split"] == "desarrollo"]
    rest = df[df["split"].isin(["validacion", "prueba"])]
    base = {k: (round(v, 6) if isinstance(v, float) else str(v)) for k, v in xp.baseline_values(dev).items()}
    entries: list[dict[str, Any]] = []
    index: list[dict[str, Any]] = []

    for key, label in MODELS.items():
        doc = json.loads((RESULTS / f"{key}.json").read_text(encoding="utf-8"))
        cfg = doc["config"]
        if doc["dataset"]["sha256"] != digest:
            raise SystemExit(f"{key}: el dataset no es el del experimento")
        drop = tuple(sorted(set(cfg["drop"])))
        model, scores = training.fit_predict(
            cfg["algorithm"], doc["best_params"], cfg["seed"], dev, rest, drop, cfg["horizon"]
        )
        preds = rest[["snapshot", "cve", "split", "label", "weight"]].copy()
        preds["score"] = scores
        for b, (_, fn) in algs.BASELINES.items():
            preds[f"baseline_{b}"] = fn(rest)

        diffs = []
        for split, group in preds.groupby("split"):
            got = evaluate(group["label"].to_numpy(), group["score"].to_numpy(), group["weight"].to_numpy())
            for metric in ("pr_auc", "roc_auc", "recall_1pct", "recall_5pct"):
                diffs.append(abs(got[metric] - doc["final_metrics"][split][metric]))
        worst = max(diffs)
        print(f"{key}: diferencia máxima con el experimento = {worst:.6f}", flush=True)
        if worst > TOLERANCE:
            raise SystemExit(f"{key}: las métricas no reproducen las registradas")

        bundle = {"pipeline": model, "algorithm": cfg["algorithm"], "params": doc["best_params"], "drop": list(drop),
                  "features": algs.NUM + algs.CAT, "sklearn": sklearn.__version__}  # fmt: skip
        joblib.dump(bundle, OUT / f"{key}.joblib", compress=3)
        print(f"{key}: explicabilidad y calibración", flush=True)
        dump(f"{key}.explain.json", xp.explain(bundle, df, preds))
        dump(f"{key}.inference.json", {"calibration": inf.calibrate(preds), "baseline": base, "options": inf.options(dev),
                                       "bands": inf.BANDS, "how_to_read": inf.HOW_TO_READ, "horizon": cfg["horizon"]})  # fmt: skip
        entries.append({"id": key, "name": label, "algorithm": cfg["algorithm"], "drop": list(drop),
                        "folds": doc["folds"], "preds": preds})  # fmt: skip
        index.append({"key": key, "label": label, "algorithm": cfg["algorithm"], "drop": list(drop),
                      "params": doc["best_params"], "max_diff": worst})  # fmt: skip

    for op in (1, 5):
        print(f"Evaluación al {op} %", flush=True)
        dump(f"evaluation_{op}.json", assess.assess(entries, float(op)))
    dump("models.json", {"dataset_sha256": digest, "sklearn": sklearn.__version__, "models": index})


if __name__ == "__main__":
    main()
