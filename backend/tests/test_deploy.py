"""Despliegue de un solo servicio: interfaz servida por FastAPI, URL de base gestionada y flujo diario sin n8n."""

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app import daily
from app.core.config import Settings, get_settings
from app.services import feeds
from app.web import mount_web


def test_database_url_uses_psycopg() -> None:
    for raw in ("postgres://u:p@h/db?sslmode=require", "postgresql://u:p@h/db?sslmode=require"):
        assert Settings(database_url=raw).database_url == "postgresql+psycopg://u:p@h/db?sslmode=require"


def test_fernet_key_accepts_standard_base64() -> None:
    assert Settings(fernet_key="ab+/" * 10 + "ab+=").fernet_key.get_secret_value() == "ab-_" * 10 + "ab-="


def test_web_serves_the_app_without_hiding_the_api(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<html>radar</html>", encoding="utf-8")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("//", encoding="utf-8")
    (tmp_path.parent / "secreto.txt").write_text("no", encoding="utf-8")
    app = FastAPI()
    mount_web(app, str(tmp_path))
    c = TestClient(app)
    assert c.get("/tickets/123").text == "<html>radar</html>"
    assert "immutable" in c.get("/assets/app.js").headers["cache-control"]
    assert c.get("/api/v1/no-existe").status_code == 404
    assert "secreto" not in str(c.get("/..%2Fsecreto.txt").url) or c.get("/..%2Fsecreto.txt").text == "<html>radar</html>"


def test_lab_training_can_be_disabled(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "lab_jobs_enabled", False)
    r = client.post("/api/v1/ml/datasets", json={})
    assert r.status_code == 409


def test_daily_records_a_source_failure(maker: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch) -> None:
    def down() -> dict[str, object]:
        raise RuntimeError("CISA no responde")

    monkeypatch.setattr(feeds, "fetch_kev", down)
    with maker() as db:
        out = daily.run_daily(db, "manual", force=True)
    assert out["status"] == "failed" and out["step"] == "descarga de KEV"
