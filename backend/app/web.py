"""Sirve la interfaz compilada desde FastAPI en los despliegues de un solo servicio (Render), donde no hay nginx.

Se activa con STATIC_DIR. Las cabeceras replican las de `frontend/nginx.conf`: si cambia una, cambiar la otra."""

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

WEB_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(self), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
}
# Rutas que siguen siendo de la API (y conservan sus cabeceras estrictas).
API_PREFIXES = ("api/", "health", "ready", "docs", "redoc", "openapi.json")


def is_web_path(path: str) -> bool:
    return not path.lstrip("/").startswith(API_PREFIXES)


def mount_web(app: FastAPI, static_dir: str) -> None:
    """Archivos estáticos y, para cualquier otra ruta del navegador, index.html (la navegación la resuelve React)."""
    root = Path(static_dir).resolve()
    index = root / "index.html"
    if not index.is_file():
        raise RuntimeError(f"STATIC_DIR no contiene index.html: {root}")

    @app.get("/{path:path}", include_in_schema=False)
    def web(path: str) -> FileResponse:
        if not is_web_path(path):
            raise HTTPException(404, "Not Found")
        target = (root / path).resolve()
        if target.is_file() and target.is_relative_to(root):
            cache = "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-cache"
            return FileResponse(target, headers={"Cache-Control": cache})
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
