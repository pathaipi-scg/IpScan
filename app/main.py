from __future__ import annotations

from pathlib import Path
from typing import Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field

from app.db.repository import SqlServerDiscoveryRepository
from app.services.discovery import (
    DEFAULT_MAX_TARGETS,
    DiscoveryError,
    NetworkDiscoveryService,
    normalize_targets,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
APP_HOST = "0.0.0.0"
APP_PORT = 1864
APP_TIMEZONE_NAME = "Asia/Bangkok"


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    targets: list[str] = Field(min_length=1, max_length=DEFAULT_MAX_TARGETS)


def create_app(
    discovery: NetworkDiscoveryService | None = None,
    repository: SqlServerDiscoveryRepository | None = None,
    scan_authorizer: Callable[[tuple[str, ...]], bool] | None = None,
) -> FastAPI:
    application = FastAPI(title="IpScan", version="1.4.0")
    application.mount("/static", StaticFiles(directory=PROJECT_ROOT / "static"), name="static")
    templates = Jinja2Templates(directory=PROJECT_ROOT / "templates")
    application.state.discovery = discovery or NetworkDiscoveryService()
    application.state.repository = repository or SqlServerDiscoveryRepository()
    application.state.scan_authorizer = scan_authorizer or (lambda _targets: False)

    @application.get("/", response_class=HTMLResponse)
    def index(request: Request):
        return templates.TemplateResponse(request=request, name="index.html", context={"request": request})

    @application.get("/api/health")
    def health():
        return {"status": "ok", "application": "IpScan", "phase": "1.4"}

    @application.get("/api/oui")
    def oui_status(request: Request):
        database = request.app.state.discovery.oui
        return {
            "registries": [
                {
                    "registry": item["registry"],
                    "load_success": item["load_success"],
                    "loaded_record_count": item["loaded_record_count"],
                }
                for item in database.diagnostics
            ]
        }

    @application.get("/api/discovery/progress")
    def progress(request: Request):
        return request.app.state.discovery.progress()

    @application.post("/api/discovery/scan")
    def scan(payload: ScanRequest, request: Request):
        try:
            targets = normalize_targets(payload.targets)
        except DiscoveryError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not request.app.state.scan_authorizer(targets):
            raise HTTPException(
                status_code=409,
                detail="No approved IpScan scan scope is configured. Configure ranges in Phase 1.5.",
            )
        return request.app.state.discovery.scan(targets)

    return application


app = create_app()