from __future__ import annotations

import logging
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from app.config import load_application_settings
from app.db.repository import SqlServerDiscoveryRepository
from app.services.discovery import (
    DiscoveryError,
    NetworkDiscoveryService,
)
from app.services.orchestration import ScanOrchestrator, ScanRuntimeConfig
from app.services.windows_cim import WindowsCimProvider
from app.services.windows_collection import (
    WindowsCollectionConfig,
    WindowsCollectionService,
    WindowsCollectionStatus,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
APPLICATION_SETTINGS = load_application_settings()
APP_HOST = APPLICATION_SETTINGS.host
APP_PORT = APPLICATION_SETTINGS.port
APP_TIMEZONE_NAME = APPLICATION_SETTINGS.timezone
LOG_LEVEL = APPLICATION_SETTINGS.log_level
logging.basicConfig(level=getattr(logging, LOG_LEVEL))


class NetworkProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    network_name: str = Field(min_length=1, max_length=200)
    start_ip_address: str = Field(min_length=1, max_length=15)
    end_ip_address: str = Field(min_length=1, max_length=15)
    subnet_prefix: StrictInt | None = Field(default=None, ge=0, le=32)
    description: str | None = Field(default=None, max_length=1000)
    is_active: StrictBool = True
    display_order: StrictInt = 0


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    selection_mode: Literal["SINGLE", "MULTIPLE", "ALL_ACTIVE"]
    range_ids: list[StrictInt] = Field(default_factory=list, max_length=256)


class WindowsCollectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: StrictInt = Field(gt=0)
    classification_evidence_id: StrictInt = Field(gt=0)


class OperatorClassificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classification: Literal["COMPUTER", "OTHER_DEVICE", "UNKNOWN"]
    evidence_detail: str = Field(min_length=1, max_length=2000)
    operator_confirmed: StrictBool


def create_app(
    discovery: NetworkDiscoveryService | None = None,
    repository: SqlServerDiscoveryRepository | None = None,
    scan_config: ScanRuntimeConfig | None = None,
) -> FastAPI:
    config = scan_config or ScanRuntimeConfig.from_environment()
    application = FastAPI(title="IpScan", version="1.7.0")
    application.mount("/static", StaticFiles(directory=PROJECT_ROOT / "static"), name="static")
    templates = Jinja2Templates(directory=PROJECT_ROOT / "templates")
    application.state.discovery = discovery or NetworkDiscoveryService(
        max_targets=config.max_targets,
        max_concurrency=config.max_concurrency,
        resolve_hostnames=config.resolve_hostnames,
    )
    application.state.repository = repository or SqlServerDiscoveryRepository()
    application.state.orchestrator = ScanOrchestrator(
        application.state.repository,
        application.state.discovery,
        config=config,
    )
    application.state.windows_collection_config = WindowsCollectionConfig.from_environment()
    application.state.windows_collection = WindowsCollectionService(
        application.state.repository,
        WindowsCimProvider(),
        config=application.state.windows_collection_config,
    )

    @application.get("/", response_class=HTMLResponse)
    def index(request: Request):
        return templates.TemplateResponse(request=request, name="index.html", context={"request": request})

    @application.get("/api/health")
    def health():
        return {"status": "ok", "application": "IpScan", "phase": "1.7"}

    @application.get("/api/inventory/{view}")
    def inventory(
        view: Literal["scanner", "computers", "other-devices"],
        request: Request,
        session_id: int | None = None,
    ):
        try:
            return request.app.state.repository.list_inventory_observations(view, session_id=session_id)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @application.get("/api/observations/{observation_id}")
    def observation_details(observation_id: int, request: Request):
        try:
            details = request.app.state.repository.observation_inventory_details(observation_id)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if details is None:
            raise HTTPException(status_code=404, detail="Observation was not found.")
        return details

    @application.post("/api/observations/{observation_id}/classification")
    def classify_observation(
        observation_id: int,
        payload: OperatorClassificationRequest,
        request: Request,
    ):
        if not payload.operator_confirmed:
            raise HTTPException(status_code=422, detail="Operator confirmation is required.")
        try:
            return request.app.state.repository.record_operator_classification(
                observation_id,
                payload.classification,
                payload.evidence_detail,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @application.get("/api/ranges")
    def list_ranges(request: Request, include_inactive: bool = False):
        return {"ranges": request.app.state.orchestrator.list_profiles(include_inactive=include_inactive)}

    @application.post("/api/ranges", status_code=201)
    def create_range(payload: NetworkProfileRequest, request: Request):
        try:
            profile_id = request.app.state.orchestrator.save_profile(payload.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"id": profile_id}

    @application.put("/api/ranges/{profile_id}")
    def update_range(profile_id: int, payload: NetworkProfileRequest, request: Request):
        try:
            saved_id = request.app.state.orchestrator.save_profile(payload.model_dump(), profile_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"id": saved_id}

    @application.post("/api/ranges/{profile_id}/deactivate")
    def deactivate_range(profile_id: int, request: Request):
        try:
            request.app.state.orchestrator.deactivate_profile(profile_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"id": profile_id, "is_active": False}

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
        return request.app.state.orchestrator.progress()

    @application.get("/api/discovery/config")
    def discovery_config(request: Request):
        config = request.app.state.orchestrator.config
        return {
            "live_scans_enabled": config.live_scans_enabled,
            "max_targets": config.max_targets,
            "max_concurrency": config.max_concurrency,
            "resolve_hostnames": config.resolve_hostnames,
        }

    @application.get("/api/windows-collection/config")
    def windows_collection_config(request: Request):
        config = request.app.state.windows_collection_config
        return {
            "enabled": config.enabled,
            "max_concurrency": config.max_concurrency,
            "timeout_seconds": config.timeout_seconds,
            "transport": "CIM over WS-Man with Kerberos process identity",
        }

    @application.post("/api/windows-collection")
    def collect_windows(payload: WindowsCollectionRequest, request: Request):
        try:
            outcome = request.app.state.windows_collection.collect(
                payload.observation_id,
                payload.classification_evidence_id,
            )
        except (ValueError, PermissionError, LookupError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "status": outcome.status.value,
            "attempt_id": outcome.attempt_id,
            "error_message": outcome.error_message,
            "data": outcome.data,
        }

    @application.get("/api/windows-collection/{observation_id}/history")
    def windows_collection_history(observation_id: int, request: Request):
        try:
            return request.app.state.repository.windows_collection_history(observation_id)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @application.post("/api/discovery/scan")
    def scan(payload: ScanRequest, request: Request):
        try:
            return request.app.state.orchestrator.scan(payload.selection_mode, payload.range_ids)
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (DiscoveryError, LookupError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    return application


app = create_app()