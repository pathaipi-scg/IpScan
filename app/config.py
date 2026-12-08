from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dotenv import dotenv_values


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEPLOYMENT_ENV_FILE = Path(r"D:\AI\IpScan.env")
PROJECT_ENV_FILE = PROJECT_ROOT / ".env"


class ConfigurationError(ValueError):
    pass


@dataclass(frozen=True)
class Settings:
    sql_driver: str
    sql_server: str
    sql_port: int
    sql_database: str
    sql_username: str
    sql_password: str
    sql_encrypt: str
    sql_trust_server_certificate: bool
    sql_connect_timeout: int = 5

    @property
    def sql_endpoint(self) -> str:
        return f"{self.sql_server},{self.sql_port}"


@dataclass(frozen=True)
class ApplicationSettings:
    host: str
    port: int
    timezone: str
    log_level: str


def resolve_env_file(env_file: str | Path | None = None) -> Path:
    if env_file is not None:
        path = Path(env_file)
        if not path.is_file():
            raise FileNotFoundError(f"Environment file does not exist: {path}")
        return path

    if DEPLOYMENT_ENV_FILE.is_file():
        return DEPLOYMENT_ENV_FILE
    if PROJECT_ENV_FILE.is_file():
        return PROJECT_ENV_FILE
    raise FileNotFoundError(
        f"Neither the deployment environment file ({DEPLOYMENT_ENV_FILE}) "
        f"nor the project environment file ({PROJECT_ENV_FILE}) exists."
    )


def _required(values: Mapping[str, str | None], name: str) -> str:
    value = values.get(name)
    if value is None or not value.strip():
        raise ConfigurationError(f"Missing required configuration: {name}")
    return value.strip()


def _boolean(values: Mapping[str, str | None], name: str) -> bool:
    value = _required(values, name).casefold()
    if value in {"true", "yes", "1"}:
        return True
    if value in {"false", "no", "0"}:
        return False
    raise ConfigurationError(f"Configuration {name} must be true or false")


def load_environment_values(
    env_file: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str | None]:
    values: dict[str, str | None] = dict(dotenv_values(resolve_env_file(env_file)))
    values.update(os.environ if environ is None else environ)
    return values


def load_settings(
    env_file: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    values = load_environment_values(env_file, environ=environ)

    try:
        port = int(_required(values, "SQL_PORT"))
    except ValueError as exc:
        raise ConfigurationError("Configuration SQL_PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ConfigurationError("Configuration SQL_PORT must be between 1 and 65535")

    try:
        timeout = int(values.get("SQL_CONNECT_TIMEOUT") or "5")
    except ValueError as exc:
        raise ConfigurationError("Configuration SQL_CONNECT_TIMEOUT must be an integer") from exc
    if not 1 <= timeout <= 30:
        raise ConfigurationError("Configuration SQL_CONNECT_TIMEOUT must be between 1 and 30")

    encrypt = (values.get("SQL_ENCRYPT") or "").strip().casefold()
    if encrypt not in {"", "yes", "no", "true", "false"}:
        raise ConfigurationError("Configuration SQL_ENCRYPT must be blank, yes, or no")

    server = _required(values, "SQL_SERVER")
    if "," in server:
        raise ConfigurationError("SQL_SERVER must not include a port; configure SQL_PORT separately")

    return Settings(
        sql_driver=(values.get("SQL_DRIVER") or "AUTO").strip() or "AUTO",
        sql_server=server,
        sql_port=port,
        sql_database=_required(values, "SQL_DB"),
        sql_username=_required(values, "SQL_USER"),
        sql_password=_required(values, "SQL_PASS"),
        sql_encrypt=encrypt,
        sql_trust_server_certificate=_boolean(values, "SQL_TRUST_SERVER_CERTIFICATE"),
        sql_connect_timeout=timeout,
    )


def load_application_settings(
    env_file: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> ApplicationSettings:
    values = load_environment_values(env_file, environ=environ)

    host = (values.get("APP_HOST") or "0.0.0.0").strip()
    if not host:
        raise ConfigurationError("Configuration APP_HOST must not be empty")

    try:
        port = int(values.get("APP_PORT") or "1864")
    except ValueError as exc:
        raise ConfigurationError("Configuration APP_PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ConfigurationError("Configuration APP_PORT must be between 1 and 65535")

    timezone_name = (values.get("APP_TIMEZONE") or "Asia/Bangkok").strip()
    try:
        ZoneInfo(timezone_name)
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise ConfigurationError("Configuration APP_TIMEZONE must name a supported time zone") from exc

    log_level = (values.get("LOG_LEVEL") or "INFO").strip().upper()
    if log_level not in {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}:
        raise ConfigurationError("Configuration LOG_LEVEL must be a standard logging level")

    return ApplicationSettings(host, port, timezone_name, log_level)