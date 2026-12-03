from __future__ import annotations

import csv
from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path
import re
from typing import Mapping

from dotenv import dotenv_values

from app.config import DEPLOYMENT_ENV_FILE, PROJECT_ENV_FILE, PROJECT_ROOT


REGISTRY_BITS = {"MA-L": 24, "MA-M": 28, "MA-S": 36}
DEFAULT_OUI_FILES = {
    "MA-L": PROJECT_ROOT / "data" / "oui.csv",
    "MA-M": PROJECT_ROOT / "data" / "mam.csv",
    "MA-S": PROJECT_ROOT / "data" / "oui36.csv",
}


@dataclass(frozen=True)
class OUIDatabase:
    entries: Mapping[str, Mapping[str, str]]
    diagnostics: tuple[dict[str, object], ...]


def normalize_mac(value: object) -> str | None:
    compact = re.sub(r"[-:.]", "", str(value or "")).upper()
    if not re.fullmatch(r"[0-9A-F]{12}", compact):
        return None
    if compact == "000000000000" or int(compact[:2], 16) & 1:
        return None
    return ":".join(compact[index:index + 2] for index in range(0, 12, 2))


def is_locally_administered(mac: str) -> bool:
    return bool(int(mac[:2], 16) & 2)


def _environment_values(environ: Mapping[str, str] | None = None) -> dict[str, str | None]:
    env_path = DEPLOYMENT_ENV_FILE if DEPLOYMENT_ENV_FILE.is_file() else PROJECT_ENV_FILE
    values = dict(dotenv_values(env_path)) if env_path.is_file() else {}
    values.update(os.environ if environ is None else environ)
    return values


def configured_oui_files(
    *,
    environ: Mapping[str, str] | None = None,
    defaults: Mapping[str, str | Path] | None = None,
) -> dict[str, Path]:
    values = _environment_values(environ)
    fallback = DEFAULT_OUI_FILES if defaults is None else defaults
    paths = {
        "MA-L": values.get("OT_OUI_MAL_FILE") or values.get("OT_OUI_FILE") or fallback["MA-L"],
        "MA-M": values.get("OT_OUI_MAM_FILE") or fallback["MA-M"],
        "MA-S": values.get("OT_OUI_MAS_FILE") or fallback["MA-S"],
    }
    return {registry: Path(path).expanduser() for registry, path in paths.items()}


@lru_cache(maxsize=12)
def _read_registry(path_text: str, modified_ns: int, size: int, registry: str) -> tuple[dict[str, str], str | None]:
    del modified_ns, size
    path = Path(path_text)
    required = {"Registry", "Assignment", "Organization Name"}
    entries: dict[str, str] = {}
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            if not required.issubset(reader.fieldnames or []):
                raise ValueError("IEEE CSV is missing Registry, Assignment, or Organization Name headers")
            expected_digits = REGISTRY_BITS[registry] // 4
            for row in reader:
                if (row.get("Registry") or "").strip() != registry:
                    continue
                assignment = re.sub(r"[:-]", "", (row.get("Assignment") or "").strip()).upper()
                vendor = (row.get("Organization Name") or "").strip()
                if re.fullmatch(rf"[0-9A-F]{{{expected_digits}}}", assignment) and vendor:
                    entries[assignment] = vendor
    except (OSError, UnicodeError, csv.Error, ValueError) as exc:
        return {}, str(exc)
    return entries, None


def load_oui_files(
    files: Mapping[str, str | Path] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    defaults: Mapping[str, str | Path] | None = None,
) -> OUIDatabase:
    paths = configured_oui_files(environ=environ, defaults=defaults) if files is None else {
        registry: Path(value).expanduser() for registry, value in files.items()
    }
    combined: dict[str, dict[str, str]] = {registry: {} for registry in REGISTRY_BITS}
    diagnostics = []
    for registry in REGISTRY_BITS:
        path = paths.get(registry)
        error = None
        records = 0
        if path is None:
            error = "OUI file path is not configured"
            file_path = ""
        else:
            file_path = str(path)
            try:
                stat = path.stat()
                loaded, error = _read_registry(file_path, stat.st_mtime_ns, stat.st_size, registry)
                combined[registry] = loaded
                records = len(loaded)
            except OSError as exc:
                error = str(exc)
        diagnostics.append({
            "registry": registry,
            "file_path": file_path,
            "load_success": error is None,
            "loaded_record_count": records,
            "error": error,
        })
    return OUIDatabase(combined, tuple(diagnostics))


def lookup_oui(database: OUIDatabase, value: object) -> dict[str, object]:
    mac = normalize_mac(value)
    if not mac or is_locally_administered(mac):
        return {}
    compact = mac.replace(":", "")
    for registry in ("MA-S", "MA-M", "MA-L"):
        digits = REGISTRY_BITS[registry] // 4
        assignment = compact[:digits]
        vendor = database.entries[registry].get(assignment)
        if vendor:
            return {
                "matched_vendor": vendor,
                "matched_registry": registry,
                "matched_assignment": assignment,
                "matched_prefix_length": REGISTRY_BITS[registry],
                "source_file": next(
                    (item["file_path"] for item in database.diagnostics if item["registry"] == registry),
                    None,
                ),
            }
    return {}
