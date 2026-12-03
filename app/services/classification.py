from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Iterable


class DeviceClassification(StrEnum):
    COMPUTER = "COMPUTER"
    OTHER_DEVICE = "OTHER_DEVICE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ClassificationEvidence:
    source: str
    method: str
    detail: str


@dataclass(frozen=True)
class ClassificationDecision:
    classification: DeviceClassification
    evidence: tuple[ClassificationEvidence, ...]


_NON_DEFINITIVE_SOURCES = {
    "mac", "oui", "mac_oui", "mac_manufacturer", "manufacturer", "hostname", "ttl",
    "port", "open_port", "single_open_port",
}


def decide_classification(
    proposed: DeviceClassification | str | None,
    evidence: Iterable[ClassificationEvidence] = (),
) -> ClassificationDecision:
    records = tuple(evidence)
    if any(not item.source.strip() or not item.method.strip() or not item.detail.strip() for item in records):
        raise ValueError("Classification evidence requires a source, method, and detail.")
    try:
        candidate = DeviceClassification(proposed or DeviceClassification.UNKNOWN)
    except ValueError as exc:
        raise ValueError("Classification must be COMPUTER, OTHER_DEVICE, or UNKNOWN.") from exc

    weak_sources = {item.source.casefold().replace(" ", "_") for item in records}
    if candidate is not DeviceClassification.UNKNOWN and weak_sources & _NON_DEFINITIVE_SOURCES:
        candidate = DeviceClassification.UNKNOWN
    if candidate is not DeviceClassification.UNKNOWN and not records:
        candidate = DeviceClassification.UNKNOWN
    return ClassificationDecision(candidate, records)