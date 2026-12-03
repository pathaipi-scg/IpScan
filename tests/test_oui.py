from __future__ import annotations

from app.services.oui import (
    configured_oui_files,
    load_oui_files,
    lookup_oui,
    normalize_mac,
)


HEADER = "Registry,Assignment,Organization Name,Organization Address\n"
MAC = "00:50:C2:CE:AE:47"


def write_registry(tmp_path, filename, registry, assignment, vendor):
    path = tmp_path / filename
    path.write_text(
        HEADER + f'{registry},{assignment},"{vendor}",Synthetic address\n',
        encoding="utf-8-sig",
    )
    return path


def registry_files(tmp_path):
    return {
        "MA-L": write_registry(tmp_path, "oui.csv", "MA-L", "0050C2", "Large owner"),
        "MA-M": write_registry(tmp_path, "mam.csv", "MA-M", "0050C2C", "Medium owner"),
        "MA-S": write_registry(tmp_path, "oui36.csv", "MA-S", "0050C2CEA", "Small owner"),
    }


def test_mac_normalization_and_invalid_or_local_addresses():
    assert normalize_mac("00-50-c2-ce-ae-47") == MAC
    assert normalize_mac("0050.c2ce.ae47") == MAC
    assert normalize_mac("bad-mac") is None
    assert normalize_mac("00:00:00:00:00:00") is None
    assert normalize_mac("FF:FF:FF:FF:FF:FF") is None


def test_longest_prefix_prefers_ma_s_then_ma_m_then_ma_l(tmp_path):
    files = registry_files(tmp_path)
    database = load_oui_files(files)
    match = lookup_oui(database, MAC)
    assert (match["matched_registry"], match["matched_prefix_length"], match["matched_vendor"]) == (
        "MA-S", 36, "Small owner"
    )

    files.pop("MA-S")
    match = lookup_oui(load_oui_files(files), MAC)
    assert (match["matched_registry"], match["matched_prefix_length"]) == ("MA-M", 28)

    files.pop("MA-M")
    match = lookup_oui(load_oui_files(files), MAC)
    assert (match["matched_registry"], match["matched_prefix_length"]) == ("MA-L", 24)


def test_local_addresses_are_normalized_but_not_assigned_oui_vendors(tmp_path):
    database = load_oui_files(registry_files(tmp_path))
    local_mac = "02:50:C2:CE:AE:47"
    assert normalize_mac(local_mac) == local_mac
    assert lookup_oui(database, local_mac) == {}


def test_unknown_manufacturer_and_missing_registry_are_safe(tmp_path):
    files = registry_files(tmp_path)
    files["MA-S"] = tmp_path / "missing.csv"
    database = load_oui_files(files)
    assert lookup_oui(database, "00:AA:BB:CC:DD:EE") == {}
    assert database.diagnostics[2]["load_success"] is False
    assert database.diagnostics[0]["load_success"] is True
    assert lookup_oui(database, MAC)["matched_registry"] == "MA-M"


def test_invalid_registry_file_does_not_discard_valid_siblings(tmp_path):
    files = registry_files(tmp_path)
    bad = tmp_path / "bad.csv"
    bad.write_text("wrong,headers\nvalue,value\n", encoding="utf-8")
    files["MA-S"] = bad
    database = load_oui_files(files)
    assert database.diagnostics[2]["load_success"] is False
    assert lookup_oui(database, MAC)["matched_registry"] == "MA-M"


def test_legacy_oui_environment_variable_and_registry_overrides(tmp_path):
    files = registry_files(tmp_path)
    legacy = write_registry(tmp_path, "legacy.csv", "MA-L", "0050C2", "Legacy owner")
    override = write_registry(tmp_path, "override.csv", "MA-L", "0050C2", "Override owner")
    defaults = {registry: path for registry, path in files.items()}

    configured = configured_oui_files(
        environ={"OT_OUI_FILE": str(legacy)},
        defaults=defaults,
    )
    assert configured["MA-L"] == legacy

    configured = configured_oui_files(
        environ={"OT_OUI_FILE": str(legacy), "OT_OUI_MAL_FILE": str(override)},
        defaults=defaults,
    )
    assert configured["MA-L"] == override
    assert lookup_oui(load_oui_files(configured), MAC)["matched_vendor"] == "Small owner"


def test_all_three_repository_oui_files_load_offline():
    database = load_oui_files()
    assert all(item["load_success"] for item in database.diagnostics)
    assert all(item["loaded_record_count"] > 0 for item in database.diagnostics)
    assert lookup_oui(database, "30:B8:51:35:C5:7C")["matched_vendor"] == "Siemens AG"
