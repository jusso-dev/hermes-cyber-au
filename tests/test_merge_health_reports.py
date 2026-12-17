"""Tests for merging macOS and Ubuntu connector health reports."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_module():
    path = ROOT / "tools" / "ci" / "merge_health_reports.py"
    spec = importlib.util.spec_from_file_location("merge_health_reports", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


merger = _load_module()


def _row(key: str, status: str, *, detail: str = "", last_good: str | None = None) -> dict:
    return {
        "key": key,
        "status": status,
        "status_code": 200 if status == "ok" else None,
        "error_class": None if status != "fail" else "timeout",
        "schema_diff": [],
        "last_good": last_good,
        "detail": detail or status,
    }


def test_merge_prefers_live_ok_from_either_runner():
    macos = {
        "checked_at": "2026-12-17",
        "connectors": [
            _row("crtsh", "fail", detail="timeout", last_good="2026-12-02"),
            _row("pspf", "ok", detail="live ok", last_good="2026-12-17"),
            _row("datagov-au", "fail", detail="503", last_good="2026-12-13"),
        ],
    }
    ubuntu = {
        "checked_at": "2026-12-17",
        "connectors": [
            _row("crtsh", "ok", detail="live ok", last_good="2026-12-17"),
            _row("pspf", "fail", detail="timeout", last_good="2026-12-09"),
            _row("datagov-au", "fail", detail="503", last_good="2026-12-15"),
        ],
    }
    merged = merger.merge_reports(macos, ubuntu)
    by_key = {row["key"]: row for row in merged["connectors"]}
    assert by_key["crtsh"]["status"] == "ok"
    assert by_key["pspf"]["status"] == "ok"
    assert by_key["datagov-au"]["status"] == "fail"
    assert by_key["datagov-au"]["last_good"] == "2026-12-15"


def test_ubuntu_only_run_skips_known_ubuntu_blocked_au_gov_failures():
    ubuntu = {
        "checked_at": "2026-12-17",
        "connectors": [
            _row("crtsh", "ok", detail="live ok", last_good="2026-12-17"),
            _row("datagov-au", "fail", detail="503", last_good="2026-12-13"),
            _row("irap", "fail", detail="timeout", last_good="2026-12-15"),
            _row("pspf", "fail", detail="timeout", last_good="2026-12-15"),
            _row("scamwatch", "fail", detail="403", last_good="2026-12-15"),
        ],
    }
    merged = merger.merge_reports(None, ubuntu)
    by_key = {row["key"]: row for row in merged["connectors"]}
    assert by_key["crtsh"]["status"] == "ok"
    assert by_key["datagov-au"]["status"] == "fail"
    for key in ("irap", "pspf", "scamwatch"):
        assert by_key[key]["status"] == "not_checked"


def test_cli_writes_merged_json_and_fails_when_both_missing(tmp_path: Path):
    mac_path = tmp_path / "mac.json"
    ubu_path = tmp_path / "ubu.json"
    out_path = tmp_path / "merged.json"
    mac_path.write_text(
        json.dumps({"checked_at": "2026-12-17", "connectors": [_row("crtsh", "fail")]}),
        encoding="utf-8",
    )
    ubu_path.write_text(
        json.dumps({"checked_at": "2026-12-17", "connectors": [_row("crtsh", "ok")]}),
        encoding="utf-8",
    )
    assert (
        merger.main(
            [
                "--macos",
                str(mac_path),
                "--ubuntu",
                str(ubu_path),
                "--output",
                str(out_path),
            ]
        )
        == 0
    )
    merged = json.loads(out_path.read_text(encoding="utf-8"))
    assert merged["connectors"][0]["status"] == "ok"
    assert (
        merger.main(
            [
                "--macos",
                str(tmp_path / "missing-a.json"),
                "--ubuntu",
                str(tmp_path / "missing-b.json"),
                "--output",
                str(out_path),
            ]
        )
        == 2
    )
