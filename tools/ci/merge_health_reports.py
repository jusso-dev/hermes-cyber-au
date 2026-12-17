"""Merge connector health reports from macOS and Ubuntu runners.

Australian government hosts (irap, pspf, scamwatch) time out or return 403 from
hosted Ubuntu runners, while crt.sh times out from hosted macOS runners. Running
both and merging prefers a live pass from either runner, while preserving true
failures when both runners fail or when a connector fails on the only runner
able to reach it.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_MACOS_ONLY = ("irap", "pspf", "scamwatch")
DEFAULT_UBUNTU_ONLY = ("crtsh",)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Merge macOS and Ubuntu connector health reports.")
    parser.add_argument("--macos", type=Path, default=None)
    parser.add_argument("--ubuntu", type=Path, default=None)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--macos-only-on-fail",
        default=",".join(DEFAULT_MACOS_ONLY),
        help="Connector keys marked not_checked if macOS is absent and Ubuntu fails",
    )
    parser.add_argument(
        "--ubuntu-only-on-fail",
        default=",".join(DEFAULT_UBUNTU_ONLY),
        help="Connector keys marked not_checked if Ubuntu is absent and macOS fails",
    )
    args = parser.parse_args(argv)
    macos = _load(args.macos)
    ubuntu = _load(args.ubuntu)
    if macos is None and ubuntu is None:
        print("at least one health report is required", file=sys.stderr)
        return 2
    macos_only = _parse_keys(args.macos_only_on_fail)
    ubuntu_only = _parse_keys(args.ubuntu_only_on_fail)
    merged = merge_reports(
        macos,
        ubuntu,
        macos_only_on_fail=macos_only,
        ubuntu_only_on_fail=ubuntu_only,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    return 0


def merge_reports(
    macos: dict | None,
    ubuntu: dict | None,
    *,
    macos_only_on_fail: set[str] | frozenset[str] = frozenset(DEFAULT_MACOS_ONLY),
    ubuntu_only_on_fail: set[str] | frozenset[str] = frozenset(DEFAULT_UBUNTU_ONLY),
) -> dict:
    """Merge macOS and Ubuntu health reports into one report."""
    if macos is None and ubuntu is None:
        raise ValueError("at least one report is required")
    mac_rows = _index(macos) if macos is not None else {}
    ubu_rows = _index(ubuntu) if ubuntu is not None else {}
    checked_at = (macos or ubuntu or {}).get("checked_at") or ""
    if macos is not None and ubuntu is not None:
        mac_date = str(macos.get("checked_at") or "")
        ubu_date = str(ubuntu.get("checked_at") or "")
        checked_at = max(mac_date, ubu_date)
    keys = sorted(set(mac_rows) | set(ubu_rows))
    connectors = [
        _merge_row(
            key,
            mac_rows.get(key),
            ubu_rows.get(key),
            has_macos=macos is not None,
            has_ubuntu=ubuntu is not None,
            macos_only_on_fail=macos_only_on_fail,
            ubuntu_only_on_fail=ubuntu_only_on_fail,
        )
        for key in keys
    ]
    return {"checked_at": checked_at, "connectors": connectors}


def _merge_row(
    key: str,
    mac: dict | None,
    ubu: dict | None,
    *,
    has_macos: bool,
    has_ubuntu: bool,
    macos_only_on_fail: set[str] | frozenset[str],
    ubuntu_only_on_fail: set[str] | frozenset[str],
) -> dict:
    if mac is not None and ubu is not None:
        if mac.get("status") == "ok":
            return dict(mac)
        if ubu.get("status") == "ok":
            return dict(ubu)
        if mac.get("status") == "fail":
            return _with_latest_last_good(mac, ubu)
        if ubu.get("status") == "fail":
            return _with_latest_last_good(ubu, mac)
        return dict(mac)
    sole = mac if mac is not None else ubu
    assert sole is not None
    if sole.get("status") == "fail":
        if not has_macos and key in macos_only_on_fail:
            return _unchecked(key, "macos runner unavailable; skipped ubuntu-blocked host")
        if not has_ubuntu and key in ubuntu_only_on_fail:
            return _unchecked(key, "ubuntu runner unavailable; skipped macos-blocked host")
    return dict(sole)


def _with_latest_last_good(primary: dict, secondary: dict) -> dict:
    row = dict(primary)
    dates = [
        str(item.get("last_good"))
        for item in (primary, secondary)
        if isinstance(item.get("last_good"), str) and item.get("last_good")
    ]
    if dates:
        row["last_good"] = max(dates)
    return row


def _unchecked(key: str, detail: str) -> dict:
    return {
        "key": key,
        "status": "not_checked",
        "status_code": None,
        "error_class": None,
        "schema_diff": [],
        "last_good": None,
        "detail": detail,
    }


def _index(report: dict) -> dict[str, dict]:
    rows = report.get("connectors")
    if not isinstance(rows, list):
        return {}
    indexed: dict[str, dict] = {}
    for row in rows:
        if isinstance(row, dict) and isinstance(row.get("key"), str):
            indexed[row["key"]] = row
    return indexed


def _load(path: Path | None) -> dict | None:
    if path is None or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("connectors"), list):
        return None
    return data


def _parse_keys(raw: str) -> set[str]:
    return {item.strip() for item in raw.split(",") if item.strip()}


if __name__ == "__main__":
    raise SystemExit(main())
