"""The public daily brief: shaping feed rows, the rendered body, and the Discussions post."""

from __future__ import annotations

import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/ci/public_brief.py"
WORKFLOW = ROOT / ".github/workflows/daily-brief.yml"
_SPEC = importlib.util.spec_from_file_location("public_brief", SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
public_brief = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = public_brief
_SPEC.loader.exec_module(public_brief)

TUESDAY = datetime.fromisoformat("2026-10-20T07:30:00+11:00")


def _pack(**connectors):
    return {"connectors": connectors}


def _ok(key, rows):
    return public_brief._ok(key, rows, "2026-10-20T07:25:00+11:00", "test")


def test_brief_time_is_0730_sydney_on_the_sydney_day():
    late_utc = datetime(2026, 10, 19, 21, 0, tzinfo=UTC)  # 08:00 AEDT on the 20th
    assert public_brief.brief_time(late_utc).isoformat() == "2026-10-20T07:30:00+11:00"


def test_title_names_the_sydney_date():
    assert public_brief.title_for(TUESDAY) == "Daily cyber brief: Tuesday 20 October 2026"


def test_acsc_rows_keep_alerts_and_advisories_only():
    items = [
        {
            "feed": "alerts",
            "link": "https://www.cyber.gov.au/a/x-alert",
            "title": "A",
            "published": "2026-10-20",
            "summary": "s",
            "cves": ["CVE-2099-0001"],
        },
        {"feed": "news", "link": "https://www.cyber.gov.au/n", "title": "N", "published": ""},
        {"feed": "advisories", "link": "https://www.cyber.gov.au/a/y/", "title": "B"},
    ]
    rows = public_brief.acsc_rows(items)
    assert [(row["id"], row["kind"]) for row in rows] == [("x-alert", "alert"), ("y", "advisory")]
    assert rows[0]["cves"] == ["CVE-2099-0001"]


def test_kev_rows_keep_the_last_week_newest_first():
    catalog = {
        "vulnerabilities": [
            {"cveID": "CVE-2099-0001", "dateAdded": "2026-10-01"},
            {
                "cveID": "CVE-2099-0002",
                "dateAdded": "2026-10-19",
                "vendorProject": "V",
                "product": "P",
                "vulnerabilityName": "N",
                "dueDate": "2026-11-09",
                "knownRansomwareCampaignUse": "Known",
            },
            {"cveID": "CVE-2099-0003", "dateAdded": "2026-10-16"},
            {"cveID": "CVE-2099-0004", "dateAdded": "not a date"},
        ]
    }
    rows = public_brief.kev_rows(catalog, TUESDAY)
    assert [row["cve_id"] for row in rows] == ["CVE-2099-0002", "CVE-2099-0003"]


def test_epss_rows_carry_the_previous_score():
    rows = public_brief.epss_rows(
        [{"cve": "CVE-2099-0001", "epss": 0.8, "date": "2026-10-19"}],
        [{"cve": "CVE-2099-0001", "epss": 0.2, "date": "2026-10-18"}],
    )
    assert rows == [
        {"cve_id": "CVE-2099-0001", "score": 0.8, "previous": 0.2, "date": "2026-10-19"}
    ]


def test_candidate_cves_are_validated_and_sorted():
    acsc = [{"cves": ["CVE-2099-0002", "not-a-cve"]}]
    kev = [{"cve_id": "CVE-2099-0001"}]
    auscert = [{"cves": ["CVE-2099-0002"]}]
    assert public_brief.candidate_cves(acsc, kev, auscert) == ["CVE-2099-0001", "CVE-2099-0002"]


def test_defuse_stops_mentions_issue_links_and_html():
    text = public_brief.defuse("ping @someone about #12 <script>x</script> & C#")
    assert "@someone" not in text
    assert "#12" not in text
    assert "<script>" not in text
    assert "&amp;" in text
    assert "C#" in text


def test_compose_is_external_with_kev_before_this_week():
    kev = [
        {
            "cve_id": "CVE-2099-0102",
            "vendor_project": "Examplevendor",
            "product": "Edgegate",
            "name": "Path bypass",
            "date_added": "2026-10-20",
            "due_date": "2026-11-10",
            "required_action": "Patch.",
            "ransomware": "Known",
        },
    ]
    pack = _pack(**{"cisa-kev": _ok("entries", kev)})
    body = public_brief.compose(pack, kev, TUESDAY)
    assert "Channel: external." in body
    assert public_brief.PUBLIC_NOTE in body
    assert public_brief.NO_INVENTORY not in body
    assert "1 new CISA KEV entry to check" in body
    assert body.index("## New in CISA KEV") < body.index("## This week")
    assert "CVE-2099-0102, Examplevendor Edgegate: Path bypass." in body
    assert "known ransomware use" in body
    assert body.rstrip().endswith(public_brief.FOOTER)


def test_compose_without_new_kev_keeps_the_quiet_headline():
    pack = _pack(**{"cisa-kev": _ok("entries", []), "asd-acsc": _ok("items", [])})
    body = public_brief.compose(pack, [], TUESDAY)
    assert "nothing needs action today." in body
    assert "## New in CISA KEV\n\nNone in this window." in body


def test_compose_with_missing_feeds_reports_incomplete_coverage():
    body = public_brief.compose(_pack(), [], TUESDAY)
    assert "coverage is incomplete" in body
    assert "## New in CISA KEV\n\nFeed unavailable." in body


def test_compose_names_a_partial_acsc_outage():
    pack = _pack(**{"cisa-kev": _ok("entries", []), "asd-acsc": _ok("items", [])})
    pack["unavailable_acsc_feeds"] = ["alerts"]
    body = public_brief.compose(pack, [], TUESDAY)
    assert "coverage is incomplete" in body
    assert "ASD ACSC feeds without a live result: alerts." in body


def test_compose_defuses_feed_text():
    alerts = [
        {
            "id": "x",
            "kind": "alert",
            "title": "Hi @octocat see #1",
            "published": "2026-10-20T01:00:00+11:00",
            "summary": "",
            "cves": [],
        }
    ]
    body = public_brief.compose(_pack(**{"asd-acsc": _ok("items", alerts)}), [], TUESDAY)
    assert "@octocat" not in body
    assert "see #1" not in body


class FakeGitHub:
    def __init__(self, enabled=True, categories=("Daily briefs",), existing=()):
        self.enabled = enabled
        self.categories = categories
        self.existing = existing
        self.created = []

    def __call__(self, query, variables):
        if "createDiscussion" in query:
            self.created.append(variables)
            return {"createDiscussion": {"discussion": {"url": "https://example.test/d/2"}}}
        if "discussions(" in query:
            nodes = [{"title": t, "url": "https://example.test/d/1"} for t in self.existing]
            return {"repository": {"discussions": {"nodes": nodes}}}
        nodes = [{"id": f"cat-{i}", "name": name} for i, name in enumerate(self.categories)]
        return {
            "repository": {
                "id": "repo-1",
                "hasDiscussionsEnabled": self.enabled,
                "discussionCategories": {"nodes": nodes},
            }
        }


def test_post_creates_a_discussion_in_the_named_category():
    fake = FakeGitHub(categories=("General", "Daily briefs"))
    url = public_brief.post_discussion(fake, "o/r", "daily briefs", "T", "B")
    assert url == "https://example.test/d/2"
    assert fake.created == [{"repo": "repo-1", "category": "cat-1", "title": "T", "body": "B"}]


def test_post_skips_a_day_that_already_has_a_discussion():
    fake = FakeGitHub(existing=("T",))
    assert public_brief.post_discussion(fake, "o/r", "Daily briefs", "T", "B").endswith("/d/1")
    assert fake.created == []


@pytest.mark.parametrize(
    ("fake", "message"),
    [
        (FakeGitHub(enabled=False), "not enabled"),
        (FakeGitHub(categories=("General",)), "No discussion category"),
    ],
)
def test_post_fails_clearly_without_discussions_or_category(fake, message):
    with pytest.raises(RuntimeError, match=message):
        public_brief.post_discussion(fake, "o/r", "Daily briefs", "T", "B")


def test_workflow_is_least_privilege_and_keyless():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "permissions:\n  contents: read\n" in text
    assert "discussions: write" in text
    assert "contents: write" not in text
    assert "persist-credentials: false" in text
    assert "codebuild" not in text.casefold()
    assert "ANTHROPIC" not in text and "OPENAI" not in text


def test_brief_falls_back_to_ubuntu_when_macos_is_not_acquired():
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    primary, fallback = jobs["brief"], jobs["brief-fallback"]
    assert primary["runs-on"] == "macos-latest"
    assert fallback["runs-on"] == "ubuntu-latest"
    assert fallback["needs"] == "brief"
    assert "needs.brief.result == 'cancelled'" in fallback["if"]
    assert "!cancelled()" in fallback["if"]
    assert fallback["steps"] == primary["steps"]
    assert fallback["permissions"] == primary["permissions"]
