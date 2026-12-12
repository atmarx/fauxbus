"""The conformance checker, checked against Fauxbus itself.

conformance/check.py is the tool someone runs with their own Globus app
registration, so CI can't run its real side.  What CI can do is run
the Fauxbus side twice and confirm the machinery holds up: every
question agrees with itself, the scratch group is gone at the end, the
comparison catches a real disagreement, and the scrubbed report keeps
no one's name, email or id.  If these pass, a report that comes back
from a real run says something about Globus, not about the script.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

pytest.importorskip("globus_sdk")

CHECK = Path(__file__).parent.parent / "conformance" / "check.py"
CLIENT_ID = "00000000-0000-4000-8000-0000000c0f0a"


@pytest.fixture(scope="module")
def check():
    # Not a package (it lives in the repo, not the wheel), so load it by
    # path.  Registering it in sys.modules first is what dataclasses
    # needs to resolve its own annotations.
    spec = importlib.util.spec_from_file_location("conformance_check", CHECK)
    module = importlib.util.module_from_spec(spec)
    sys.modules["conformance_check"] = module
    spec.loader.exec_module(module)
    return module


def options(**kw):
    return argparse.Namespace(
        **{"verbose": False, "second_identity": True, "read_only": False, **kw}
    )


@pytest.fixture(scope="module")
def two_runs(check):
    first = check.run_fauxbus(CLIENT_ID, True, "fauxbus-conformance-test", True)
    second = check.run_fauxbus(CLIENT_ID, True, "fauxbus-conformance-test", True)
    first.side = "globus"  # stands in for the real side
    return first, second


def test_fauxbus_agrees_with_itself_on_every_question(check, two_runs, capsys):
    document, disagreements = check.report(*two_runs, options())
    assert disagreements == 0, [s for s in document["steps"] if s["differences"]]
    verdicts = {s["question"]: s["verdict"] for s in document["steps"]}
    assert set(verdicts.values()) == {"match"}
    # Every question in the script was asked, the second identity's too.
    assert len(verdicts) == 17


def test_the_scratch_group_is_deleted_and_the_deletion_is_checked(two_runs):
    run, _ = two_runs
    assert run.cleanup_failed is None
    assert run.answers["delete_group (scratch)"].status == 200
    assert run.answers["get_group (after delete)"].status == 404


def test_adding_yourself_records_a_failed_batch_entry(two_runs):
    # The question that answers SPEC recording item 34 on a real run.
    body = two_runs[0].answers["batch add (self, already admin)"].body
    assert list(body) == ["errors"]
    assert body["errors"]["add"][0]["code"] == "ALREADY_MEMBER"


def test_a_missing_field_is_a_difference_when_both_worlds_start_equal(check):
    question = check.Question("batch accept", same_world=True)
    full = {"accept": [{"status": "active", "invite_time": "2025-01-14T18:31:12.000000+00:00"}]}
    short = {"accept": [{"status": "active"}]}
    diffs, _ = check.compare(question, check.Answer(200, short), check.Answer(200, full))
    assert diffs == ["$.accept[].invite_time: only Globus sends it (time 9999-99-99T99:99:99.999999+99:99)"]


def test_an_enum_value_is_compared_only_when_both_worlds_start_equal(check):
    ours, theirs = check.Answer(200, {"status": "invited"}), check.Answer(200, {"status": "active"})
    same, _ = check.compare(check.Question("q", same_world=True), ours, theirs)
    different, _ = check.compare(check.Question("q", same_world=False), ours, theirs)
    assert same and not different


def test_null_against_a_value_is_only_a_note_across_different_worlds(check):
    ours = check.Answer(200, {"identity_set": [{"organization": None}]})
    theirs = check.Answer(200, {"identity_set": [{"organization": "Drexel"}]})
    diffs, notes = check.compare(check.Question("userinfo", same_world=False), ours, theirs)
    assert diffs == [] and len(notes) == 1


def test_a_timestamp_format_difference_is_caught(check):
    # Transfer's spelling where Groups' is expected: what a string
    # comparison in a consumer would trip on.
    ours = check.Answer(200, {"updated": "2025-01-14T18:31:12+00:00"})
    theirs = check.Answer(200, {"updated": "2025-01-14T18:31:12.000000+00:00"})
    diffs, _ = check.compare(check.Question("q", same_world=True), ours, theirs)
    assert len(diffs) == 1 and "updated" in diffs[0]


def test_the_report_keeps_no_one_s_name_email_or_id(check, two_runs):
    document, _ = check.report(*two_runs, options())
    text = json.dumps(document)
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text)
    for secret in ("First Identity", "first@", "second@", "Example University", "neighbour"):
        assert secret not in text, secret
    # What Globus said survives: statuses, codes, and timestamp formats.
    assert '"ALREADY_MEMBER"' in text and '"invited"' in text and ".000000+00:00" in text


def test_scrubbing_is_stable_so_relationships_survive(check):
    scrub = check.Scrubber()
    sub = "00000000-0000-4000-8000-00000000f125"
    out = scrub({"sub": sub, "identity_set": [{"sub": sub, "email": "me@example.edu"}]})
    assert out["sub"] == out["identity_set"][0]["sub"] == "uuid-1"
    assert out["identity_set"][0]["email"] == "<email, 14 chars>"


def test_the_real_side_refuses_to_run_against_a_pointed_sdk(check, monkeypatch):
    monkeypatch.setenv("GLOBUS_SDK_SERVICE_URL_GROUPS", "http://127.0.0.1:9800/")
    with pytest.raises(SystemExit, match="refusing to run"):
        check.run_globus(CLIENT_ID, False, "unused", False)


def test_read_only_creates_nothing(check):
    run = check.run_fauxbus(CLIENT_ID, False, "unused", False)
    assert run.scratch_group is None
    assert "create_group" not in run.answers
    assert "userinfo (second identity)" not in run.answers
