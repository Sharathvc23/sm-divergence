"""The demo's default output is pinned: signature agility must not change it.

``fixtures/demo_default_output.json`` was recorded from the demo as released
(0.14.0): every story, run with a fixed sweeper key, normalized only by dropping
the members that change with the clock (``observed_at`` and the ``record_id`` and
``signature`` derived from it, and the log line that quotes them). Every check,
every log line, every request and every other member of every record must come
out the same. A demo change that is meant to change the output regenerates the
fixture in the same commit.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")  # the site extra

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from demo import stories as stories_mod  # noqa: E402
from sm_divergence import PQ_EXTENSION_KEY  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "demo_default_output.json"
KEY = bytes(range(32))
BASE = "https://quilt.test/runs/test1234"
_CLOCK_DERIVED = ("observed_at", "record_id", "signature")


async def _snapshot() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in stories_mod.STORIES:
        log: list[list[str]] = []
        result, _ = await stories_mod.run_story(name, "test1234", BASE, lambda a, t, log=log: log.append([a, t]), KEY)
        for entry in result["records"]:
            assert PQ_EXTENSION_KEY not in entry["record"]
        out[name] = {
            "status": result["status"],
            "error": result["error"],
            "checks": result["checks"],
            "records": [
                {"label": r["label"], "record": {k: v for k, v in r["record"].items() if k not in _CLOCK_DERIVED}}
                for r in result["records"]
            ],
            "asked": result["asked"],
            "effects": result["effects"],
            "log": [line for line in log if "record " not in line[1]],
        }
    return out


async def test_the_demo_default_output_is_unchanged() -> None:
    expected = json.loads(FIXTURE.read_text(encoding="utf-8"))
    actual = json.loads(json.dumps(await _snapshot()))
    assert sorted(actual) == sorted(expected)
    for name in expected:
        assert actual[name] == expected[name], name
