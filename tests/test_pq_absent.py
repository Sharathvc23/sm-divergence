"""Behaviour without the ``pq`` extra (SPEC §13.3).

``sm_divergence`` must import and work without the hybrid profile
implementation. These tests run in every environment: the ``no_pq`` fixture
makes ``sm_signing`` unimportable, which is exactly what an install without the
extra looks like, and in such an install the fixture changes nothing.

Rules pinned here, and the wrong answers they exclude:

* ``auto``: a container is not examined; the record is accepted on its Ed25519
  signature and reported ``not-checked`` / ``backend-unavailable``.
  Wrong: ``verified``.
* ``pq-required``: rejected. Wrong: accepted because nothing could be checked.
* a pinned sweeper: rejected under ``auto`` too. Wrong: a missing dependency
  silently undoing the pin.
* issuing a hybrid record: an error that says what to install. Wrong: a record
  silently issued without the post-quantum signature.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from typing import Any

import pytest
from pq_support import did_of, ed_key, reseal, sweep

from sm_divergence import (
    PQ_EXTENSION_KEY,
    PQ_ISSUER_AWARE_MARKER,
    PQUnavailableError,
    build_corroboration_record,
    check_corroboration_record,
    pq_available,
    pq_issuer_key_resolver,
    pq_signing_input,
)

# A container-shaped member. Without the implementation nothing inside it is
# read, so its contents need not verify; it only has to be covered by Ed25519.
FAKE_CONTAINER = {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64, "sig": "AAAA"}]}


class _PinnedStore:
    """The binding-store protocol, with one pinned subject."""

    def __init__(self, subject: str) -> None:
        self.subject = subject

    def get(self, subject: str) -> Any:
        return object() if subject == self.subject else None

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:  # pragma: no cover
        raise AssertionError("nothing may be pinned without the implementation")


@pytest.fixture
def no_pq(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Make the hybrid profile implementation unimportable for one test."""
    monkeypatch.setitem(sys.modules, "sm_signing", None)
    yield


def hybrid_shaped(key: bytes) -> dict[str, Any]:
    record = build_corroboration_record(sweep(), sweeper_private_key=key)
    record[PQ_EXTENSION_KEY] = FAKE_CONTAINER
    return reseal(record, key)


def test_availability_is_reported(no_pq: None) -> None:
    assert pq_available() is False


def test_auto_accepts_on_ed25519_and_says_nothing_was_checked(no_pq: None) -> None:
    result = check_corroboration_record(hybrid_shaped(ed_key()), pq_policy="auto")
    assert result.ok and result.pq_present
    assert (result.pq_status, result.pq_reason) == ("not-checked", "backend-unavailable")
    assert result.pq_verified is None
    assert "pq" in result.pq_detail


def test_pq_required_rejects_without_the_backend(no_pq: None) -> None:
    result = check_corroboration_record(hybrid_shaped(ed_key()), pq_policy="pq-required")
    assert not result.ok and result.stage == "pq_signature"
    assert (result.pq_status, result.pq_reason) == ("not-checked", "backend-unavailable")


def test_a_pin_still_binds_without_the_backend(no_pq: None) -> None:
    key = ed_key()
    record = hybrid_shaped(key)
    result = check_corroboration_record(record, pq_policy="auto", pq_binding_store=_PinnedStore(did_of(key)))
    assert not result.ok and result.pq_pin_required
    unpinned = check_corroboration_record(record, pq_policy="auto", pq_binding_store=_PinnedStore("did:key:zother"))
    assert unpinned.ok and not unpinned.pq_pin_required


def test_legacy_records_and_the_default_are_unaffected(no_pq: None) -> None:
    key = ed_key()
    legacy = build_corroboration_record(sweep(), sweeper_private_key=key)
    assert PQ_EXTENSION_KEY not in legacy
    assert check_corroboration_record(legacy).ok
    assert check_corroboration_record(legacy, pq_policy="auto").ok
    assert check_corroboration_record(hybrid_shaped(key)).ok  # classical ignores the container


def test_issuing_a_hybrid_record_says_what_to_install(no_pq: None) -> None:
    with pytest.raises(PQUnavailableError, match="pq"):
        build_corroboration_record(sweep(), sweeper_private_key=ed_key(), pq_signer=object())  # type: ignore[arg-type]
    with pytest.raises(PQUnavailableError):
        pq_signing_input(hybrid_shaped(ed_key()))


def test_importing_and_verifying_never_imports_the_extra() -> None:
    code = (
        "import sys\n"
        "from sm_divergence import build_corroboration_record, verify_corroboration_record\n"
        "from sm_resolver import SweepResult\n"
        "r = build_corroboration_record(SweepResult('x', 'INSUFFICIENT', 1.0, 60.0, [], []),"
        " sweeper_private_key=bytes(32))\n"
        "assert verify_corroboration_record(r)\n"
        "assert verify_corroboration_record(r, pq_policy='auto')\n"
        "assert 'sm_signing' not in sys.modules, 'sm_signing was imported'\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_trust_on_first_use_still_needs_an_issuer_aware_resolver(no_pq: None) -> None:
    """The refusal is about the call, so it holds without the implementation."""
    record = hybrid_shaped(ed_key())

    def bare(issuer: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        check_corroboration_record(record, pq_policy="auto", pq_key_resolver=bare, pq_trust_inline_pub=True)
    setattr(bare, PQ_ISSUER_AWARE_MARKER, True)
    result = check_corroboration_record(record, pq_policy="auto", pq_key_resolver=bare, pq_trust_inline_pub=True)
    assert result.ok and (result.pq_status, result.pq_reason) == ("not-checked", "backend-unavailable")
    with pytest.raises(PQUnavailableError):
        pq_issuer_key_resolver({})
