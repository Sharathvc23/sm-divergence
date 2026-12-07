"""Trust on first use together with a key resolver (SPEC §13.3).

``pq_trust_inline_pub=True`` lets a key that only the record's own ``pub`` carries
count for a sweeper the verifier has no key for. A caller-written resolver that
answers ``None`` for an enrolled sweeper's unknown ``kid`` cannot be told apart
from one that has never heard of the sweeper, so the switch would let an attacker
who holds the sweeper's Ed25519 key put their own ML-DSA key in place of the
enrolled one (accepted, counted under ``pq-required``, and pinned). The switch is
therefore honoured with a resolver only when the resolver is marked issuer-aware.
Needs the ``pq`` extra.
"""

from __future__ import annotations

from typing import Any

import pytest
from pq_support import did_of, ed_key, kid_of, pq_signer, pub_of, require_pq, resolver_by_kid, store, sweep

from sm_divergence import (
    PQ_ISSUER_AWARE_MARKER,
    PQKeyNotEnrolledError,
    build_corroboration_record,
    check_corroboration_record,
    pq_issuer_key_resolver,
    verify_corroboration_record,
)

POLICIES = ("auto", "pq-required")


@pytest.fixture(autouse=True)
def _needs_pq() -> None:
    require_pq()


def record_of(ed: bytes, signers: Any) -> dict[str, Any]:
    return build_corroboration_record(sweep(), sweeper_private_key=ed, pq_signer=signers)


# --- the attack, and the refusal -------------------------------------------------


@pytest.mark.parametrize("policy", POLICIES)
def test_trust_on_first_use_with_an_unmarked_resolver_raises(policy: str) -> None:
    key, genuine, attacker = ed_key(), pq_signer(), pq_signer()
    pins = store()
    with pytest.raises(ValueError, match="pq_issuer_key_resolver") as err:
        check_corroboration_record(
            record_of(key, attacker),
            pq_policy=policy,
            pq_key_resolver=resolver_by_kid((did_of(key), genuine)),
            pq_trust_inline_pub=True,
            pq_binding_store=pins,
            pq_pin_new=True,
        )
    assert PQ_ISSUER_AWARE_MARKER in str(err.value)
    assert pins.get(did_of(key)) is None


def test_every_entry_point_refuses_it() -> None:
    key, genuine, attacker = ed_key(), pq_signer(), pq_signer()
    with pytest.raises(ValueError, match="issuer-aware"):
        verify_corroboration_record(
            record_of(key, attacker),
            pq_policy="pq-required",
            pq_key_resolver=resolver_by_kid((did_of(key), genuine)),
            pq_trust_inline_pub=True,
        )


@pytest.mark.parametrize("marker", [1, "yes", object(), False, None])
def test_only_a_marker_that_is_true_counts(marker: Any) -> None:
    key, genuine = ed_key(), pq_signer()
    resolver = resolver_by_kid((did_of(key), genuine))
    setattr(resolver, PQ_ISSUER_AWARE_MARKER, marker)
    with pytest.raises(ValueError, match="issuer-aware"):
        check_corroboration_record(
            record_of(key, pq_signer()), pq_policy="auto", pq_key_resolver=resolver, pq_trust_inline_pub=True
        )


# --- what does not change ----------------------------------------------------------


def test_an_unmarked_resolver_without_the_switch_is_unchanged() -> None:
    key, genuine, attacker = ed_key(), pq_signer(), pq_signer()
    resolver = resolver_by_kid((did_of(key), genuine))
    auto = check_corroboration_record(record_of(key, attacker), pq_policy="auto", pq_key_resolver=resolver)
    assert auto.ok and (auto.pq_status, auto.pq_reason, auto.pq_verified) == ("not-checked", "key-untrusted", None)
    required = check_corroboration_record(record_of(key, attacker), pq_policy="pq-required", pq_key_resolver=resolver)
    assert not required.ok and required.pq_reason == "key-untrusted"
    ok = check_corroboration_record(record_of(key, genuine), pq_policy="pq-required", pq_key_resolver=resolver)
    assert ok.ok and (ok.pq_key_source, ok.pq_verified) == ("resolver", True)


def test_trust_on_first_use_without_a_resolver_is_unchanged() -> None:
    key, genuine, attacker = ed_key(), pq_signer(), pq_signer()
    pins = store()
    tofu = check_corroboration_record(
        record_of(key, attacker),
        pq_policy="pq-required",
        pq_trust_inline_pub=True,
        pq_binding_store=pins,
        pq_pin_new=True,
    )
    assert tofu.ok and (tofu.pq_status, tofu.pq_key_source, tofu.pq_verified) == ("verified", "inline", None)
    pinned = pins.get(did_of(key))
    assert pinned is not None and pinned.kid == kid_of(attacker)
    # The pin now guards repeat use.
    later = check_corroboration_record(record_of(key, genuine), pq_policy="auto", pq_binding_store=pins)
    assert not later.ok and later.pq_reason == "binding-mismatch"


# --- the issuer-aware resolver --------------------------------------------------------


@pytest.mark.parametrize("policy", POLICIES)
def test_the_helper_refuses_an_inline_key_for_an_enrolled_sweeper(policy: str) -> None:
    key, genuine, attacker = ed_key(), pq_signer(), pq_signer()
    resolver = pq_issuer_key_resolver({did_of(key): [pub_of(genuine)]})
    assert getattr(resolver, PQ_ISSUER_AWARE_MARKER) is True
    pins = store()
    kw: dict[str, Any] = {
        "pq_policy": policy,
        "pq_key_resolver": resolver,
        "pq_trust_inline_pub": True,
        "pq_binding_store": pins,
        "pq_pin_new": True,
    }
    forged = check_corroboration_record(record_of(key, attacker), **kw)
    assert forged.ok is (policy == "auto")
    assert (forged.pq_status, forged.pq_reason, forged.pq_verified) == ("not-checked", "key-untrusted", None)
    assert pins.get(did_of(key)) is None
    ok = check_corroboration_record(record_of(key, genuine), **kw)
    assert ok.ok and (ok.pq_key_source, ok.pq_verified) == ("resolver", True)
    pinned = pins.get(did_of(key))
    assert pinned is not None and pinned.kid == kid_of(genuine)


def test_the_helper_leaves_trust_on_first_use_to_unlisted_sweepers() -> None:
    key, other, signer = ed_key(), ed_key(), pq_signer()
    resolver = pq_issuer_key_resolver({did_of(other): [pub_of(pq_signer())]})
    pins = store()
    tofu = check_corroboration_record(
        record_of(key, signer),
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_trust_inline_pub=True,
        pq_binding_store=pins,
        pq_pin_new=True,
    )
    assert tofu.ok and (tofu.pq_key_source, tofu.pq_verified) == ("inline", None)
    assert pins.get(did_of(key)) is not None


def test_the_helper_holds_several_keys_per_sweeper() -> None:
    key, old, new, attacker = ed_key(), pq_signer("ml-dsa-44"), pq_signer(), pq_signer()
    resolver = pq_issuer_key_resolver({did_of(key): [pub_of(old), pub_of(new)]})
    for signers in ([old], [new], [new, old]):
        result = check_corroboration_record(record_of(key, signers), pq_policy="pq-required", pq_key_resolver=resolver)
        assert result.ok and result.pq_key_source == "resolver"
    assert resolver(did_of(key), "ml-dsa-65", kid_of(new)) == new.public_key_bytes()
    with pytest.raises(PQKeyNotEnrolledError):
        resolver(did_of(key), "ml-dsa-65", kid_of(attacker))
    assert resolver(did_of(ed_key()), "ml-dsa-65", kid_of(new)) is None  # a key is trusted for one sweeper


def test_a_caller_marked_resolver_that_raises_not_enrolled_is_honoured() -> None:
    key, genuine, attacker = ed_key(), pq_signer(), pq_signer()
    keys = {(did_of(key), kid_of(genuine)): genuine.public_key_bytes()}

    def mine(issuer: str, alg: str, kid: str) -> bytes | None:
        found = keys.get((issuer, kid))
        if found is None and issuer == did_of(key):
            raise PQKeyNotEnrolledError(kid)
        return found

    setattr(mine, PQ_ISSUER_AWARE_MARKER, True)
    forged = check_corroboration_record(
        record_of(key, attacker), pq_policy="pq-required", pq_key_resolver=mine, pq_trust_inline_pub=True
    )
    assert not forged.ok and forged.pq_reason == "key-untrusted"
    assert "holds other keys" in forged.pq_detail


@pytest.mark.parametrize(
    ("trusted", "error"),
    [
        ([], TypeError),
        ({"did:key:not-a-key": []}, ValueError),
        ({"did:key:" + "z" * 80: []}, ValueError),
        ("did:key:z6Mk", TypeError),
        ({did_of(b"\x05" * 32): "z6Mk"}, TypeError),
        ({did_of(b"\x05" * 32): [b"raw"]}, ValueError),
        ({did_of(b"\x05" * 32): ["not multibase"]}, ValueError),
        ({did_of(b"\x05" * 32): [did_of(b"\x05" * 32).removeprefix("did:key:")]}, ValueError),  # Ed25519
        ({did_of(b"\x05" * 32): ["z" * 9000]}, ValueError),
    ],
)
def test_the_helper_rejects_a_malformed_map(trusted: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        pq_issuer_key_resolver(trusted)


def test_the_helper_bounds_the_keys_per_sweeper() -> None:
    with pytest.raises(ValueError, match="more than"):
        pq_issuer_key_resolver({did_of(ed_key()): [pub_of(pq_signer())] * 17})
