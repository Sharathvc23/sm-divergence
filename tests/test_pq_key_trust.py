"""Whose ML-DSA key verifies a record, and which keys may be pinned (SPEC §13.3).

These use a key resolver indexed by sweeper AND ``kid`` (``resolver_by_kid``),
the shape the README shows. It answers ``None`` for a key it does not hold, which
is where the rules below matter. Rules pinned here, and the wrong answer each
one excludes:

* An unknown key is not an inline key. When a resolver was supplied and holds no
  key for this sweeper's ``kid``, a signature that verifies only under the
  record's own ``pub`` is ``not-checked`` / ``key-untrusted`` under ``auto`` and
  rejected under ``pq-required``, unless ``pq_trust_inline_pub=True``.
  Wrong: falling back to ``pub`` as if no resolver had been given, and reporting
  ``verified`` for a key that whoever forged the Ed25519 signature chose.
* Never pin an inline-only key. ``pq_pin_new`` writes a pin only when every
  entry verified under a key the verifier vouches for (resolver or pin), or
  under ``pub`` with ``pq_trust_inline_pub=True`` (trust on first use).
  Wrong: an Ed25519 forger pinning their own ML-DSA key and locking the real
  sweeper out.
* A record carrying two keys (a rotation) verifies when both are trusted.
  Wrong: a resolver shape that can only answer with one key per sweeper.
"""

from __future__ import annotations

from typing import Any

import pytest
from pq_support import (
    did_of,
    ed_key,
    kid_of,
    pq_signer,
    pub_of,
    require_pq,
    resolver_by_kid,
    resolver_for,
    store,
    sweep,
)

from sm_divergence import build_corroboration_record, check_corroboration_record, pq_issuer_key_resolver

POLICIES = ("auto", "pq-required")


@pytest.fixture(autouse=True)
def _needs_pq() -> None:
    require_pq()


def record_of(ed: bytes, signers: Any, **kw: Any) -> dict[str, Any]:
    return build_corroboration_record(sweep(), sweeper_private_key=ed, pq_signer=signers, **kw)


# --- an unknown key is not an inline key --------------------------------------


def test_b_signed_with_as_key_is_never_verified() -> None:
    key_a, key_b = ed_key(), ed_key()
    pq_a, pq_b = pq_signer(), pq_signer()
    resolver = resolver_by_kid((did_of(key_a), pq_a), (did_of(key_b), pq_b))
    # Sweeper B's record, carrying a valid ML-DSA signature made with A's key and
    # A's key in `pub`. The resolver holds A's key for A only, so for (B, kid_A)
    # it answers None.
    record = record_of(key_b, pq_a)

    auto = check_corroboration_record(record, pq_policy="auto", pq_key_resolver=resolver)
    assert auto.ok and auto.classical_ok  # resting on Ed25519 alone, as with no container
    assert (auto.pq_status, auto.pq_reason, auto.pq_key_source) == ("not-checked", "key-untrusted", "inline")
    assert auto.pq_verified is None

    required = check_corroboration_record(record, pq_policy="pq-required", pq_key_resolver=resolver)
    assert not required.ok and required.stage == "pq_signature"
    assert (required.pq_status, required.pq_reason) == ("not-checked", "key-untrusted")

    # Each sweeper's own record verifies under its own key, under both policies.
    for ed, signer in ((key_a, pq_a), (key_b, pq_b)):
        for policy in POLICIES:
            own = check_corroboration_record(record_of(ed, signer), pq_policy=policy, pq_key_resolver=resolver)
            assert own.ok and (own.pq_status, own.pq_key_source) == ("verified", "resolver"), policy


@pytest.mark.parametrize("include_pub", (True, False))
def test_an_attackers_own_key_in_pub_is_never_verified(include_pub: bool) -> None:
    key = ed_key()
    genuine, attacker = pq_signer(), pq_signer()
    resolver = resolver_by_kid((did_of(key), genuine))
    # Whoever holds (or has broken) the sweeper's Ed25519 key signs a record with
    # an ML-DSA key of their own.
    forged = record_of(key, attacker, include_pq_pub=include_pub)

    auto = check_corroboration_record(forged, pq_policy="auto", pq_key_resolver=resolver)
    assert auto.ok and auto.pq_status == "not-checked" and auto.pq_verified is None
    assert auto.pq_reason == ("key-untrusted" if include_pub else "key-unavailable")

    required = check_corroboration_record(forged, pq_policy="pq-required", pq_key_resolver=resolver)
    assert not required.ok and required.pq_status == "not-checked"

    for policy in POLICIES:
        ok = check_corroboration_record(record_of(key, genuine), pq_policy=policy, pq_key_resolver=resolver)
        assert ok.ok and (ok.pq_status, ok.pq_key_source) == ("verified", "resolver"), policy


def test_trust_inline_pub_is_the_explicit_way_to_count_an_unknown_key() -> None:
    key, other = ed_key(), ed_key()
    known, unknown = pq_signer(), pq_signer()
    record = record_of(key, unknown)
    # A resolver that is not marked issuer-aware cannot say whether the sweeper is
    # enrolled, so trust on first use with it is refused outright.
    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        check_corroboration_record(
            record, pq_policy="auto", pq_key_resolver=resolver_by_kid((did_of(key), known)), pq_trust_inline_pub=True
        )
    # An issuer-aware resolver that lists the sweeper refuses the record's own key.
    enrolled = pq_issuer_key_resolver({did_of(key): [pub_of(known)]})
    # One that does not list it leaves the sweeper to trust on first use.
    elsewhere = pq_issuer_key_resolver({did_of(other): [pub_of(known)]})
    for policy in POLICIES:
        result = check_corroboration_record(
            record, pq_policy=policy, pq_key_resolver=enrolled, pq_trust_inline_pub=True
        )
        assert (result.ok, result.pq_status, result.pq_reason) == (
            policy == "auto",
            "not-checked",
            "key-untrusted",
        ), policy
        result = check_corroboration_record(
            record, pq_policy=policy, pq_key_resolver=elsewhere, pq_trust_inline_pub=True
        )
        assert result.ok and (result.pq_status, result.pq_key_source) == ("verified", "inline"), policy
        assert result.pq_verified is None  # an inline-only key is never "verified by a trusted key"


def test_without_a_resolver_auto_still_reports_an_inline_key_as_such() -> None:
    # No resolver was given, so nothing said the key is unknown: `auto` checks
    # the signature under `pub` and says that is where the key came from.
    record = record_of(ed_key(), pq_signer())
    result = check_corroboration_record(record, pq_policy="auto")
    assert result.ok and (result.pq_status, result.pq_key_source) == ("verified", "inline")


def test_an_issuer_keyed_resolver_still_rejects_another_sweepers_key() -> None:
    key_a, key_b = ed_key(), ed_key()
    pq_a, pq_b = pq_signer(), pq_signer()
    resolver = resolver_for((did_of(key_a), pq_a), (did_of(key_b), pq_b))
    record = record_of(key_b, pq_a)
    for policy in POLICIES:
        result = check_corroboration_record(record, pq_policy=policy, pq_key_resolver=resolver)
        assert not result.ok and result.pq_reason in ("kid-mismatch", "key-conflict"), policy


# --- never pin an inline-only key ----------------------------------------------


def test_the_four_steps_of_pinning_without_a_resolver() -> None:
    key = ed_key()
    genuine, attacker = pq_signer(), pq_signer()
    pins = store()
    # 1. A forged record with the attacker's `pub`, under auto with pq_pin_new:
    #    accepted (auto, nothing vouches against it) but no pin is written.
    forged = record_of(key, attacker)
    result = check_corroboration_record(forged, pq_policy="auto", pq_binding_store=pins, pq_pin_new=True)
    assert result.ok and pins.get(did_of(key)) is None
    assert "no pin was written" in result.pq_detail
    # 2. The genuine record is still accepted, and does not pin either.
    genuine_record = record_of(key, genuine)
    result = check_corroboration_record(genuine_record, pq_policy="auto", pq_binding_store=pins, pq_pin_new=True)
    assert result.ok and pins.get(did_of(key)) is None
    # 3. With pq_trust_inline_pub=True the pin is written: trust on first use.
    result = check_corroboration_record(
        genuine_record, pq_policy="auto", pq_binding_store=pins, pq_pin_new=True, pq_trust_inline_pub=True
    )
    pinned = pins.get(did_of(key))
    assert result.ok and pinned is not None and pinned.kid == kid_of(genuine)
    # 4. From then on the forged record is rejected, under auto too.
    after = check_corroboration_record(forged, pq_policy="auto", pq_binding_store=pins)
    assert not after.ok and after.pq_reason == "binding-mismatch" and after.pq_pin_required


def test_with_a_resolver_only_the_resolvers_key_is_pinned() -> None:
    key = ed_key()
    genuine, attacker = pq_signer(), pq_signer()
    resolver = resolver_by_kid((did_of(key), genuine))
    pins = store()
    kwargs: dict[str, Any] = {"pq_policy": "auto", "pq_key_resolver": resolver, "pq_binding_store": pins}
    forged = check_corroboration_record(record_of(key, attacker), pq_pin_new=True, **kwargs)
    assert forged.ok and forged.pq_reason == "key-untrusted" and pins.get(did_of(key)) is None
    genuine_result = check_corroboration_record(record_of(key, genuine), pq_pin_new=True, **kwargs)
    pinned = pins.get(did_of(key))
    assert genuine_result.ok and genuine_result.pq_key_source == "resolver"
    assert pinned is not None and pinned.kid == kid_of(genuine)


@pytest.mark.parametrize("policy", POLICIES)
def test_trust_inline_pub_pins_an_unknown_key_only_when_asked(policy: str) -> None:
    key, other = ed_key(), ed_key()
    known, unknown = pq_signer(), pq_signer()
    resolver = pq_issuer_key_resolver({did_of(other): [pub_of(known)]})  # knows nothing of this sweeper
    record = record_of(key, unknown)
    pins = store()
    kwargs: dict[str, Any] = {"pq_policy": policy, "pq_key_resolver": resolver, "pq_binding_store": pins}
    check_corroboration_record(record, pq_pin_new=True, **kwargs)
    assert pins.get(did_of(key)) is None
    result = check_corroboration_record(record, pq_pin_new=True, pq_trust_inline_pub=True, **kwargs)
    pinned = pins.get(did_of(key))
    assert result.ok and pinned is not None and pinned.kid == kid_of(unknown)


@pytest.mark.parametrize("policy", POLICIES)
def test_trust_inline_pub_never_pins_over_an_enrolled_sweeper(policy: str) -> None:
    key = ed_key()
    known, unknown = pq_signer(), pq_signer()
    resolver = pq_issuer_key_resolver({did_of(key): [pub_of(known)]})
    pins = store()
    result = check_corroboration_record(
        record_of(key, unknown),
        pq_policy=policy,
        pq_key_resolver=resolver,
        pq_binding_store=pins,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    assert result.pq_reason == "key-untrusted" and "holds other keys" in result.pq_detail
    assert pins.get(did_of(key)) is None


# --- several keys ---------------------------------------------------------------


@pytest.mark.parametrize("policy", POLICIES)
def test_a_record_with_two_trusted_keys_verifies(policy: str) -> None:
    key = ed_key()
    pq65, pq44 = pq_signer("ml-dsa-65"), pq_signer("ml-dsa-44")
    record = record_of(key, [pq65, pq44])
    resolver = resolver_by_kid((did_of(key), pq65), (did_of(key), pq44))
    pins = store()
    result = check_corroboration_record(
        record, pq_policy=policy, pq_key_resolver=resolver, pq_binding_store=pins, pq_pin_new=True
    )
    assert result.ok and (result.pq_status, result.pq_key_source) == ("verified", "resolver")
    pinned = pins.get(did_of(key))
    assert pinned is not None and pinned.kid == kid_of(pq65)  # the strongest suite present
    # A resolver that holds one key per sweeper cannot verify such a record.
    single = resolver_for((did_of(key), pq65))
    assert not check_corroboration_record(record, pq_policy=policy, pq_key_resolver=single).ok


def test_a_record_with_one_trusted_and_one_unknown_key() -> None:
    key = ed_key()
    pq65, pq44 = pq_signer("ml-dsa-65"), pq_signer("ml-dsa-44")
    record = record_of(key, [pq65, pq44])
    resolver = resolver_by_kid((did_of(key), pq65))  # the ML-DSA-44 key is unknown
    for policy in POLICIES:
        pins = store()
        result = check_corroboration_record(
            record, pq_policy=policy, pq_key_resolver=resolver, pq_binding_store=pins, pq_pin_new=True
        )
        # Verified on the trusted key; not pinned, because one entry rests on
        # its own `pub` only.
        assert result.ok and (result.pq_status, result.pq_key_source) == ("verified", "resolver"), policy
        assert pins.get(did_of(key)) is None, policy
