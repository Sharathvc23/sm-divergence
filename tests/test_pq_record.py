"""Post-quantum (ML-DSA) signatures on Corroboration Records (SPEC §13.3).

Rules pinned here, and the wrong answer each one excludes:

* A record without ``pq_signer`` is byte-for-byte what it always was.
  Wrong: an empty container, or any new member, on every record.
* A hybrid record verifies under a verifier that ignores the container, and the
  Ed25519 signature and ``record_id`` cover the container.
  Wrong: a legacy verifier rejecting it, or a container that can be swapped.
* The default policy is ``classical``.
  Wrong: a default that rejects a record every earlier release accepts.
* Under ``auto`` / ``pq-required`` a tampered post-quantum signature, a wrong
  key for ``kid`` or an unknown ``alg`` rejects; a stripped container rejects
  under ``pq-required`` (and under ``auto`` once the sweeper is pinned).
  Wrong: accepting because the Ed25519 signature still verifies.
* The key resolver is issuer-aware: a key trusted for sweeper A never verifies
  a record whose sweeper is B. Wrong: "it is one of the trusted keys".
* A pin is written only for an accepted record. Wrong: a rejected record
  leaving a pin behind.
* ``not-checked`` is never reported as ``verified``.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from pq_support import (
    did_of,
    ed_key,
    entry,
    flip_pq_signature,
    forge,
    kid_of,
    pin,
    pq_signer,
    pub_of,
    require_pq,
    reseal,
    resolver_for,
    store,
    sweep,
)

from sm_divergence import (
    PQ_EXTENSION_KEY,
    build_corroboration_record,
    check_corroboration_record,
    pq_signing_input,
    sign_sweep,
    verify_corroboration_record,
)
from sm_divergence._signing import canonical

POLICIES = ("auto", "pq-required")


@pytest.fixture(autouse=True)
def _needs_pq() -> None:
    require_pq()


@pytest.fixture
def key() -> bytes:
    return ed_key()


@pytest.fixture
def pq() -> Any:
    return pq_signer()


def hybrid(key: bytes, signer: Any, **kw: Any) -> dict[str, Any]:
    return build_corroboration_record(sweep(), sweeper_private_key=key, pq_signer=signer, **kw)


# --- issuing ------------------------------------------------------------------


def test_without_pq_signer_the_record_is_unchanged(key: bytes) -> None:
    plain = build_corroboration_record(sweep(), sweeper_private_key=key)
    again = build_corroboration_record(sweep(), sweeper_private_key=key, pq_signer=None)
    assert plain == again and canonical(plain) == canonical(again)
    assert PQ_EXTENSION_KEY not in plain


def test_a_hybrid_record_carries_the_container_and_verifies(key: bytes, pq: Any) -> None:
    record = hybrid(key, pq)
    assert record["version"] == "corroboration/0.4" and record["alg"] == "EdDSA"
    c = record[PQ_EXTENSION_KEY]
    assert c["v"] == 1 and len(c["signatures"]) == 1
    assert entry(record) == {**entry(record), "alg": "ml-dsa-65", "kid": kid_of(pq), "pub": pub_of(pq)}
    for policy in POLICIES:
        result = check_corroboration_record(
            record, pq_policy=policy, pq_key_resolver=resolver_for((record["sweeper"], pq))
        )
        assert result.ok and result.stage == "accepted"
        assert (result.pq_status, result.pq_reason, result.pq_key_source) == ("verified", "verified", "resolver")
        assert result.pq_verified is True and result.classical_ok is True


def test_the_default_policy_ignores_the_container_and_says_so(key: bytes, pq: Any) -> None:
    record = hybrid(key, pq)
    result = check_corroboration_record(record)
    assert result.ok and (result.pq_status, result.pq_reason) == ("not-checked", "policy-classical")
    assert result.pq_present is True and result.pq_verified is None
    # A damaged container does not change what the default accepts: every
    # earlier release accepted such a record too, which is why the default is
    # `classical` and not `auto`.
    broken = forge(record, key, flip_pq_signature)
    assert verify_corroboration_record(broken) is True
    assert verify_corroboration_record(broken, pq_policy="auto") is False


def test_record_id_and_the_ed25519_signature_cover_the_container(key: bytes, pq: Any) -> None:
    record = hybrid(key, pq)
    edited = copy.deepcopy(record)
    flip_pq_signature(edited)  # not resealed: the classical checks must catch it
    assert check_corroboration_record(edited).stage == "record_id"
    removed = copy.deepcopy(record)
    del removed[PQ_EXTENSION_KEY]
    assert check_corroboration_record(removed).stage == "record_id"


def test_a_verifier_that_knows_nothing_of_the_container_accepts_it(key: bytes, pq: Any) -> None:
    # The verification rules of every earlier release, written out: CORR-DIGEST
    # over every member but record_id and signature, Ed25519 over every member
    # but signature. The container is just one more member to them.
    from sm_divergence._signing import corr_digest, pubkey_from_did_key, verify

    record = hybrid(key, pq)
    body = {k: v for k, v in record.items() if k not in ("record_id", "signature")}
    assert corr_digest(body) == record["record_id"]
    signed = {k: v for k, v in record.items() if k != "signature"}
    pub = pubkey_from_did_key(record["sweeper"])
    assert pub is not None and verify(pub, canonical(signed), record["signature"])


def test_the_signing_input_excludes_record_id_signature_and_every_sig(key: bytes, pq: Any) -> None:
    from sm_signing import hybrid_signing_input, strip_signatures

    record = hybrid(key, pq)
    body = {k: v for k, v in record.items() if k not in ("record_id", "signature")}
    body[PQ_EXTENSION_KEY] = strip_signatures(body[PQ_EXTENSION_KEY])
    message = pq_signing_input(record)
    assert message == hybrid_signing_input(canonical(body))
    assert message.startswith(b"sm-signing/hybrid/v1\x00")
    with pytest.raises(ValueError, match="no"):
        pq_signing_input(build_corroboration_record(sweep(), sweeper_private_key=key))


def test_several_signers_and_no_pub(key: bytes) -> None:
    a, b = pq_signer("ml-dsa-65"), pq_signer("ml-dsa-87")
    record = hybrid(key, [a, b], include_pq_pub=False)
    assert [e["alg"] for e in record[PQ_EXTENSION_KEY]["signatures"]] == ["ml-dsa-65", "ml-dsa-87"]
    assert all("pub" not in e for e in record[PQ_EXTENSION_KEY]["signatures"])
    # No key anywhere: auto accepts on Ed25519 and says nothing was checked.
    result = check_corroboration_record(record, pq_policy="auto")
    assert result.ok and (result.pq_status, result.pq_reason) == ("not-checked", "key-unavailable")
    assert not check_corroboration_record(record, pq_policy="pq-required").ok


def test_sign_sweep_gives_every_record_the_container(key: bytes, pq: Any) -> None:
    records = sign_sweep([sweep("a"), sweep("b")], sweeper_private_key=key, pq_signer=pq)
    assert len(records) == 2 and all(PQ_EXTENSION_KEY in r for r in records)
    resolver = resolver_for((did_of(key), pq))
    assert all(verify_corroboration_record(r, pq_policy="pq-required", pq_key_resolver=resolver) for r in records)


def test_include_pq_pub_must_be_a_bool(key: bytes, pq: Any) -> None:
    with pytest.raises(TypeError):
        hybrid(key, pq, include_pq_pub="no")


# --- forgeries: the Ed25519 key is the attacker's ----------------------------


@pytest.mark.parametrize("policy", POLICIES)
def test_a_tampered_pq_signature_rejects(key: bytes, pq: Any, policy: str) -> None:
    forged = forge(hybrid(key, pq), key, flip_pq_signature)
    result = check_corroboration_record(forged, pq_policy=policy, pq_key_resolver=resolver_for((did_of(key), pq)))
    assert not result.ok and result.stage == "pq_signature"
    assert (result.pq_status, result.pq_reason) == ("failed", "bad-signature")
    assert result.classical_ok is True


@pytest.mark.parametrize("policy", POLICIES)
def test_a_tampered_body_under_an_intact_pq_signature_rejects(key: bytes, pq: Any, policy: str) -> None:
    def mutate(r: dict[str, Any]) -> None:
        r["verdict"] = "AGREE"

    forged = forge(hybrid(key, pq), key, mutate)
    result = check_corroboration_record(forged, pq_policy=policy, pq_key_resolver=resolver_for((did_of(key), pq)))
    assert not result.ok and result.pq_reason == "bad-signature"


def test_a_stripped_container(key: bytes, pq: Any) -> None:
    stripped = forge(hybrid(key, pq), key, lambda r: r.pop(PQ_EXTENSION_KEY))
    resolver = resolver_for((did_of(key), pq))
    auto = check_corroboration_record(stripped, pq_policy="auto", pq_key_resolver=resolver)
    assert auto.ok and (auto.pq_present, auto.pq_status, auto.pq_reason) == (False, "not-checked", "no-container")
    required = check_corroboration_record(stripped, pq_policy="pq-required", pq_key_resolver=resolver)
    assert not required.ok and required.stage == "pq_signature" and required.pq_reason == "no-container"
    # Once the sweeper is pinned, auto holds the line too.
    pinned = store()
    pin(pinned, did_of(key), pq)
    held = check_corroboration_record(stripped, pq_policy="auto", pq_binding_store=pinned)
    assert not held.ok and held.pq_pin_required


@pytest.mark.parametrize("policy", POLICIES)
def test_a_wrong_key_for_kid_rejects(key: bytes, pq: Any, policy: str) -> None:
    other = pq_signer()

    def swap_pub(r: dict[str, Any]) -> None:
        entry(r)["pub"] = pub_of(other)

    forged = forge(hybrid(key, pq), key, swap_pub)
    result = check_corroboration_record(forged, pq_policy=policy, pq_trust_inline_pub=True)
    assert not result.ok and result.pq_reason == "kid-mismatch"


@pytest.mark.parametrize("policy", POLICIES)
def test_an_unknown_alg_rejects(key: bytes, pq: Any, policy: str) -> None:
    def rename(r: dict[str, Any]) -> None:
        entry(r)["alg"] = "ml-dsa-99"

    forged = forge(hybrid(key, pq), key, rename)
    result = check_corroboration_record(forged, pq_policy=policy, pq_key_resolver=resolver_for((did_of(key), pq)))
    assert not result.ok and result.pq_reason == "unknown-alg"


@pytest.mark.parametrize("policy", POLICIES)
def test_a_malformed_container_rejects_and_never_raises(key: bytes, pq: Any, policy: str) -> None:
    deep: Any = {}
    for _ in range(200):
        deep = {"x": deep}
    for bad in (None, "text", [], {"v": 2, "signatures": []}, {"v": 1, "signatures": [{}] * 100}, deep):
        forged = forge(hybrid(key, pq), key, lambda r, bad=bad: r.__setitem__(PQ_EXTENSION_KEY, bad))
        result = check_corroboration_record(forged, pq_policy=policy)
        assert not result.ok and result.pq_status == "failed", bad


def test_a_legacy_record_still_passes(key: bytes) -> None:
    legacy = build_corroboration_record(sweep(), sweeper_private_key=key)
    for policy in ("classical", "auto"):
        result = check_corroboration_record(legacy, pq_policy=policy)
        assert result.ok and result.pq_present is False and result.pq_status == "not-checked"
    required = check_corroboration_record(legacy, pq_policy="pq-required")
    assert not required.ok and required.pq_reason == "no-container"


# --- whose key is it ----------------------------------------------------------


@pytest.mark.parametrize("policy", POLICIES)
def test_a_key_trusted_for_one_sweeper_does_not_verify_another(policy: str) -> None:
    key_a, key_b = ed_key(), ed_key()
    pq_a, pq_b = pq_signer(), pq_signer()
    resolver = resolver_for((did_of(key_a), pq_a), (did_of(key_b), pq_b))
    # Sweeper B's record, carrying a valid ML-DSA signature made with A's key.
    record = build_corroboration_record(sweep(), sweeper_private_key=key_b, pq_signer=pq_a)
    result = check_corroboration_record(record, pq_policy=policy, pq_key_resolver=resolver)
    assert not result.ok and result.pq_status == "failed"
    assert result.pq_reason in ("kid-mismatch", "key-conflict")
    # Each sweeper's own record verifies.
    for k, s in ((key_a, pq_a), (key_b, pq_b)):
        own = build_corroboration_record(sweep(), sweeper_private_key=k, pq_signer=s)
        assert verify_corroboration_record(own, pq_policy=policy, pq_key_resolver=resolver)


def test_the_resolver_is_asked_about_the_records_sweeper(key: bytes, pq: Any) -> None:
    asked: list[tuple[str, str, str]] = []

    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        asked.append((issuer, alg, kid))
        return bytes(pq.public_key_bytes())

    assert verify_corroboration_record(hybrid(key, pq), pq_policy="auto", pq_key_resolver=resolver)
    assert asked == [(did_of(key), "ml-dsa-65", kid_of(pq))]


def test_an_inline_key_alone_is_not_trusted_under_pq_required(key: bytes) -> None:
    attacker = pq_signer()
    record = hybrid(key, attacker)  # whoever holds the Ed25519 key chose this ML-DSA key
    required = check_corroboration_record(record, pq_policy="pq-required")
    assert not required.ok and (required.pq_status, required.pq_reason) == ("not-checked", "key-untrusted")
    assert required.pq_key_source == "inline"
    opted_in = check_corroboration_record(record, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert opted_in.ok and opted_in.pq_key_source == "inline"
    # Under auto an inline key counts, and the result says where it came from.
    auto = check_corroboration_record(record, pq_policy="auto")
    assert auto.ok and (auto.pq_status, auto.pq_key_source) == ("verified", "inline")


def test_a_resolver_that_raises_rejects_without_raising(key: bytes, pq: Any) -> None:
    def broken(issuer: str, alg: str, kid: str) -> bytes | None:
        raise OSError("key service down")

    result = check_corroboration_record(hybrid(key, pq), pq_policy="auto", pq_key_resolver=broken)
    assert not result.ok and result.pq_reason == "resolver-error"


# --- pins ---------------------------------------------------------------------


def test_verification_never_pins_unless_asked(key: bytes, pq: Any) -> None:
    pins = store()
    record = hybrid(key, pq)
    resolver = resolver_for((did_of(key), pq))
    assert verify_corroboration_record(record, pq_policy="auto", pq_key_resolver=resolver, pq_binding_store=pins)
    assert pins.get(did_of(key)) is None
    assert verify_corroboration_record(
        record, pq_policy="auto", pq_key_resolver=resolver, pq_binding_store=pins, pq_pin_new=True
    )
    pinned = pins.get(did_of(key))
    assert pinned is not None and pinned.kid == kid_of(pq)
    # From now on the pinned key is required, under auto too.
    other = hybrid(key, pq_signer())
    result = check_corroboration_record(other, pq_policy="auto", pq_binding_store=pins)
    assert not result.ok and result.pq_reason == "binding-mismatch" and result.pq_pin_required


@pytest.mark.parametrize(
    ("label", "spoil", "trusted"),
    [
        ("untrusted sweeper", lambda r, k: r, "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"),
        ("record_id", lambda r, k: r.__setitem__("verdict", "AGREE") or r, None),
        ("ed25519 signature", lambda r, k: r.__setitem__("signature", r["signature"][::-1]) or r, None),
        ("pq signature", lambda r, k: forge(r, k, flip_pq_signature), None),
        ("version", lambda r, k: reseal({**r, "version": "corroboration/9.9"}, k), None),
    ],
)
def test_a_rejected_record_leaves_no_pin(key: bytes, pq: Any, label: str, spoil: Any, trusted: str | None) -> None:
    # With a resolver that vouches for the key, so that the unspoiled record
    # does pin: without it nothing would pin and this test would prove nothing.
    resolver = resolver_for((did_of(key), pq))
    kwargs: dict[str, Any] = {"pq_policy": "auto", "pq_key_resolver": resolver, "pq_pin_new": True}
    control = store()
    assert check_corroboration_record(hybrid(key, pq), pq_binding_store=control, **kwargs).ok
    assert control.get(did_of(key)) is not None
    pins = store()
    record = spoil(hybrid(key, pq), key)
    result = check_corroboration_record(record, trusted_sweeper=trusted, pq_binding_store=pins, **kwargs)
    assert not result.ok, label
    assert pins.get(did_of(key)) is None, label


# --- caller mistakes raise; hostile records do not ---------------------------


def test_arguments_that_are_programming_errors_raise(key: bytes, pq: Any) -> None:
    record = hybrid(key, pq)
    with pytest.raises(ValueError, match="unknown pq_policy"):
        check_corroboration_record(record, pq_policy="lenient")
    with pytest.raises(ValueError, match="no effect"):
        check_corroboration_record(record, pq_key_resolver=resolver_for())
    with pytest.raises(ValueError, match="no effect"):
        check_corroboration_record(record, pq_binding_store=store())
    with pytest.raises(ValueError, match="nowhere to pin"):
        check_corroboration_record(record, pq_policy="auto", pq_pin_new=True)
    with pytest.raises(TypeError):
        check_corroboration_record(record, pq_policy="auto", pq_trust_inline_pub=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        check_corroboration_record(record, pq_policy="auto", pq_key_resolver="not callable")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        check_corroboration_record(record, pq_policy="auto", pq_binding_store=object())  # type: ignore[arg-type]


@pytest.mark.parametrize("policy", ("classical", *POLICIES))
def test_hostile_records_are_rejected_never_raised(key: bytes, pq: Any, policy: str) -> None:
    record = hybrid(key, pq)
    deep: Any = []
    for _ in range(5000):
        deep = [deep]
    hostile: list[Any] = [
        None,
        [],
        "text",
        {**record, "sweeper": 7},
        {**record, "sweeper": "did:key:z" + "1" * 100_000},
        {**record, "signature": "A" * 100_000},
        {**record, "record_id": None},
        {**record, "claims": deep},
    ]
    for bad in hostile:
        assert not check_corroboration_record(bad, pq_policy=policy).ok
