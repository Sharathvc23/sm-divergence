"""Algorithm allow-lists for the formats this library only verifies (SPEC §13.2).

A log's COSE_Sign1 receipt and status token, and the did:key-signed record
behind the verified-DID adapter, are other people's formats. Their single
hard-coded algorithm became an allow-list whose default is exactly what was
accepted before. Rules pinned here, and the wrong answer each excludes:

* the default accepts what it accepted before, and nothing else.
  Wrong: a widened default.
* an object signed with any other algorithm is refused with a reason that
  names it. Wrong: a crash, a generic failure, or a silent pass.
* an allow-list naming an algorithm the verifier cannot check is a caller error
  at configuration time. Wrong: accepting it and then never verifying, or
  inventing post-quantum support for someone else's format.
* identifiers are bounded before they are decoded.
"""

from __future__ import annotations

import base64
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from sm_resolver import OUTCOME_UNVERIFIABLE
from test_log_receipt import KEY, KEYS, NOW, outcome_of, receipt, sign, status_token, verified

from sm_divergence import _signing
from sm_divergence.algs import (
    DEFAULT_RECEIPT_ALGS,
    DEFAULT_SIGNED_RECORD_ALGS,
    RECEIPT_SUPPORTED_ALGS,
    SIGNED_RECORD_SUPPORTED_ALGS,
)
from sm_divergence.discovery import (
    AnsLogResolver,
    ReceiptError,
    signed_record_adapter,
    verified_did,
    verify_receipt,
    verify_signed_record,
    verify_status_token,
)

# --- COSE: log receipts and status tokens -------------------------------------


def test_the_default_is_es256_as_before() -> None:
    assert DEFAULT_RECEIPT_ALGS == RECEIPT_SUPPORTED_ALGS == frozenset({-7})
    assert verify_receipt(receipt(), KEYS).payload
    assert verify_receipt(receipt(), KEYS, allowed_algs=[-7]).payload
    assert verify_status_token(status_token(), KEYS, now=NOW).status == "ACTIVE"


@pytest.mark.parametrize(
    ("protected", "reason", "named"),
    [
        ({1: -49}, "alg-not-allowed", "-49 (ML-DSA-65)"),
        ({1: -8}, "alg-not-allowed", "-8 (EdDSA)"),
        ({1: -35}, "alg-unknown", "-35"),
        ({1: "ES256"}, "alg-unknown", "'ES256'"),
        ({1: True}, "alg-unknown", "True"),
        ({1: None}, "alg-missing", "names no algorithm"),
    ],
)
def test_another_algorithm_is_refused_with_a_reason_that_names_it(
    protected: dict[int, object], reason: str, named: str
) -> None:
    with pytest.raises(ReceiptError) as info:
        verify_receipt(receipt(protected=protected), KEYS)
    assert info.value.reason == reason
    assert named in str(info.value) and "not ES256" in str(info.value)


def test_a_status_token_naming_another_algorithm_is_refused() -> None:
    import cbor2

    token = list(cbor2.loads(status_token()).value)
    protected = cbor2.loads(token[0])
    protected[1] = -50
    token[0] = cbor2.dumps(protected)
    with pytest.raises(ReceiptError) as info:
        verify_status_token(cbor2.dumps(cbor2.CBORTag(18, token)), KEYS, now=NOW)
    assert info.value.reason == "alg-not-allowed" and "ML-DSA-87" in str(info.value)


def test_other_failures_keep_the_generic_reason() -> None:
    with pytest.raises(ReceiptError) as info:
        verify_receipt(receipt(signature=b"\x01" * 64), KEYS)
    assert info.value.reason == "invalid"


@pytest.mark.parametrize("allowed", [[-49], [-8, -7], [], ["ES256"], [True]])
def test_an_allow_list_the_verifier_cannot_honour_is_a_caller_error(allowed: list[object]) -> None:
    with pytest.raises(ValueError):
        verify_receipt(receipt(), KEYS, allowed_algs=allowed)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        verify_status_token(status_token(), KEYS, now=NOW, allowed_algs=allowed)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AnsLogResolver("https://log.example", agent_id_for=lambda a: a, allowed_algs=allowed)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_the_log_resolver_classifies_another_algorithm_as_unverifiable() -> None:
    assert (await outcome_of(verified(allowed_algs=[-7])))[0] == "present"
    bad = receipt(protected={1: -49})
    assert await outcome_of(verified(receipt_response=bad)) == ("error", None, OUTCOME_UNVERIFIABLE)


# --- JOSE names: did:key-signed records ---------------------------------------


def _ed() -> bytes:
    return Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def _attestation(key: bytes, **record: object) -> dict[str, object]:
    body = {"agent_id": "a1", "did": _signing.did_key_from_pubkey(_signing.public_from_private(key)), **record}
    return {"record": body, "sig": _signing.sign(key, _signing.canonical(body))}


def _did_key(multicodec: bytes, size: int) -> str:
    import base58

    return "did:key:z" + base58.b58encode(multicodec + b"\x01" * size).decode()


def test_signed_record_default_is_what_was_accepted_before() -> None:
    assert DEFAULT_SIGNED_RECORD_ALGS == SIGNED_RECORD_SUPPORTED_ALGS == frozenset({"EdDSA"})
    att = _attestation(_ed())
    check = verify_signed_record(att)
    assert check.ok and check.reason == "verified" and check.alg == "EdDSA"
    assert verified_did(att) == check.did


@pytest.mark.parametrize(
    ("multicodec", "size", "named"),
    [
        (b"\x80\x24", 33, "ES256"),  # P-256
        (b"\xe7\x01", 33, "ES256K"),  # secp256k1
        (b"\x90\x24", 1312, "ML-DSA-44"),
        (b"\x91\x24", 1952, "ML-DSA-65"),
        (b"\x92\x24", 2592, "ML-DSA-87"),
    ],
)
def test_a_did_key_of_another_type_is_refused_and_named(multicodec: bytes, size: int, named: str) -> None:
    did = _did_key(multicodec, size)
    assert len(did) <= _signing.MAX_DID_KEY_CHARS
    att = {"record": {"agent_id": "a1", "did": did}, "sig": base64.b64encode(b"\x00" * 64).decode()}
    check = verify_signed_record(att)
    assert not check.ok and (check.reason, check.alg) == ("alg-unsupported", named)
    assert verified_did(att) is None  # unchanged: no DID enters the comparison


@pytest.mark.parametrize(
    ("attestation", "reason"),
    [
        (None, "malformed"),
        ({"record": {"did": 7}, "sig": "x"}, "malformed"),
        ({"record": {"did": "did:web:example.com"}, "sig": "x"}, "not-did-key"),
        ({"record": {"did": "did:key:z" + "2" * 100_000}, "sig": "x"}, "not-did-key"),
    ],
)
def test_malformed_signed_records_say_why(attestation: object, reason: str) -> None:
    assert verify_signed_record(attestation).reason == reason


def test_a_record_too_deep_to_canonicalize_is_refused_not_raised() -> None:
    deep: list[object] = []
    for _ in range(5000):
        deep = [deep]
    att = _attestation(_ed())
    att["record"] = {**att["record"], "x": deep}  # type: ignore[dict-item]
    assert verify_signed_record(att).reason == "malformed"
    assert verified_did(att) is None


def test_a_bad_signature_is_reported_as_such() -> None:
    att = _attestation(_ed())
    att["record"] = {**att["record"], "endpoint": "https://elsewhere.example"}  # type: ignore[dict-item]
    assert verify_signed_record(att).reason == "bad-signature"


@pytest.mark.parametrize("allowed", [["ML-DSA-65"], ["EdDSA", "ES256"], [], [b"EdDSA"]])
def test_a_signed_record_allow_list_the_verifier_cannot_honour_is_a_caller_error(allowed: list[object]) -> None:
    with pytest.raises(ValueError):
        verify_signed_record(_attestation(_ed()), allowed_algs=allowed)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        signed_record_adapter(allowed_algs=allowed)  # type: ignore[arg-type]


# --- bounds before decoding ---------------------------------------------------


def test_identifiers_are_bounded_before_they_are_decoded() -> None:
    huge = "did:key:z" + "2" * 1_000_000
    started = time.monotonic()
    assert _signing.pubkey_from_did_key(huge) is None
    assert _signing.alg_from_did_key(huge) is None
    assert _signing.did_key_alg_name(huge) is None
    assert time.monotonic() - started < 1.0
    pub = _signing.public_from_private(_ed())
    assert _signing.verify(pub, b"m", "A" * (_signing.MAX_SIGNATURE_CHARS + 1)) is False
    assert _signing.verify(pub, b"m", None) is False  # type: ignore[arg-type]


def test_the_bounds_do_not_change_what_an_ed25519_did_key_decodes_to() -> None:
    key = _ed()
    did = _signing.did_key_from_pubkey(_signing.public_from_private(key))
    assert _signing.pubkey_from_did_key(did) == _signing.public_from_private(key)
    assert _signing.alg_from_did_key(did) == _signing.did_key_alg_name(did) == "EdDSA"


# --- what this release refuses that earlier releases accepted -----------------
#
# Exactly two kinds of input, both non-canonical encodings no conforming signer
# emits (SPEC §13.2). Each is pinned here so that the list in the SPEC and the
# CHANGELOG stays the list the code implements.


def test_a_cose_algorithm_written_as_the_float_minus_7_is_refused() -> None:
    import cbor2

    with pytest.raises(ReceiptError) as info:
        verify_receipt(receipt(protected={1: -7.0}), KEYS)
    assert info.value.reason == "alg-unknown"

    token = list(cbor2.loads(status_token()).value)
    protected = cbor2.loads(token[0])
    protected[1] = -7.0
    token[0] = cbor2.dumps(protected)
    token[3] = sign(KEY, token[0], token[2])  # validly signed: only the algorithm decides
    with pytest.raises(ReceiptError) as info:
        verify_status_token(cbor2.dumps(cbor2.CBORTag(18, token)), KEYS, now=NOW)
    assert info.value.reason == "alg-unknown"


def test_an_ed25519_signature_padded_past_the_bound_is_refused() -> None:
    from sm_resolver import Claim, SweepResult

    from sm_divergence import build_corroboration_record, verify_corroboration_record
    from sm_divergence.discovery.views import RecordView

    key = _ed()
    # Base64 decoding ignores characters outside its alphabet, so a valid
    # signature with such characters in front decodes to the same 64 bytes.
    pad = "!" * _signing.MAX_SIGNATURE_CHARS

    attestation = _attestation(key)
    assert verify_signed_record(attestation).ok
    padded = {**attestation, "sig": pad + str(attestation["sig"])}
    assert verify_signed_record(padded).reason == "bad-signature"

    result = SweepResult(
        "x", "AGREE", 1_751_600_000.0, 60.0, [Claim("r", None, "present", RecordView(), 1.0, "present")], []
    )
    record = build_corroboration_record(result, sweeper_private_key=key)
    assert verify_corroboration_record(record)
    assert not verify_corroboration_record({**record, "signature": pad + record["signature"]})
