"""Checks against independent references.

- Ed25519 keys that identify nobody (RFC 8032 section 5.1.3; the eight points of small
  order) verify nothing.
- RFC 9162 inclusion proofs: the tree hash and audit path written here from section
  2.1.1 and 2.1.3.1, every leaf of trees of 1 to 70 leaves.
- COSE_Sign1 receipts (RFC 9052 section 4.4) built here; the inclusion proof sits in
  the unprotected header and is not authenticated by the signature.
- DNS owner names under IDNA 2008 (UTS #46).
- JCS number serialization (RFC 8785 Appendix B).
"""

from __future__ import annotations

import base64
import hashlib
import os

import pytest

cryptography = pytest.importorskip("cryptography")
cbor2 = pytest.importorskip("cbor2")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from sm_divergence import _signing  # noqa: E402
from sm_divergence.discovery import log_receipt as L  # noqa: E402
from sm_divergence.discovery.dns_records import normalize_owner  # noqa: E402

P = 2**255 - 19
SMALL_ORDER_Y = [
    0,
    1,
    0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826,
    0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7,
    P - 1,
    P,
    P + 1,
]
SMALL_ORDER_KEYS = [(y | sign << 255).to_bytes(32, "little") for y in SMALL_ORDER_Y for sign in (0, 1)]
NEUTRAL = (1).to_bytes(32, "little")
CONSTANT_SIGNATURE = base64.b64encode(NEUTRAL + bytes(32)).decode()


# --- Ed25519 keys that identify nobody ------------------------------------------------


def test_fourteen_small_order_encodings_and_non_canonical_keys_are_refused() -> None:
    assert len(set(SMALL_ORDER_KEYS)) == 14
    for key in SMALL_ORDER_KEYS:
        assert _signing.ed25519_key_problem(key) is not None, key.hex()
    for y in (P + 2, P + 3, 2**255 - 1):
        assert _signing.ed25519_key_problem(y.to_bytes(32, "little")) is not None
    for _ in range(50):
        assert _signing.ed25519_key_problem(Ed25519PrivateKey.generate().public_key().public_bytes_raw()) is None
    assert _signing.ed25519_key_problem(bytes(31)) is not None
    assert _signing.ed25519_key_problem("not bytes") is not None


def test_a_constant_signature_no_longer_verifies_under_the_neutral_key() -> None:
    accepted = sum(_signing.verify(NEUTRAL, os.urandom(24), CONSTANT_SIGNATURE) for _ in range(30))
    assert accepted == 0
    # A genuine key and signature still verify.
    sk = Ed25519PrivateKey.generate()
    msg = b"genuine"
    sig = base64.b64encode(sk.sign(msg)).decode()
    assert _signing.verify(sk.public_key().public_bytes_raw(), msg, sig)


def test_a_record_under_a_small_order_did_key_does_not_verify() -> None:
    from sm_divergence.identity.selfdesc import SELF_DESCRIPTION_VERSION, verify_self_description

    bundle = {
        "version": SELF_DESCRIPTION_VERSION,
        "subject": _signing.did_key_from_pubkey(NEUTRAL),
        "seq": 1,
        "aliases": {"REGISTRY": "x"},
        "endpoints": [],
        "signature": CONSTANT_SIGNATURE,
    }
    assert verify_self_description(bundle) is None


# --- RFC 9162 inclusion proofs ------------------------------------------------------------


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _mth(d: list[bytes]) -> bytes:
    if len(d) == 1:
        return _h(b"\x00" + d[0])
    k = _split(len(d))
    return _h(b"\x01" + _mth(d[:k]) + _mth(d[k:]))


def _path(m: int, d: list[bytes]) -> list[bytes]:
    if len(d) == 1:
        return []
    k = _split(len(d))
    if m < k:
        return _path(m, d[:k]) + [_mth(d[k:])]
    return _path(m - k, d[k:]) + [_mth(d[:k])]


def test_inclusion_proofs_match_rfc9162_for_every_leaf_of_trees_up_to_70() -> None:
    for n in range(1, 71):
        leaves = [n.to_bytes(2, "big") + i.to_bytes(2, "big") for i in range(n)]
        root = _mth(leaves)
        for m in range(n):
            proof = _path(m, leaves)
            assert L.root_from_inclusion_proof(L.leaf_hash(leaves[m]), m, n, proof) == root
            if proof:
                with pytest.raises(L.ReceiptError):
                    L.root_from_inclusion_proof(L.leaf_hash(leaves[m]), m, n, proof[:-1])
            with pytest.raises(L.ReceiptError):
                L.root_from_inclusion_proof(L.leaf_hash(leaves[m]), m, n, [*proof, bytes(32)])
            if m + 1 < n:
                try:
                    other = L.root_from_inclusion_proof(L.leaf_hash(leaves[m]), m + 1, n, proof)
                except L.ReceiptError:
                    continue
                assert other != root


def test_interior_node_is_not_a_leaf() -> None:
    # Domain separation (RFC 9162 section 2.1.1): a node presented as a leaf hashes differently.
    left, right = _h(b"\x00x"), _h(b"\x00y")
    assert L.leaf_hash(L.node_hash(left, right)) != _mth([b"x", b"y"])


# --- COSE_Sign1 receipts ------------------------------------------------------------------


def _receipt_parts() -> tuple[ec.EllipticCurvePrivateKey, bytes, dict[str, object]]:
    priv = ec.generate_private_key(ec.SECP256R1())
    spki = priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(spki).digest()[:4]
    encoded = base64.b64encode(b"\x02" + spki).decode()
    line = f"log.example+{kid.hex()}+{encoded}"
    return priv, kid, L.parse_root_keys(line)


def _sign1(priv: ec.EllipticCurvePrivateKey, kid: bytes, payload: bytes, unprotected: dict, alg: int = -7) -> bytes:
    protected = cbor2.dumps({1: alg, 4: kid, 395: 1})
    to_sign = cbor2.dumps(["Signature1", protected, b"", payload])
    r, s = utils.decode_dss_signature(priv.sign(to_sign, ec.ECDSA(hashes.SHA256())))
    return cbor2.dumps(
        cbor2.CBORTag(18, [protected, unprotected, payload, r.to_bytes(32, "big") + s.to_bytes(32, "big")])
    )


def test_receipts_built_from_rfc9052_and_rfc9162_verify() -> None:
    priv, kid, keys = _receipt_parts()
    events = [os.urandom(24) for _ in range(7)]
    root = _mth(events)
    for m in range(7):
        receipt = _sign1(priv, kid, events[m], {396: {-1: 7, -2: m, -3: _path(m, events), -4: root}})
        got = L.verify_receipt(receipt, keys)
        assert (got.payload, got.leaf_index, got.tree_size, got.root_hash) == (events[m], m, 7, root)


def test_the_inclusion_proof_is_not_covered_by_the_signature() -> None:
    """Documented behaviour (module docstring): replacing the unprotected proof with
    a one-leaf tree of the event still verifies, so ``root_hash`` is not a
    commitment the log made."""
    priv, kid, keys = _receipt_parts()
    events = [os.urandom(24) for _ in range(5)]
    receipt = _sign1(priv, kid, events[2], {396: {-1: 5, -2: 2, -3: _path(2, events), -4: _mth(events)}})
    tag = cbor2.loads(receipt)
    parts = list(tag.value)
    parts[1] = {396: {-1: 1, -2: 0, -3: [], -4: _h(b"\x00" + events[2])}}
    swapped = L.verify_receipt(cbor2.dumps(cbor2.CBORTag(18, parts)), keys)
    assert swapped.payload == events[2] and swapped.tree_size == 1
    # The signed part cannot be changed.
    parts = list(tag.value)
    parts[2] = events[3]
    with pytest.raises(L.ReceiptError):
        L.verify_receipt(cbor2.dumps(cbor2.CBORTag(18, parts)), keys)


def test_cose_ed25519_identifier_is_named_and_refused() -> None:
    priv, kid, keys = _receipt_parts()
    receipt = _sign1(priv, kid, b"e", {396: {-1: 1, -2: 0, -3: [], -4: _h(b"\x00e")}}, alg=-19)
    with pytest.raises(L.ReceiptError) as err:
        L.verify_receipt(receipt, keys)
    assert err.value.reason == "alg-not-allowed" and "Ed25519" in str(err.value)


# --- IDNA 2008 owner names ----------------------------------------------------------


@pytest.mark.parametrize(
    "name,expected",
    [
        ("straße.example", "xn--strae-oqa.example"),
        ("faß.de", "xn--fa-hia.de"),
        ("Bücher.Example.", "xn--bcher-kva.example"),
    ],
)
def test_owner_names_use_idna_2008(name: str, expected: str) -> None:
    assert normalize_owner(name) == expected


# --- JCS numbers (RFC 8785 Appendix B) --------------------------------------------------


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (0.0, "0"),
        (-0.0, "0"),
        (5e-324, "5e-324"),
        (1e21, "1e+21"),
        (1e-7, "1e-7"),
        (0.000001, "0.000001"),
        (333333333.3333333, "333333333.3333333"),
        (9007199254740991, "9007199254740991"),
        (295147905179352830000.0, "295147905179352830000"),
    ],
)
def test_jcs_number_serialization(value: float, text: str) -> None:
    pytest.importorskip("jcs")
    assert _signing.canonical({"n": value}) == b'{"n":' + text.encode() + b"}"


# --- RFC 9460 ServiceMode reduction -------------------------------------------------


def test_alias_mode_rows_are_never_a_service_claim() -> None:
    from sm_divergence.discovery.dns_records import SvcbRow, reduce_svcb_rows

    # RFC 9460 section 2.4.2: SvcPriority 0 is AliasMode, which has no SvcParams.
    status, view, _ = reduce_svcb_rows([SvcbRow(priority=0, target="elsewhere.example.")], "agent.example")
    assert status == "error" and view is None
    status, view, _ = reduce_svcb_rows(
        [SvcbRow(priority=0, target="elsewhere.example."), SvcbRow(priority=1, target=".")],
        "agent.example",
        target="service",
    )
    assert status == "present" and view is not None and view.endpoint == "https://agent.example/"


def test_a_row_whose_mandatory_names_an_unknown_key_is_ignored() -> None:
    from sm_divergence.discovery.dns_records import SvcbRow, reduce_svcb_rows

    # RFC 9460 section 8: every key in "mandatory" must be understood, not just one.
    rows = [SvcbRow(priority=1, target=".", port=443, mandatory=(3, 65000))]
    assert reduce_svcb_rows(rows, "agent.example", target="service")[0] == "error"
    rows.append(SvcbRow(priority=2, target=".", port=8443, mandatory=(3,)))
    status, view, _ = reduce_svcb_rows(rows, "agent.example", target="service")
    assert status == "present" and view is not None and view.endpoint == "https://agent.example:8443/"
