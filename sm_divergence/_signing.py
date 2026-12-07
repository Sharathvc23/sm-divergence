"""Shared Ed25519 / ``did:key`` / JCS primitives — the self-certifying substrate.

Used by the discovery layer's verified-DID adapter and the identity layer's
self-description. Behind the ``attestation`` extra (``cryptography``, ``base58``,
``jcs``); every function raises a clear error if the extra is absent, so the base
install still runs the crypto-free checks (omission, endpoint, multibase key).

A ``did:key`` *is* the public key, so everything here verifies offline — no
network, no external trust.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

try:
    import base58
    import jcs  # type: ignore[import-untyped]
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - exercised only without the extra
    _HAVE_CRYPTO = False

_ED25519_MULTICODEC = b"\xed\x01"

# Bounds applied to text taken from an object BEFORE it is decoded. Base58
# decoding is quadratic in the input length, so an unbounded identifier is a
# cheap way to make a verifier spin. No string longer than MAX_DID_KEY_CHARS
# decodes to a 34-byte Ed25519 key (extra length can only be leading zero bytes),
# so that bound refuses nothing an earlier release accepted. The signature bound
# does: base64 decoding here ignores characters outside the alphabet, so earlier
# releases accepted a valid 88-character signature padded with any number of
# them. No conforming signer emits that, and it is refused now (SPEC §13.2). The did:key bound
# is wide enough for every key type the did:key method registers, including the
# ML-DSA ones, so a key of another type is still recognised and named.
MAX_DID_KEY_CHARS = len("did:key:") + 4096
MAX_SIGNATURE_CHARS = 8192
_EXTRA = "requires the 'attestation' extra: pip install sm-divergence[attestation]"


def _require() -> None:
    if not _HAVE_CRYPTO:
        raise RuntimeError(_EXTRA)


def canonical(obj: Mapping[str, Any]) -> bytes:
    """RFC 8785 (JCS) canonical bytes — byte-identical for signer and verifier."""
    _require()
    result: bytes = jcs.canonicalize(obj)
    return result


def corr_digest(obj: Mapping[str, Any]) -> str:
    """CORR-DIGEST — ``lowercase-hex(SHA-256(JCS(obj)))`` (draft §2). The content
    address of a value; a verifier recomputes it. Values in digest-bearing fields
    MUST NOT be JSON floats, so callers stamp integer timestamps/windows."""
    return hashlib.sha256(canonical(obj)).hexdigest()


def rfc3339(observed_at: float) -> str:
    """An epoch-seconds instant as RFC 3339 UTC with a ``Z`` suffix, truncated to
    whole seconds (no float appears in the record)."""
    return datetime.fromtimestamp(int(observed_at), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# The signature algorithm, named with its JOSE/COSE identifier. A did:key already
# encodes the key type in its multicodec prefix, so the algorithm was always
# discoverable; naming it makes a verifier's obligation explicit and makes adding
# a second algorithm a change a reader can see.
ALG_ED25519 = "EdDSA"

# Multicodec prefix -> algorithm. Extending this is how a second algorithm is
# introduced: the prefix identifies the key type, so a record cannot claim one
# algorithm while carrying a key for another.
_ALG_BY_MULTICODEC: dict[bytes, str] = {_ED25519_MULTICODEC: ALG_ED25519}

# Key types a did:key can carry that this library does NOT verify with, named by
# the JOSE algorithm a signature under them would use (RFC 7518, RFC 8812, RFC
# 9964). Used only to say precisely why a key was refused; never to verify.
# Multicodec values are the varint encodings of the official table entries.
_UNSUPPORTED_BY_MULTICODEC: dict[bytes, str] = {
    b"\x80\x24": "ES256",  # 0x1200 p256-pub
    b"\x81\x24": "ES384",  # 0x1201 p384-pub
    b"\xe7\x01": "ES256K",  # 0xe7 secp256k1-pub
    b"\x90\x24": "ML-DSA-44",  # 0x1210 mldsa-44-pub
    b"\x91\x24": "ML-DSA-65",  # 0x1211 mldsa-65-pub
    b"\x92\x24": "ML-DSA-87",  # 0x1212 mldsa-87-pub
}


def _did_key_bytes(did: object) -> bytes | None:
    """The multicodec-prefixed key bytes of a ``did:key``, or None. Bounded
    before decoding; never raises."""
    if not isinstance(did, str) or len(did) > MAX_DID_KEY_CHARS or not did.startswith("did:key:z"):
        return None
    try:
        return bytes(base58.b58decode(did[len("did:key:z") :]))
    except Exception:
        return None


def did_key_alg_name(did: object) -> str | None:
    """The JOSE name of the algorithm a ``did:key``'s key type implies, whether
    or not this library verifies with it (``EdDSA``, ``ES256``, ``ML-DSA-65``,
    ...), or None when the key type is not recognised. For reporting only: the
    algorithm a signature is actually checked with comes from
    :func:`alg_from_did_key`."""
    _require()
    raw = _did_key_bytes(did)
    if raw is None:
        return None
    prefix = raw[:2]
    return _ALG_BY_MULTICODEC.get(prefix) or _UNSUPPORTED_BY_MULTICODEC.get(prefix)


def alg_from_did_key(did: str) -> str | None:
    """The signature algorithm the ``did:key`` implies, or None if unrecognised.

    This is what makes an ``alg`` member safe. A verifier that reads ``alg`` and
    trusts it has gained a downgrade vector, not agility: the record could claim
    one algorithm while the signature was made with another. The key type is
    authoritative and ``alg`` must agree with it.
    """
    _require()
    raw = _did_key_bytes(did)
    if raw is None:
        return None
    return _ALG_BY_MULTICODEC.get(raw[:2])


def pubkey_from_did_key(did: str) -> bytes | None:
    """The 32-byte Ed25519 public key a ``did:key`` encodes, or None."""
    _require()
    raw = _did_key_bytes(did)
    if raw is None:
        return None
    if len(raw) != 34 or raw[:2] != _ED25519_MULTICODEC:
        return None
    return bytes(raw[2:])


def did_key_from_pubkey(pubkey: bytes) -> str:
    """The ``did:key`` for an Ed25519 public key (multicodec + base58btc)."""
    _require()
    encoded: str = base58.b58encode(_ED25519_MULTICODEC + pubkey).decode()
    return "did:key:z" + encoded


def public_from_private(private_key: bytes) -> bytes:
    """The 32-byte Ed25519 public key for a 32-byte private key."""
    _require()
    pub: bytes = (
        Ed25519PrivateKey.from_private_bytes(private_key).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    return pub


def sign(private_key: bytes, message: bytes) -> str:
    """Base64 Ed25519 signature over ``message`` with a 32-byte private key."""
    _require()
    return base64.b64encode(Ed25519PrivateKey.from_private_bytes(private_key).sign(message)).decode()


#: The y-coordinate encodings (bit 255, the sign of x, cleared) of the eight
#: edwards25519 points of order 1, 2, 4 or 8, including the non-canonical spellings
#: ``p`` and ``p + 1``. Nobody holds a private key for such a point, and one constant
#: signature verifies every message under it.
_ED25519_SMALL_ORDER_Y = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)
_ED25519_P = 2**255 - 19


def ed25519_key_problem(pubkey: object) -> str | None:
    """Why a verifier refuses ``pubkey`` as an Ed25519 public key, or ``None``.

    Refused: anything but 32 bytes, a point of small order (any encoding of one) and
    a non-canonical encoding (``y >= p``, undecodable under RFC 8032 section 5.1.3).
    Stdlib only.
    """
    if not isinstance(pubkey, bytes | bytearray) or len(pubkey) != 32:
        return "an Ed25519 public key is 32 bytes"
    masked = bytes(pubkey[:31]) + bytes([pubkey[31] & 0x7F])
    if masked in _ED25519_SMALL_ORDER_Y:
        return "Ed25519 public key is a small-order point"
    if int.from_bytes(masked, "little") >= _ED25519_P:
        return "Ed25519 public key is not canonically encoded (y >= p)"
    return None


def verify(pubkey: bytes, message: bytes, sig_b64: str) -> bool:
    """True iff ``sig_b64`` is a valid Ed25519 signature of ``message``. Never raises.

    A key that identifies nobody (:func:`ed25519_key_problem`) verifies nothing.
    """
    _require()
    if not isinstance(sig_b64, str) or len(sig_b64) > MAX_SIGNATURE_CHARS:
        return False
    if ed25519_key_problem(pubkey) is not None:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pubkey).verify(base64.b64decode(sig_b64), message)
        return True
    except (InvalidSignature, Exception):
        return False
