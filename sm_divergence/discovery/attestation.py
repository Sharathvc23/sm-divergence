"""Optional: a record adapter that extracts a *verified* DID.

Endpoint and omission divergence need no crypto. The ``did`` divergence — two
registries serving records that claim different key identities — only means
something if each DID was actually proven, so this module verifies a signed,
self-certifying record before contributing its DID to the comparison.

Reference format (a common self-certifying-record convention, not tied to any
one registry):

    {
      "record": { ... , "did": "did:key:z6Mk...", "endpoint": "https://..." },
      "sig":    "<base64 Ed25519 signature over the JCS-canonical record>"
    }

The DID is verified against ITSELF: a ``did:key`` encodes the Ed25519 public
key, so the signature is checked with no external lookup. A record whose
signature doesn't verify (or whose subject doesn't match) contributes no DID.

The convention signs with Ed25519, so the algorithm is an allow-list whose
default and only supported member is ``EdDSA`` (see ``sm_divergence.algs``).
This library does not add algorithms to it. A record whose ``did:key`` carries
another key type (a P-256 or an ML-DSA key, say) is refused with reason
``alg-unsupported`` naming that algorithm; :func:`verify_signed_record` reports
the reason, :func:`verified_did` keeps returning ``None`` for it, as before.

Requires the ``attestation`` extra: ``pip install sm-divergence[attestation]``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .. import _signing
from ..algs import (
    DEFAULT_SIGNED_RECORD_ALGS,
    REASON_ALG_NOT_ALLOWED,
    REASON_ALG_UNSUPPORTED,
    signed_record_allow_list,
)
from .client import RecordAdapter
from .views import RecordView


@dataclass(frozen=True)
class SignedRecordCheck:
    """The outcome of checking one signed record.

    ``reason`` is ``verified``, ``malformed`` (not ``{record, sig}`` with a
    string ``did``), ``not-did-key`` (the DID is not a ``did:key`` this library
    can read, or is longer than ``_signing.MAX_DID_KEY_CHARS``),
    ``alg-unsupported`` (the ``did:key`` is a key type this convention is not
    verified with here; ``alg`` names it), ``alg-not-allowed`` (supported, but
    not in the caller's allow-list) or ``bad-signature``.
    """

    ok: bool
    reason: str
    did: str | None = None
    alg: str | None = None


def verify_signed_record(
    attestation: Any, *, allowed_algs: Iterable[str] = DEFAULT_SIGNED_RECORD_ALGS
) -> SignedRecordCheck:
    """Check a signed record and say why it does or does not verify.

    ``allowed_algs`` is the JOSE algorithm allow-list (default and only supported
    value: ``EdDSA``); an allow-list naming anything else raises ``ValueError``.
    Never raises for the record itself."""
    allowed = signed_record_allow_list(allowed_algs)
    if not isinstance(attestation, dict):
        return SignedRecordCheck(False, "malformed")
    record = attestation.get("record")
    sig_b64 = attestation.get("sig")
    if not isinstance(record, dict) or not isinstance(sig_b64, str) or not sig_b64:
        return SignedRecordCheck(False, "malformed")
    did = record.get("did")
    if not isinstance(did, str):
        return SignedRecordCheck(False, "malformed")
    alg = _signing.alg_from_did_key(did)
    if alg is None:
        named = _signing.did_key_alg_name(did)
        if named is not None:
            return SignedRecordCheck(False, REASON_ALG_UNSUPPORTED, alg=named)
        return SignedRecordCheck(False, "not-did-key")
    if alg not in allowed:  # pragma: no cover - EdDSA is the only supported member
        return SignedRecordCheck(False, REASON_ALG_NOT_ALLOWED, alg=alg)
    pub = _signing.pubkey_from_did_key(did)
    if pub is None:
        return SignedRecordCheck(False, "not-did-key", alg=alg)
    try:
        message = _signing.canonical(record)
    except Exception:
        return SignedRecordCheck(False, "malformed", alg=alg)
    if not _signing.verify(pub, message, sig_b64):
        return SignedRecordCheck(False, "bad-signature", alg=alg)
    return SignedRecordCheck(True, "verified", did=did, alg=alg)


def verified_did(attestation: Any, *, allowed_algs: Iterable[str] = DEFAULT_SIGNED_RECORD_ALGS) -> str | None:
    """The DID of a signed record iff its signature verifies against the key
    the DID itself encodes; else None. Never raises for the record.
    :func:`verify_signed_record` says why a record was refused."""
    return verify_signed_record(attestation, allowed_algs=allowed_algs).did


def signed_record_adapter(
    endpoint_field: str = "endpoint",
    attestation_field: str = "attestation",
    *,
    require_subject_match: bool = True,
    allowed_algs: Iterable[str] = DEFAULT_SIGNED_RECORD_ALGS,
) -> RecordAdapter:
    """A ``RecordAdapter`` that maps a registry record to endpoint + VERIFIED DID.

    The DID is taken only from a valid attestation under ``attestation_field``.
    When ``require_subject_match`` is set (default), the attestation's
    ``record.agent_id`` must equal the outer record's — a registry can't dress
    one agent's record in another's valid attestation. ``allowed_algs`` is as
    for :func:`verify_signed_record` and is validated here, once.
    """
    allowed = signed_record_allow_list(allowed_algs)

    def _adapt(record: dict[str, Any]) -> RecordView:
        ep = record.get(endpoint_field)
        endpoint = str(ep).rstrip("/") if isinstance(ep, str) and ep else None

        did: str | None = None
        att = record.get(attestation_field)
        vdid = verified_did(att, allowed_algs=allowed) if att is not None else None
        if vdid is not None:
            inner = att.get("record", {}) if isinstance(att, dict) else {}
            subject = inner.get("agent_id")
            outer = record.get("agent_id")
            if not require_subject_match or subject is None or outer is None or str(subject) == str(outer):
                did = vdid
        return RecordView(endpoint=endpoint, did=did)

    return _adapt
