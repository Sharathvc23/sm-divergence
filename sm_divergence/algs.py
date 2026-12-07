"""Signature-algorithm allow-lists for the formats this library only verifies.

Some signed objects this library checks are defined by somebody else: a
transparency log's COSE_Sign1 receipt and status token, and the signed-record
convention behind the verified-DID adapter. For those the algorithm is the
format's choice, not ours. This module never adds an algorithm to such a format;
it turns each one's single hard-coded algorithm into an explicit allow-list
whose default is exactly what was accepted before, so that

- a caller can see, in one place, which algorithm each verifier accepts;
- an object signed with anything else is refused with a reason that names the
  algorithm (``alg-missing``, ``alg-unknown``, ``alg-not-allowed``,
  ``alg-unsupported``), instead of a generic failure or a crash;
- configuring an algorithm the verifier cannot actually check is a caller error
  raised at configuration time, never a silent pass at verification time.

COSE algorithm identifiers are those of the IANA COSE Algorithms registry
(RFC 9053 for ES256 and EdDSA, RFC 9864 for Ed25519, RFC 9964 for ML-DSA). JOSE names are those of
RFC 7518, RFC 8037 and RFC 9964. The tables below only NAME algorithms; nothing
here signs or verifies, so the module is stdlib-only.

The formats this library defines and signs itself (the Corroboration Record and
the bundles) are not governed here: their algorithm is bound to the signer's
``did:key`` (see ``_signing.alg_from_did_key``), and the record's optional
post-quantum signatures follow the hybrid profile (see ``sm_divergence.pq``).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

# --- COSE (log receipts and status tokens) ------------------------------------

COSE_ES256: Final = -7
COSE_EDDSA: Final = -8
#: RFC 9864: the fully specified Ed25519 identifier, which deprecates ``-8``.
COSE_ED25519: Final = -19
COSE_ML_DSA_44: Final = -48
COSE_ML_DSA_65: Final = -49
COSE_ML_DSA_87: Final = -50

#: COSE identifiers this module can name. Naming is not support: see
#: :data:`RECEIPT_SUPPORTED_ALGS`.
COSE_ALG_NAMES: Final[dict[int, str]] = {
    COSE_ES256: "ES256",
    COSE_EDDSA: "EdDSA",
    COSE_ED25519: "Ed25519",
    COSE_ML_DSA_44: "ML-DSA-44",
    COSE_ML_DSA_65: "ML-DSA-65",
    COSE_ML_DSA_87: "ML-DSA-87",
}

#: The algorithms the receipt and status-token verifier implements. The log
#: format signs with ES256, and this library does not add another algorithm to
#: someone else's format.
RECEIPT_SUPPORTED_ALGS: Final[frozenset[int]] = frozenset({COSE_ES256})

#: The default allow-list: the one algorithm every earlier release accepted.
#: The identifier must be a CBOR integer; earlier releases also accepted the
#: float ``-7.0``, which no conforming signer emits (SPEC §13.2).
DEFAULT_RECEIPT_ALGS: Final[frozenset[int]] = frozenset({COSE_ES256})

# --- JOSE names (did:key-signed records) --------------------------------------

JOSE_EDDSA: Final = "EdDSA"

#: The algorithms the signed-record (verified-DID) check implements: Ed25519
#: under the key the record's ``did:key`` encodes, as the convention defines.
SIGNED_RECORD_SUPPORTED_ALGS: Final[frozenset[str]] = frozenset({JOSE_EDDSA})

#: The default allow-list: the one algorithm every earlier release accepted.
DEFAULT_SIGNED_RECORD_ALGS: Final[frozenset[str]] = frozenset({JOSE_EDDSA})

# --- reasons ------------------------------------------------------------------

#: The object names no algorithm.
REASON_ALG_MISSING: Final = "alg-missing"
#: The object names something that is not a registered algorithm identifier.
REASON_ALG_UNKNOWN: Final = "alg-unknown"
#: A registered algorithm that the verifier's allow-list does not contain.
REASON_ALG_NOT_ALLOWED: Final = "alg-not-allowed"
#: A recognised key type this library has no verifier for in this format.
REASON_ALG_UNSUPPORTED: Final = "alg-unsupported"


def cose_alg_label(alg: object) -> str:
    """``-7 (ES256)`` for a named identifier, ``-35`` for another integer, the
    ``repr`` otherwise. For messages only."""
    if type(alg) is int:
        name = COSE_ALG_NAMES.get(alg)
        return f"{alg} ({name})" if name else str(alg)
    text = repr(alg)
    return text if len(text) <= 40 else text[:37] + "..."


def receipt_allow_list(allowed_algs: Iterable[int]) -> frozenset[int]:
    """Validate a receipt allow-list. Raises ``ValueError`` for a caller mistake:
    an empty list, or an entry this verifier cannot check (it is not ES256)."""
    allowed: set[int] = set()
    for alg in allowed_algs:
        if type(alg) is not int or alg not in RECEIPT_SUPPORTED_ALGS:
            raise ValueError(
                f"allowed_algs: {cose_alg_label(alg)} cannot be verified for this format; "
                f"supported: {sorted(RECEIPT_SUPPORTED_ALGS)}"
            )
        allowed.add(alg)
    if not allowed:
        raise ValueError("allowed_algs is empty: no receipt could ever verify")
    return frozenset(allowed)


def signed_record_allow_list(allowed_algs: Iterable[str]) -> frozenset[str]:
    """Validate a signed-record allow-list. Raises ``ValueError`` for a caller
    mistake: an empty list, or a name this verifier cannot check."""
    allowed: set[str] = set()
    for alg in allowed_algs:
        if not isinstance(alg, str) or alg not in SIGNED_RECORD_SUPPORTED_ALGS:
            raise ValueError(
                f"allowed_algs: {alg!r} cannot be verified for this format; "
                f"supported: {sorted(SIGNED_RECORD_SUPPORTED_ALGS)}"
            )
        allowed.add(alg)
    if not allowed:
        raise ValueError("allowed_algs is empty: no record could ever verify")
    return frozenset(allowed)
