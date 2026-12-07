"""The Corroboration Record — a signed, content-addressed attestation that a
corroboration sweep ran and what it concluded (draft §9).

The kernel's ``SweepResult`` is plain, unsigned data: a verdict, the claims, the
findings. A record *seals* one sweep result for one subject: it stamps the
sweeper's ``did:key``, content-addresses the body (``record_id`` = CORR-DIGEST),
and signs it. One record MUST be emitted for **every** ``(sweep, subject)`` pair,
whatever the verdict — the ``AGREE`` record is the positive attestation that the
checks ran, which a disagreement-only trail can never prove.

A record verifies offline: recompute the CORR-DIGEST, then check the signature
against the key the ``sweeper`` ``did:key`` encodes. It MAY additionally be
anchored in an append-only transparency log; that tier is out of scope here (the
base tier is the sweeper's self-attestation).

Record shape (draft §9 — ``signature`` is a member, over the JCS of every other
member; ``record_id`` is the CORR-DIGEST of every member except itself and
``signature``)::

    {
      "version": "corroboration/0.4",
      "alg": "EdDSA",
      "record_id": "<hex CORR-DIGEST>",
      "subject": { "agent_id": "<id>", "did": "<did:key or null>" },
      "observed_at": "<RFC 3339 UTC, Z>",
      "staleness_window_s": <int>,
      "verdict": "AGREE" | "DIVERGENT" | "INSUFFICIENT",
      "claims":   [ { "source", "vantage", "status", "view", "outcome" }, … ],
      "findings": [ { "kind", "agent_id", "confirmation",
                      "declared", "declaration_version", "detail" }, … ],
      "answer_scopes": [ { "label", "subject", "seq", "scope_digest",
                           "scopes" }, … ],
      "sweeper": "did:key:z6Mk…",
      "signature": "<base64 Ed25519>"
    }

A record MAY also carry post-quantum (ML-DSA) signatures next to its Ed25519
signature, in one extra member holding the hybrid container (SPEC §13.3,
``sm_divergence.pq``). Without ``pq_signer`` a record is byte-for-byte what it
always was. Verification defaults to the ``classical`` policy, which ignores the
container, so for a default verifier the container changes nothing (SPEC §13.2
lists the non-canonical encodings this release refuses that earlier ones
accepted).

Requires the ``attestation`` extra (Ed25519 / did:key / JCS); post-quantum
signatures also need the ``pq`` extra.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from sm_resolver import Claim, SweepResult, ViewT

from . import _signing
from . import pq as _pq
from .pq import DEFAULT_PQ_POLICY, PQ_EXTENSION_KEY, PQKeyResolver

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

CORROBORATION_VERSION = "corroboration/0.4"

# Versions this build will verify. Gated on a SET, never on equality with
# CORROBORATION_VERSION: a record is evidence, and evidence issued before the
# current revision must stay verifiable — equality-gating would silently
# invalidate every record already in the wild on each bump. `0.2` adds
# `declared`/`declaration_version` to each finding; their absence in a `0.1`
# record reads as undeclared, which is the conservative interpretation.
ACCEPTED_RECORD_VERSIONS: frozenset[str] = frozenset(
    {"corroboration/0.1", "corroboration/0.2", "corroboration/0.3", CORROBORATION_VERSION}
)

# Versions issued before `alg` existed. Ed25519 is implied for these; the member
# is REQUIRED from corroboration/0.3 onward.
_PRE_ALG_VERSIONS: frozenset[str] = frozenset({"corroboration/0.1", "corroboration/0.2"})

# agent_id → the subject's canonical did:key (or None when there is no verified
# identity for it). Defaults to "no did" — the record still attests the sweep.
DidFor = Callable[[str], str | None]


def _claim_entry(claim: Claim[ViewT]) -> dict[str, Any]:
    view = None if claim.view is None else dict(claim.view.comparable())
    entry: dict[str, Any] = {
        "source": claim.source,
        "vantage": claim.vantage,
        "status": claim.status,
        "view": view,
        "outcome": claim.outcome,
    }
    binding = _binding_entry(claim)
    if binding is not None:
        entry["binding"] = binding
    return entry


def _binding_entry(claim: Claim[ViewT]) -> dict[str, Any] | None:
    """The claim's lease position, when its view exposes one (kernel SPEC §3b).
    Recorded so a `stale_binding` finding is re-derivable from the record: the
    finding names the sequences, and this is where a verifier checks them."""
    view = claim.view
    if view is None:
        return None
    method = getattr(view, "binding", None)
    if method is None:
        return None
    try:
        binding = method()
    except Exception:
        return None
    if binding is None:
        return None
    sequence = getattr(binding, "sequence", None)
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        return None
    return {"sequence": sequence, "scope": getattr(binding, "scope", None)}


# Members that are not part of the post-quantum canonical bytes. `signature` is
# the classical signature. `record_id` is derived from every other member,
# including the completed container, so it cannot be an input to the signatures
# inside that container; it is still covered by the Ed25519 signature.
_PQ_EXCLUDED = ("record_id", "signature")


def _pq_canonical_for(record: dict[str, Any]) -> Callable[[dict[str, Any]], bytes]:
    """``container -> bytes``: the JCS of ``record`` without ``record_id`` and
    ``signature``, with ``container`` in place of the one it carries. This is the
    ``C`` of the post-quantum signing input (SPEC §13.3)."""
    body = {k: v for k, v in record.items() if k not in _PQ_EXCLUDED}

    def canonical_for(container: dict[str, Any]) -> bytes:
        return _signing.canonical({**body, PQ_EXTENSION_KEY: container})

    return canonical_for


def pq_signing_input(record: dict[str, Any]) -> bytes:
    """The exact bytes an ML-DSA key signs for a hybrid record: the profile
    identifier, one zero byte, then the JCS of the record without ``record_id``
    and ``signature`` and with every container entry's ``sig`` absent.

    Raises ``ValueError`` if ``record`` carries no container, and
    :class:`sm_divergence.pq.PQUnavailableError` without the ``pq`` extra.
    """
    present, container = _pq.find_container(record)
    if not present:
        raise ValueError(f"record has no {PQ_EXTENSION_KEY!r} member")
    return _pq.signing_input(container, _pq_canonical_for(record))


def build_corroboration_record(
    result: SweepResult[ViewT],
    *,
    sweeper_private_key: bytes,
    did_for: DidFor | None = None,
    answer_scopes: list[dict[str, Any]] | None = None,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> dict[str, Any]:
    """Seal one ``SweepResult`` into a signed Corroboration Record.

    ``sweeper_private_key`` is 32 raw Ed25519 bytes; the ``sweeper`` ``did:key``
    is derived from it, so the signer and the attested party are identical.
    ``did_for`` supplies the subject's canonical ``did:key`` (default: none).
    ``claims`` includes ``error`` entries (excluded from the diff, kept for
    audit), and all timestamps/windows are whole integers so no JSON float enters
    a digest-bearing field.

    ``pq_signer`` (one ML-DSA ``sm_signing.Signer`` or several) makes the record a
    **hybrid** record: it gains the container member, signed first, and the
    Ed25519 signature and ``record_id`` then cover it (SPEC §13.3). Needs the
    ``pq`` extra (:class:`sm_divergence.pq.PQUnavailableError` otherwise).
    ``include_pq_pub=False`` leaves the ML-DSA public key out of the container (it
    is 1,952 bytes for ML-DSA-65); a verifier then needs a key resolver or a pin.
    Without ``pq_signer`` the record is byte-for-byte what it always was.
    """
    if not isinstance(include_pq_pub, bool):
        raise TypeError(f"include_pq_pub must be a bool, got {type(include_pq_pub).__name__}")
    sweeper = _signing.did_key_from_pubkey(_signing.public_from_private(sweeper_private_key))
    body: dict[str, Any] = {
        "version": CORROBORATION_VERSION,
        "alg": _signing.ALG_ED25519,
        "subject": {"agent_id": result.agent_id, "did": did_for(result.agent_id) if did_for else None},
        "observed_at": _signing.rfc3339(result.observed_at),
        "staleness_window_s": int(result.staleness_window_s),
        "verdict": result.verdict,
        "claims": [_claim_entry(c) for c in result.claims],
        "findings": [f.to_dict() for f in result.findings],
        # Present and empty when no scope was used. "No scope applied" and "this
        # implementation does not record scopes" are different facts, and a
        # verifier that cannot tell them apart cannot know whether a record
        # without scopes is complete. See `licensing.scope_evidence`.
        "answer_scopes": answer_scopes if answer_scopes is not None else [],
        "sweeper": sweeper,
    }
    if pq_signer is not None:
        body[PQ_EXTENSION_KEY] = _pq.sign_container(pq_signer, _pq_canonical_for(body), include_pub=include_pq_pub)
    signed = {**body, "record_id": _signing.corr_digest(body)}
    signed["signature"] = _signing.sign(sweeper_private_key, _signing.canonical(signed))
    return signed


def sign_sweep(
    results: Iterable[SweepResult[ViewT]],
    *,
    sweeper_private_key: bytes,
    did_for: DidFor | None = None,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> list[dict[str, Any]]:
    """Seal every ``SweepResult`` of a sweep into a record — one per subject,
    whatever each verdict (draft §9 requires the ``AGREE`` records too).
    ``pq_signer`` / ``include_pq_pub`` are as for ``build_corroboration_record``
    and apply to every record."""
    return [
        build_corroboration_record(
            r,
            sweeper_private_key=sweeper_private_key,
            did_for=did_for,
            pq_signer=pq_signer,
            include_pq_pub=include_pq_pub,
        )
        for r in results
    ]


@dataclass(frozen=True)
class RecordVerification:
    """The verdict on a Corroboration Record, with both signatures reported
    separately.

    ``ok`` is the decision under the policy. ``stage`` is where verification
    stopped: ``accepted``, or the check that rejected the record — ``structure``,
    ``version``, ``sweeper``, ``record_id``, ``alg``, ``signature`` (Ed25519) or
    ``pq_signature``. ``ok=True`` with ``pq_status="not-checked"`` means the
    record rests on its Ed25519 signature only; it is never reported as
    ``verified``.
    """

    ok: bool
    stage: str
    detail: str
    #: The Ed25519 signature: ``True`` verified, ``False`` did not, ``None`` not
    #: evaluated (verification stopped earlier).
    classical_ok: bool | None = None
    #: The record carries the post-quantum container.
    pq_present: bool = False
    #: ``verified`` / ``failed`` / ``not-checked``.
    pq_status: str = _pq.PQ_NOT_CHECKED
    #: Why ``pq_status`` is what it is: ``verified``; not checked:
    #: ``policy-classical``, ``no-container``, ``key-unavailable``,
    #: ``key-untrusted``, ``backend-unavailable``; failed: ``malformed-container``,
    #: ``unknown-alg``, ``kid-mismatch``, ``key-conflict``, ``bad-signature``,
    #: ``binding-mismatch``, ``invalid-subject``, ``resolver-error``,
    #: ``canonicalizer-error``. ``not-evaluated`` when the check did not run.
    pq_reason: str = _pq.PQ_NOT_EVALUATED
    #: One sentence about the post-quantum outcome, for a human.
    pq_detail: str = ""
    #: ``resolver`` / ``pinned`` / ``inline``: where the ML-DSA key behind
    #: ``pq_status`` came from; ``None`` when no key was looked at.
    pq_key_source: str | None = None
    #: The binding store held a pin for the sweeper, so a verified signature from
    #: the pinned key was required, under ``auto`` as well as ``pq-required``.
    pq_pin_required: bool = False

    @property
    def pq_verified(self) -> bool | None:
        """``True`` verified under a key the verifier vouches for
        (``pq_key_source`` ``resolver`` or ``pinned``), ``False`` failed, ``None``
        otherwise: not checked, or verified only under the record's own ``pub``
        (``pq_key_source == "inline"``), which anyone who can forge the Ed25519
        signature can produce. ``pq_status`` still says ``verified`` for the latter."""
        if self.pq_status == _pq.PQ_VERIFIED and self.pq_key_source == _pq.PQ_KEY_INLINE:
            return None
        if self.pq_status == _pq.PQ_VERIFIED:
            return True
        if self.pq_status == _pq.PQ_FAILED:
            return False
        return None

    def __bool__(self) -> bool:
        return self.ok


def _rejected(stage: str, detail: str, record: Any, *, classical_ok: bool | None = None) -> RecordVerification:
    present, _ = _pq.find_container(record)
    return RecordVerification(False, stage, detail, classical_ok=classical_ok, pq_present=present)


def check_corroboration_record(
    record: Any,
    *,
    trusted_sweeper: str | None = None,
    pq_policy: str = DEFAULT_PQ_POLICY,
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> RecordVerification:
    """Verify a record offline and say what was established.

    The checks, in order: structure and ``version`` (one this build accepts,
    ``ACCEPTED_RECORD_VERSIONS`` — a signature proves the bytes are intact, not
    that the shape is one this code understands); ``trusted_sweeper``, if given,
    MUST equal the record's ``sweeper``; ``record_id`` MUST be the CORR-DIGEST of
    the body minus ``record_id`` and ``signature``; ``alg`` MUST agree with the
    key type the ``sweeper`` ``did:key`` encodes; ``signature`` MUST verify
    (Ed25519) against that key; and last, the post-quantum container under
    ``pq_policy`` (SPEC §13.3).

    ``pq_policy`` defaults to ``classical``, which ignores the container, so a
    record carrying a damaged container is accepted as earlier releases accept
    it. ``auto`` checks
    every entry that can be checked and rejects one that fails; ``pq-required``
    needs at least one entry that verifies under a key the verifier trusts.
    ``pq_key_resolver(issuer, alg, kid)`` is asked about the record's
    ``sweeper`` only; when it returns ``None``, a signature that verifies only
    under the record's own ``pub`` is ``not-checked`` / ``key-untrusted``, under
    ``auto`` too. ``pq_binding_store`` holds pinned keys per sweeper;
    ``pq_pin_new`` pins the key of an accepted record whose every entry verified
    under a key the verifier vouches for (resolver or pin), and only then — the
    post-quantum check is the last one, so a rejected record never leaves a pin.
    ``pq_trust_inline_pub`` lets a key that only the record's own ``pub`` vouches
    for count: it satisfies ``pq-required``, counts under ``auto`` when the
    resolver holds no key, and may be pinned (trust on first use).

    Never raises for the record. Raises ``ValueError`` / ``TypeError`` for a
    caller mistake (an unknown policy, a non-``bool`` switch, an option that has
    no effect under ``classical``). An exception raised by the binding store
    itself propagates.
    """
    _pq.check_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    if not isinstance(record, dict):
        return _rejected("structure", "a record must be a JSON object", record)
    # Type first: the accepted versions are a frozenset, and testing whether an
    # unhashable value (a JSON array or object) is in a set raises TypeError.
    version = record.get("version")
    if not isinstance(version, str) or version not in ACCEPTED_RECORD_VERSIONS:
        return _rejected("version", "record version is not one this build accepts", record)
    signature = record.get("signature")
    record_id = record.get("record_id")
    sweeper = record.get("sweeper")
    if not isinstance(signature, str) or not signature or not isinstance(record_id, str):
        return _rejected("structure", "signature and record_id must be non-empty strings", record)
    if not isinstance(sweeper, str):
        return _rejected("structure", "sweeper must be a string", record)
    if trusted_sweeper is not None and sweeper != trusted_sweeper:
        return _rejected("sweeper", "the record is not signed by the trusted sweeper", record)
    body = {k: v for k, v in record.items() if k not in ("record_id", "signature")}
    try:
        digest = _signing.corr_digest(body)
    except RecursionError:
        return _rejected("structure", "the record is nested too deeply to canonicalize", record)
    except RuntimeError:
        raise  # the attestation extra is missing: a configuration error, not a property of the record
    except Exception:
        return _rejected("structure", "the record cannot be canonicalized (JCS)", record)
    if digest != record_id:
        return _rejected("record_id", "record_id is not the CORR-DIGEST of the record", record)
    pub = _signing.pubkey_from_did_key(sweeper)
    if pub is None:
        return _rejected("sweeper", "sweeper is not an Ed25519 did:key", record)
    # The algorithm must agree with the key type the sweeper's did:key encodes.
    # Reading `alg` and trusting it would be a downgrade vector: a record could
    # claim one algorithm while the signature was made with another. The key is
    # authoritative; `alg` states the obligation rather than deciding it.
    #
    # `alg` is REQUIRED from corroboration/0.3. Records issued before it have no
    # such member and Ed25519 is implied — requiring it unconditionally would
    # invalidate every record already issued, which is the same failure
    # ACCEPTED_RECORD_VERSIONS exists to prevent.
    expected = _signing.alg_from_did_key(sweeper)
    if expected is None:  # pragma: no cover - an Ed25519 key always names its algorithm
        return _rejected("alg", "the sweeper's key type names no algorithm", record)
    alg = record.get("alg")
    if alg is None:
        if version not in _PRE_ALG_VERSIONS:
            return _rejected("alg", "alg is required from corroboration/0.3", record)
    elif alg != expected:
        return _rejected("alg", f"alg does not agree with the sweeper's key type ({expected})", record)
    signed = {k: v for k, v in record.items() if k != "signature"}
    if not _signing.verify(pub, _signing.canonical(signed), signature):
        return _rejected("signature", "Ed25519 signature does not verify", record, classical_ok=False)

    present, container = _pq.find_container(record)
    checked = _pq.check(
        present,
        container,
        _pq_canonical_for(record),
        policy=pq_policy,
        resolver=pq_key_resolver,
        binding_store=pq_binding_store,
        # The Ed25519 signature just verified under the key this did:key names. It
        # is the issuer the resolver is asked about and the subject of a pin.
        subject=sweeper,
        trust_inline_pub=pq_trust_inline_pub,
        pin_new=pq_pin_new,
    )
    return RecordVerification(
        checked.accepted,
        "accepted" if checked.accepted else "pq_signature",
        "record verifies" if checked.accepted else checked.detail,
        classical_ok=True,
        pq_present=checked.present,
        pq_status=checked.status,
        pq_reason=checked.reason,
        pq_detail=checked.detail,
        pq_key_source=checked.key_source,
        pq_pin_required=checked.pin_required,
    )


def verify_corroboration_record(
    record: Any,
    *,
    trusted_sweeper: str | None = None,
    pq_policy: str = DEFAULT_PQ_POLICY,
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> bool:
    """Verify a record offline: recompute ``record_id`` (CORR-DIGEST of the body
    minus ``record_id`` and ``signature``) and verify ``signature`` against the
    key ``sweeper`` encodes. If ``trusted_sweeper`` is given, the record's sweeper
    MUST equal it. The record's ``version`` MUST be one this build accepts
    (``ACCEPTED_RECORD_VERSIONS``) — a signature proves the bytes are intact, not
    that the shape is one this code understands, and verifying an unknown shape
    means reporting members it never read. Returns True iff all hold. Never
    raises for the record.

    The ``pq_*`` arguments are as for :func:`check_corroboration_record`, which
    also reports what the post-quantum container established. Under the default
    ``classical`` policy the container is ignored, so ``True`` says nothing about
    a post-quantum signature."""
    return check_corroboration_record(
        record,
        trusted_sweeper=trusted_sweeper,
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
    ).ok
