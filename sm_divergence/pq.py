"""Optional post-quantum signatures on Corroboration Records (SPEC §13.3).

A record keeps its Ed25519 ``signature`` and MAY carry one or more ML-DSA
(FIPS 204) signatures next to it, in a container held by one extra member of the
record::

    "stellarminds.ai.hybrid_signatures": {
      "v": 1,
      "signatures": [
        {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
      ]
    }

The member is inside the signed body: the Ed25519 signature is over the JCS of
every member but ``signature``, so it covers the whole container, and
``record_id`` (the CORR-DIGEST of every member but ``record_id`` and
``signature``) covers it too. A verifier that has never heard of the container
sees an ordinary ``corroboration/0.4`` record that verifies as before.

This module is the only place ``sm_divergence`` touches the hybrid profile
``sm-signing/hybrid/v1``. The profile (container layout, signing input, policies,
key binding) is implemented by the ``sm-signing`` package, installed by the
``pq`` extra (``pip install 'sm-divergence[attestation,pq]'``). It is imported
lazily, inside the functions that need it: importing ``sm_divergence``, and
issuing or verifying a record without a container, never imports it (unless a
binding store is given, whose pins also govern a record without a container).
Without it a container cannot be checked, which is reported as ``not-checked`` /
``backend-unavailable``, never as verified.

Where the ML-DSA key comes from decides what a verified signature is worth. The
verifier's key resolver is always asked, about the record's own ``sweeper``, and
its answer wins; otherwise the key is the entry's own ``pub``, or the key pinned
for the sweeper. ``pq-required`` counts only a key the verifier trusts (resolver
or pin): a signature that verifies under nothing but the record's own ``pub`` is
``not-checked`` / ``key-untrusted`` there, because whoever can forge the Ed25519
signature can put a key of their own in ``pub``. When the verifier supplied a
resolver and it holds no key for the sweeper's ``kid``, the same signature is
``not-checked`` / ``key-untrusted`` under ``auto`` too: an unknown key is not an
inline key. ``pq_pin_new`` never pins a key that only ``pub`` vouches for, unless
the verifier passes ``pq_trust_inline_pub=True`` (trust on first use).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, cast

from . import _signing

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

#: The record member that holds the hybrid container. The same name is used for
#: the container across the suite, so a tool can find it by one name.
PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"

#: Identifier of the hybrid profile the container follows. The post-quantum
#: signing input is this identifier, one zero byte, then the record's canonical
#: bytes (see :func:`sm_divergence.record.pq_signing_input`).
PQ_PROFILE = "sm-signing/hybrid/v1"

#: Verification policies. Verification defaults to ``classical`` in this library
#: (SPEC §13.3): a default of ``auto`` would reject records that every earlier
#: release accepts (a record carrying a damaged container), so ``auto`` and
#: ``pq-required`` are an explicit choice of the verifier.
PQ_POLICIES = ("classical", "auto", "pq-required")
DEFAULT_PQ_POLICY = "classical"

#: ``pq_status`` values. ``not-checked`` is never ``verified``.
PQ_VERIFIED = "verified"
PQ_FAILED = "failed"
PQ_NOT_CHECKED = "not-checked"
PQ_STATUSES = (PQ_VERIFIED, PQ_FAILED, PQ_NOT_CHECKED)

#: ``pq_reason`` when the post-quantum check did not run at all: verification
#: stopped before it.
PQ_NOT_EVALUATED = "not-evaluated"

#: ``pq_key_source`` values: where the ML-DSA key behind ``pq_status`` came from.
#: ``resolver``: the verifier's key resolver returned it for the record's sweeper.
#: ``pinned``: it is the key pinned for the sweeper in the binding store.
#: ``inline``: only the record's own ``pub`` vouches for it.
PQ_KEY_RESOLVER = "resolver"
PQ_KEY_PINNED = "pinned"
PQ_KEY_INLINE = "inline"
PQ_KEY_SOURCES = (PQ_KEY_RESOLVER, PQ_KEY_PINNED, PQ_KEY_INLINE)

#: ``resolver(issuer, alg, kid) -> bytes | None``: the raw ML-DSA public key the
#: verifier trusts **for that issuer**, or ``None`` when it holds none.
#:
#: ``issuer`` is the Ed25519 ``did:key`` that signed the record being checked
#: (its ``sweeper``); ``alg`` and ``kid`` are those of the container entry, as
#: plain strings. A key is trusted only for the issuer it was registered for: a
#: resolver must never answer for one issuer with a key it holds for another, or
#: any sweeper whose key the verifier holds could sign as any other.
#:
#: It is asked for every container entry, with or without ``pub``, and a key it
#: returns is the key that is used: it is checked against ``kid``, and an entry
#: whose ``pub`` is a different key fails (``key-conflict``). ``None`` means "I
#: hold no key for this issuer and ``kid``": a signature that then verifies only
#: under the entry's own ``pub`` is ``not-checked`` / ``key-untrusted``, under
#: ``auto`` as under ``pq-required``, unless ``pq_trust_inline_pub=True``.
#:
#: Index it by issuer AND ``kid``: a sweeper may sign with several keys (two
#: entries during a key rotation), and a map from issuer to one key returns that
#: key whatever ``kid`` is asked about, so every other entry fails
#: (``kid-mismatch``) and the record is rejected. If it raises, or returns
#: anything but key bytes or ``None``, the record is rejected
#: (``resolver-error``). A resolver that holds keys for the sweeper and is asked
#: about another ``kid`` may raise :class:`PQKeyNotEnrolledError` instead of
#: returning ``None``: the entry then has no key, as with ``None``, and trust on
#: first use (``pq_trust_inline_pub``) is refused for that sweeper.
#:
#: ``pq_trust_inline_pub=True`` together with a resolver needs a resolver marked
#: issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`): one built by
#: :func:`pq_issuer_key_resolver`, or one the caller has marked after making sure
#: it never returns ``None`` for a sweeper it holds keys for (it raises
#: :class:`PQKeyNotEnrolledError` there). A plain ``None`` for an enrolled
#: sweeper's unknown ``kid`` cannot be told apart from "never heard of this
#: sweeper", and trust on first use would then let the record's own ``pub``
#: stand in for the enrolled key.
PQKeyResolver = Callable[[str, str, str], bytes | None]

#: The attribute that marks a key resolver as issuer-aware. Set to ``True`` by
#: :func:`pq_issuer_key_resolver` on what it returns; a caller may set it on a
#: resolver of their own that follows the same rule. Trust on first use
#: (``pq_trust_inline_pub=True``) together with a resolver is refused unless the
#: resolver carries it.
PQ_ISSUER_AWARE_MARKER = "__sm_pq_issuer_aware__"

#: Bounds on the map given to :func:`pq_issuer_key_resolver`.
MAX_TRUSTED_SWEEPERS = 10_000
MAX_KEYS_PER_SWEEPER = 16
MAX_PUB_CHARS = 8_192

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-divergence[attestation,pq]'"


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


class PQKeyNotEnrolledError(LookupError):
    """Raised by a key resolver: it holds ML-DSA keys for this sweeper, and the
    key named by ``kid`` is not one of them.

    For that entry it means "no key", as ``None`` does, with one difference: the
    sweeper is enrolled, so a key that only the record's own ``pub`` vouches for
    is never trusted for it, even with ``pq_trust_inline_pub=True``, and never
    pinned. Trust on first use applies only to a sweeper the verifier has no
    record of.
    """


def is_issuer_aware(resolver: object) -> bool:
    """Whether ``resolver`` carries :data:`PQ_ISSUER_AWARE_MARKER` set to ``True``
    (not merely truthy). A resolver whose attribute lookup raises is not marked."""
    try:
        return getattr(resolver, PQ_ISSUER_AWARE_MARKER, False) is True
    except Exception:  # a resolver whose attribute lookup fails is simply not marked
        return False


def pq_issuer_key_resolver(trusted: Mapping[str, Iterable[str]]) -> PQKeyResolver:
    """A :data:`PQKeyResolver` over ``trusted``: for each sweeper (an Ed25519
    ``did:key`` in its canonical spelling), the ML-DSA public keys the verifier
    trusts **for that sweeper**, each written as a container's ``pub`` member is
    (multibase base58btc of ``multicodec || raw public key``).

    It returns a key only for the sweeper it is listed under, and only the key
    named by ``kid``, so a sweeper may hold several (a key rotation). Asked about a
    ``kid`` it does not hold for a listed sweeper, it raises
    :class:`PQKeyNotEnrolledError`: that entry has no key, and
    ``pq_trust_inline_pub`` can never put a key the record carries in place of the
    enrolled ones. Asked about a sweeper it lists no key for, it returns ``None``.

    What it returns is marked issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`), so it
    may be combined with ``pq_trust_inline_pub=True`` (trust on first use for
    sweepers it does not list).

    Raises ``TypeError`` / ``ValueError`` for a map that is not of this shape (a
    sweeper that is not a canonical Ed25519 ``did:key``, a key that is not a
    multibase ML-DSA public key, more than :data:`MAX_TRUSTED_SWEEPERS` sweepers or
    :data:`MAX_KEYS_PER_SWEEPER` keys for one), and :class:`PQUnavailableError`
    without the ``pq`` extra.
    """
    try:
        from sm_signing import SigningError, key_id, multikey_decode
    except ImportError as exc:
        raise PQUnavailableError(
            f"a resolver over ML-DSA public keys needs the hybrid profile; {_INSTALL_HINT}"
        ) from exc
    if not isinstance(trusted, Mapping):
        raise TypeError("trusted keys must be a mapping: sweeper did:key -> list of multibase public keys")
    if len(trusted) > MAX_TRUSTED_SWEEPERS:
        raise ValueError(f"more than {MAX_TRUSTED_SWEEPERS} sweepers")
    held: dict[tuple[str, str, str], bytes] = {}
    enrolled: set[str] = set()
    for sweeper, keys in trusted.items():
        if not isinstance(sweeper, str) or len(sweeper) > 64 or not _canonical_issuer(sweeper):
            raise ValueError("a sweeper is not a canonical Ed25519 did:key")
        if isinstance(keys, str | bytes) or not isinstance(keys, Iterable):
            raise TypeError(f"the keys of {sweeper} must be a list of multibase public keys")
        listed = list(keys)
        if len(listed) > MAX_KEYS_PER_SWEEPER:
            raise ValueError(f"more than {MAX_KEYS_PER_SWEEPER} keys for {sweeper}")
        for encoded in listed:
            if not isinstance(encoded, str) or len(encoded) > MAX_PUB_CHARS:
                raise ValueError(f"a key of {sweeper} is not a multibase ML-DSA public key")
            try:
                alg, raw = multikey_decode(encoded)
            except (ValueError, SigningError) as exc:
                raise ValueError(f"a key of {sweeper} is not a multibase ML-DSA public key: {exc}") from exc
            if not alg.is_post_quantum:
                raise ValueError(f"a key of {sweeper} is an {alg} key, not an ML-DSA public key")
            held[(sweeper, str(alg), str(key_id(raw)))] = bytes(raw)
            enrolled.add(sweeper)

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        found = held.get((issuer, str(alg), kid))
        if found is not None:
            return found
        if issuer in enrolled:
            raise PQKeyNotEnrolledError(f"key {kid} is not one of the keys trusted for this sweeper")
        return None

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


@dataclass(frozen=True)
class PQCheck:
    """What the container establishes for a record whose Ed25519 signature verified."""

    #: The decision under the policy (the Ed25519 signature is already known good).
    accepted: bool
    #: The record carries the container.
    present: bool
    #: ``verified`` / ``failed`` / ``not-checked``.
    status: str
    #: Why ``status`` is what it is.
    reason: str
    #: One sentence for a human.
    detail: str
    #: ``resolver`` / ``pinned`` / ``inline``: where the key behind ``status`` came
    #: from. ``None`` when no key was used.
    key_source: str | None = None
    #: The binding store held a pin for the sweeper, so a verified signature from
    #: the pinned key was required, under ``auto`` as well.
    pin_required: bool = False


def check_policy(policy: object) -> str:
    """Return ``policy`` if it names a policy; raise ``ValueError`` otherwise.

    A policy is the verifier's choice, never the record's, and an unknown name is
    a programming error: it must not silently select a weaker policy.
    """
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    return policy


def check_args(
    pq_policy: object,
    pq_key_resolver: object,
    pq_binding_store: object,
    pq_trust_inline_pub: object,
    pq_pin_new: object,
) -> None:
    """Reject post-quantum arguments that are programming errors. They raise
    instead of returning a verdict: an unknown policy must not silently select a
    weaker one, and a switch that widens what is trusted or writes a pin must be
    an actual ``bool``, not something truthy."""
    policy = check_policy(pq_policy)
    for name, value in (("pq_trust_inline_pub", pq_trust_inline_pub), ("pq_pin_new", pq_pin_new)):
        if not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
    if pq_pin_new and pq_binding_store is None:
        raise ValueError("pq_pin_new needs pq_binding_store: there is nowhere to pin a key")
    if policy == "classical":
        # `classical` ignores the container, so none of these could do anything,
        # and a call that asks for them would look as though it had.
        for name, given in (
            ("pq_key_resolver", pq_key_resolver is not None),
            ("pq_binding_store", pq_binding_store is not None),
            ("pq_trust_inline_pub", bool(pq_trust_inline_pub)),
            ("pq_pin_new", bool(pq_pin_new)),
        ):
            if given:
                raise ValueError(
                    f"{name} has no effect under pq_policy='classical'; pass pq_policy='auto' or 'pq-required'"
                )
    if pq_key_resolver is not None and not callable(pq_key_resolver):
        raise TypeError("pq_key_resolver must be callable: (issuer, alg, kid) -> public key bytes or None")
    _check_trust_on_first_use(pq_key_resolver, bool(pq_trust_inline_pub))
    if pq_binding_store is not None and not (
        callable(getattr(pq_binding_store, "get", None)) and callable(getattr(pq_binding_store, "pin", None))
    ):
        raise TypeError("pq_binding_store must provide get(subject) and pin(subject, alg, kid, *, pub=None)")


def _check_trust_on_first_use(resolver: object, trust_inline_pub: object) -> None:
    """Refuse trust on first use with a resolver that cannot say "enrolled". Any
    truthy ``trust_inline_pub`` counts as asking for it, so a non-``bool`` switch
    that reaches :func:`check` directly cannot slip past this guard."""
    if trust_inline_pub and resolver is not None and not is_issuer_aware(resolver):
        raise ValueError(
            "pq_trust_inline_pub=True with a pq_key_resolver needs an issuer-aware resolver: build it with "
            f"sm_divergence.pq_issuer_key_resolver(...), or set {PQ_ISSUER_AWARE_MARKER} = True on a resolver "
            "that never returns None for a sweeper it holds keys for (it raises PQKeyNotEnrolledError instead)"
        )


def pq_available() -> bool:
    """Whether the hybrid profile implementation (the ``pq`` extra) can be imported.

    ``True`` does not promise that ML-DSA itself is usable: that also needs a
    build of the cryptography library with ML-DSA support, which the extra requires. A
    container whose signature cannot be computed for that reason is reported as
    ``not-checked`` / ``backend-unavailable``.

    An installed ``sm-signing`` older than the version the extra requires does not
    count: it does not apply the key-trust rules this module relies on.
    """
    return _load_verify_hybrid() is not None


def _load_verify_hybrid() -> Callable[..., Any] | None:
    """``sm_signing.verify_hybrid``, or ``None`` when the ``pq`` extra is missing.

    ``KeySource`` is imported with it on purpose. It exists only in the releases
    that apply the trusted-key rule of ``pq-required``, never pin implicitly and
    bound their input; an older install is treated as absent instead of being
    asked to enforce rules it does not have.
    """
    try:
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        return None
    return cast(Callable[..., Any], verify_hybrid)


def _require_implementation(what: str) -> None:
    """Raise :class:`PQUnavailableError` unless the profile implementation is
    installed. Issuing is gated on the same probe as verifying, so a sweeper
    cannot produce records it could not check itself."""
    if _load_verify_hybrid() is None:
        raise PQUnavailableError(f"{what} needs the hybrid profile implementation; {_INSTALL_HINT}")


def _canonical_issuer(subject: str) -> bool:
    """Whether ``subject`` is an Ed25519 ``did:key`` in its one canonical spelling.

    Used only when the ``pq`` extra is missing; with it, the profile
    implementation makes this check (and more) itself.
    """
    pub = _signing.pubkey_from_did_key(subject)
    return pub is not None and _signing.did_key_from_pubkey(pub) == subject


def _resolver_for_issuer(
    resolver: PQKeyResolver | None, issuer: str, enrolled: set[tuple[str, str]]
) -> Callable[[Any, str], bytes | None] | None:
    """The verifier's resolver, narrowed to one issuer.

    The profile implementation asks ``(alg, kid)``. What it is given is a closure
    over the ``sweeper`` of the record being checked, so the verifier's resolver
    always answers the question "is this the key of *this* sweeper". A
    :class:`PQKeyNotEnrolledError` is answered with ``None`` and noted in
    ``enrolled``: no key for that entry, and no trust on first use for this
    sweeper.
    """
    if resolver is None:
        return None

    def resolve(alg: Any, kid: str) -> bytes | None:
        try:
            return resolver(issuer, str(alg), kid)
        except PQKeyNotEnrolledError:
            enrolled.add((str(alg), kid))
            return None

    return resolve


def _check_without_implementation(
    present: bool, *, required: bool, binding_store: BindingStore | None, subject: str
) -> PQCheck:
    """The verdict of a verifier that has no profile implementation. Nothing in
    the container is examined.

    A binding store is still honoured as far as it can be: a pin is a commitment
    that a signature from the pinned key verifies, and that cannot be established
    here, so a record from a pinned sweeper is rejected under ``auto`` too.
    Accepting it as "not checked" would let a missing dependency silently undo
    the pin.
    """
    status, reason = PQ_NOT_CHECKED, "backend-unavailable" if present else "no-container"
    detail = (
        f"the post-quantum container was not checked; {_INSTALL_HINT}"
        if present
        else "the record carries no post-quantum container"
    )
    if binding_store is None:
        return PQCheck(not required, present, status, reason, detail)
    if not _canonical_issuer(subject):
        return PQCheck(
            False, present, PQ_FAILED, "invalid-subject", "a binding store needs the sweeper to be a canonical did:key"
        )
    pinned = binding_store.get(subject) is not None
    if pinned:
        detail = f"{subject} has a pinned post-quantum key, so a verified signature from that key is required; {detail}"
    return PQCheck(not required and not pinned, present, status, reason, detail, pin_required=pinned)


def find_container(record: object) -> tuple[bool, Any]:
    """``(present, value)`` for the hybrid container of ``record``.

    ``present`` is true when the record has the :data:`PQ_EXTENSION_KEY` member,
    whatever its value. Never raises.
    """
    if not isinstance(record, dict) or PQ_EXTENSION_KEY not in record:
        return False, None
    return True, record[PQ_EXTENSION_KEY]


def sign_container(
    signers: Signer | Sequence[Signer],
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    include_pub: bool,
) -> dict[str, Any]:
    """Build the signed container for a record.

    ``canonical_for(container)`` returns the record's post-quantum canonical
    bytes with ``container`` embedded. It is called once, with the container
    whose entries have no ``sig`` yet.
    """
    _require_implementation("issuing a hybrid record")
    from sm_signing import complete_container, prepare_container

    prepared: dict[str, Any] = prepare_container(signers, include_pub=include_pub)
    completed: dict[str, Any] = complete_container(prepared, signers, canonical_for(prepared))
    return completed


def signing_input(container: Any, canonical_for: Callable[[dict[str, Any]], bytes]) -> bytes:
    """The exact bytes an ML-DSA key signs for a record that carries ``container``."""
    _require_implementation("computing the post-quantum signing input")
    from sm_signing import hybrid_signing_input, strip_signatures

    message: bytes = hybrid_signing_input(canonical_for(strip_signatures(container)))
    return message


def check(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    binding_store: BindingStore | None,
    subject: str,
    trust_inline_pub: bool = False,
    pin_new: bool = False,
) -> PQCheck:
    """Decide what the container adds, under ``policy``, for a record whose
    Ed25519 signature has already verified and that has passed every other check.

    ``subject`` is the record's ``sweeper``: the Ed25519 identity whose key
    verified the signature. It is the issuer ``resolver`` is asked about, and
    what a pin in ``binding_store`` is looked up (and, with ``pin_new``, recorded)
    under; with a store it must be the canonical spelling of that ``did:key``.

    With ``resolver`` given and ``trust_inline_pub`` false, a signature that
    verifies only under the entry's own ``pub`` (the resolver returned ``None``)
    is ``not-checked`` / ``key-untrusted`` under every policy.

    ``pin_new`` lets an accepted record pin its key for a sweeper that has no pin
    yet, when every entry verified under a key the verifier vouches for
    (``resolver`` or ``pinned``), or under ``pub`` with ``trust_inline_pub``
    (trust on first use). The caller makes this the LAST check of a
    verification, so a pin is only ever written for a record that is accepted.

    ``trust_inline_pub`` with a ``resolver`` needs an issuer-aware resolver
    (``ValueError`` otherwise), and does not apply to a sweeper for which the
    resolver raised :class:`PQKeyNotEnrolledError`: that sweeper is enrolled.

    Never raises for a bad record, nor for a resolver that raises. An exception
    raised by ``binding_store`` itself propagates: it says the store is
    unavailable, which is not a property of the record.
    """
    _check_trust_on_first_use(resolver, trust_inline_pub)
    if policy == "classical":
        return PQCheck(
            True, present, PQ_NOT_CHECKED, "policy-classical", "policy 'classical' ignores the post-quantum container"
        )
    required = policy == "pq-required"
    if not present and binding_store is None:
        # Nothing to check and no pin to consult: the implementation is not needed.
        return PQCheck(
            not required, False, PQ_NOT_CHECKED, "no-container", "the record carries no post-quantum container"
        )
    verify_hybrid = _load_verify_hybrid()
    if verify_hybrid is None:
        return _check_without_implementation(present, required=required, binding_store=binding_store, subject=subject)
    if present and container is None:
        return PQCheck(False, True, PQ_FAILED, "malformed-container", "container must be a JSON object")

    enrolled: set[tuple[str, str]] = set()

    def run(write_pin: bool, trust_inline_pub: bool) -> tuple[PQCheck, Sequence[Any]]:
        try:
            result = verify_hybrid(
                container if present else None,
                canonical_for,
                classical_ok=True,
                policy=policy,
                resolver=_resolver_for_issuer(resolver, subject, enrolled),
                binding_store=binding_store,
                subject=subject if binding_store is not None else None,
                trust_inline_pub=trust_inline_pub,
                pin_new=write_pin,
            )
        except RecursionError:
            detail = "container is nested too deeply to process"
            return PQCheck(False, present, PQ_FAILED, "malformed-container", detail), ()
        checked = PQCheck(
            bool(result.accepted),
            present,
            str(result.pq_status),
            str(result.reason),
            str(result.detail),
            key_source=None if result.key_source is None else str(result.key_source),
            pin_required=bool(result.pin_required),
        )
        entries = tuple(result.entries)
        if resolver is not None and not trust_inline_pub:
            checked = _distrust_inline(checked, entries, enrolled=bool(enrolled))
        return checked, entries

    # Decide without writing anything. A pin, if one is due, is written by a
    # second call below, so that this module, not the profile implementation,
    # decides which keys may be pinned. Trust on first use is for a sweeper the
    # verifier has no record of: when the resolver said it holds keys for this
    # one, the record is decided as without the switch.
    checked, entries = run(False, trust_inline_pub)
    if trust_inline_pub and enrolled:
        trust_inline_pub = False
        checked, entries = run(False, False)
        if checked.reason == "key-untrusted" and "holds other keys" not in checked.detail:
            checked = replace(
                checked,
                detail=f"{checked.detail}; the key resolver holds other keys for this sweeper "
                "(pq_trust_inline_pub does not apply to it)",
            )
    if not (pin_new and binding_store is not None and checked.accepted and not checked.pin_required):
        return checked
    if not _pinnable(entries, trust_inline_pub=trust_inline_pub):
        if not any(_is(e.key_source, PQ_KEY_INLINE) for e in entries):
            return checked  # not every entry verified: nothing to pin, as before
        return replace(
            checked,
            detail=(
                f"{checked.detail}; no pin was written: a pin needs every entry to verify under a key "
                "the verifier vouches for (resolver or pin), and only the record's own 'pub' vouches "
                "for this one (pq_trust_inline_pub=True pins it: trust on first use)"
            ),
        )
    pinned, _ = run(True, trust_inline_pub)
    return pinned


def _is(value: Any, expected: str) -> bool:
    return value is not None and str(value) == expected


def _distrust_inline(checked: PQCheck, entries: Sequence[Any], *, enrolled: bool = False) -> PQCheck:
    """Apply "an unknown key is not an inline key" (SPEC §13.3) for a verifier
    that supplied a key resolver and did not pass ``pq_trust_inline_pub``.

    The resolver was asked about this sweeper's ``kid`` and holds no key for it.
    An entry that then verifies under nothing but the record's own ``pub`` is
    not trusted: whoever can forge the Ed25519 signature chose that ``pub``.
    Under ``pq-required`` (and for a pinned sweeper) the profile implementation
    already reports such an entry as ``key-untrusted``. Under ``auto`` it would
    report it ``verified`` / ``inline``; here that becomes ``not-checked`` /
    ``key-untrusted``, unless another entry verified under a key the verifier
    vouches for, which is then what the result rests on.
    """
    if not (checked.accepted and checked.status == PQ_VERIFIED):
        return checked
    verified = [e for e in entries if _is(e.status, PQ_VERIFIED)]
    if any(not _is(e.key_source, PQ_KEY_INLINE) for e in verified):
        # A trusted key verified; the implementation reports that one as the basis.
        return checked
    return replace(
        checked,
        accepted=not checked.pin_required,
        status=PQ_NOT_CHECKED,
        reason="key-untrusted",
        detail=(
            "the ML-DSA signature verifies only under the record's own 'pub', and the key resolver "
            + (
                "holds other keys for this sweeper (pq_trust_inline_pub does not apply to it)"
                if enrolled
                else "holds no key for this sweeper and kid"
            )
            + ", so the post-quantum signature is not trusted (the record rests on its Ed25519 signature)"
        ),
        key_source=PQ_KEY_INLINE,
    )


def _pinnable(entries: Sequence[Any], *, trust_inline_pub: bool) -> bool:
    """Whether ``pq_pin_new`` may pin: every entry verified, and each under a key
    the verifier vouches for (``resolver`` or ``pinned``). A key that only the
    record's own ``pub`` vouches for is pinned only with ``pq_trust_inline_pub``
    (trust on first use); otherwise whoever holds the Ed25519 key could pin an
    ML-DSA key of their own and lock the real sweeper out."""
    if not entries or not all(_is(e.status, PQ_VERIFIED) for e in entries):
        return False
    return trust_inline_pub or not any(_is(e.key_source, PQ_KEY_INLINE) for e in entries)
