"""Support for the post-quantum signature tests.

The hybrid tests need the ``pq`` extra: a working ML-DSA backend. Where it is
missing they are skipped. A skip must never be how CI goes green, so the CI job
that installs the extra sets ``SM_DIVERGENCE_REQUIRE_PQ=1``, and then a missing
or unusable extra is an error instead of a skip (:func:`require_pq`).

Nothing here imports the extra at import time, so the modules that use it can be
collected in an environment without it.
"""

from __future__ import annotations

import base64
import copy
import os
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from sm_resolver import Claim, Finding, SweepResult

from sm_divergence import PQ_EXTENSION_KEY, PQKeyResolver, pq_available
from sm_divergence._signing import canonical, corr_digest, did_key_from_pubkey, public_from_private, sign
from sm_divergence.discovery.views import RecordView

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

REQUIRE_PQ_ENV = "SM_DIVERGENCE_REQUIRE_PQ"

A = "https://registry-a.example"
B = "https://registry-b.example"


def pq_usable() -> Exception | None:
    """``None`` when hybrid records can be issued and checked here, else why not."""
    if not pq_available():
        return RuntimeError("sm_divergence.pq_available() is False: the 'pq' extra is missing or too old")
    try:
        from sm_signing import SigAlg, load_signer

        load_signer(SigAlg.ML_DSA_65, bytes(32)).sign(b"probe")
    except Exception as exc:
        return exc
    return None


def require_pq() -> None:
    """Skip the calling test without the ``pq`` extra; fail it when
    ``SM_DIVERGENCE_REQUIRE_PQ=1`` says the extra must be there."""
    problem = pq_usable()
    if problem is None:
        return
    if os.environ.get(REQUIRE_PQ_ENV) == "1":
        raise RuntimeError(f"{REQUIRE_PQ_ENV}=1 but ML-DSA is not usable here; install the 'pq' extra") from problem
    pytest.skip("needs the 'pq' extra (uv sync --extra dev --extra pq)")


def ed_key(seed: int | None = None) -> bytes:
    """A 32-byte Ed25519 private key: fixed for a given ``seed``, fresh otherwise."""
    if seed is not None:
        return bytes([seed]) * 32
    return Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def did_of(key: bytes) -> str:
    return did_key_from_pubkey(public_from_private(key))


def sweep(agent_id: str = "agent-1") -> SweepResult[RecordView]:
    claims = [
        Claim(A, None, "present", RecordView(endpoint="https://one.example"), 1_751_600_000.0, "present"),
        Claim(B, None, "present", RecordView(endpoint="https://two.example"), 1_751_600_000.0, "present"),
    ]
    finding = Finding("endpoint", agent_id, {"field": "endpoint", "values": {A: "https://one.example"}})
    return SweepResult(agent_id, "DIVERGENT", 1_751_600_000.0, 60.0, claims, [finding])


def pq_signer(alg: str = "ml-dsa-65", seed: bytes | None = None) -> Signer:
    """A fresh ML-DSA signer, or the one derived from ``seed``."""
    from sm_signing import SigAlg, generate_secret, load_signer

    suite = SigAlg(alg)
    return load_signer(suite, seed if seed is not None else generate_secret(suite))


def kid_of(signer: Signer) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def pub_of(signer: Signer) -> str:
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))


def container(record: dict[str, Any]) -> dict[str, Any]:
    return cast(dict[str, Any], record[PQ_EXTENSION_KEY])


def entry(record: dict[str, Any], index: int = 0) -> dict[str, Any]:
    return cast(dict[str, Any], container(record)["signatures"][index])


def reseal(record: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Recompute ``record_id`` and the Ed25519 signature the way every sweeper
    does, in place."""
    body = {k: v for k, v in record.items() if k not in ("record_id", "signature")}
    record.clear()
    record.update(body)
    record["record_id"] = corr_digest(body)
    record["signature"] = sign(key, canonical(record))
    return record


def forge(record: dict[str, Any], key: bytes, mutate: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    """Model an attacker who holds (or can break) the Ed25519 key only: change a
    copy of ``record`` with ``mutate`` and reseal it classically, so that the
    post-quantum check is all that stands between the forgery and acceptance."""
    forged = copy.deepcopy(record)
    mutate(forged)
    return reseal(forged, key)


def flip_pq_signature(record: dict[str, Any]) -> None:
    """Flip one byte of the first entry's ML-DSA signature, keeping valid base64."""
    target = entry(record)
    sig = bytearray(base64.b64decode(target["sig"]))
    sig[0] ^= 0xFF
    target["sig"] = base64.b64encode(bytes(sig)).decode("ascii")


def resolver_for(*trusted: tuple[str, Signer]) -> PQKeyResolver:
    """A key resolver that trusts each ``(sweeper did, signer)`` pair: the
    signer's public key **for that sweeper only**. For a known sweeper it answers
    with that sweeper's key whatever ``kid`` is asked, so an entry naming another
    key fails (``kid-mismatch``)."""
    keys: dict[str, bytes] = {did: bytes(signer.public_key_bytes()) for did, signer in trusted}

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        return keys.get(issuer)

    return resolve


def resolver_by_kid(*trusted: tuple[str, Signer]) -> PQKeyResolver:
    """A key resolver indexed by sweeper AND ``kid``: for each ``(sweeper did,
    signer)`` pair it returns the signer's key when asked about that sweeper and
    that key's ``kid``, and ``None`` otherwise. This is the shape the README
    shows, and the one that lets a sweeper hold several keys."""
    keys: dict[tuple[str, str], bytes] = {
        (did, kid_of(signer)): bytes(signer.public_key_bytes()) for did, signer in trusted
    }

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        return keys.get((issuer, kid))

    return resolve


def store() -> BindingStore:
    from sm_signing import InMemoryBindingStore

    return cast("BindingStore", InMemoryBindingStore())


def pin(binding_store: BindingStore, did: str, signer: Signer) -> None:
    binding_store.pin(did, signer.alg, kid_of(signer), pub=pub_of(signer))
