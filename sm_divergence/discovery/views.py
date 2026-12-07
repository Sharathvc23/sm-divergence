"""RecordView — the discovery layer's view type (an implementation of the core
``View`` contract). What a registry claims about one agent, reduced to the fields
a discovery-divergence check compares.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import idna
from sm_resolver import Binding

# Discovery field names (also the kinds of the findings they produce).
ENDPOINT = "endpoint"
DID = "did"
# The integrity digest of the terminal discovery object a registry resolved to
# (a Resolution Target Object's `targetDigest`). Two registries agreeing on the
# endpoint but not on the digest have resolved to the same address serving two
# different documents: tampering at the host, not at the registry. Compared only
# when both sides carry one; a registry that serves no digest contributes None.
DIGEST = "digest"

_DEFAULT_PORTS = {"http": "80", "https": "443", "ws": "80", "wss": "443"}

# The canonicalization profile this module implements. RFC 3986 Section 6 names
# syntax-based normalization but leaves percent-encoding, dot-segments, empty
# versus root path, fragments and IDNA to the reader, so two conforming
# implementations can disagree — and a disagreement here is a false `endpoint`
# divergence between honest registries. This pins one profile; the test module
# `test_endpoint_canonicalization` is its vector set.
ENDPOINT_NORMALIZATION = "endpoint-normalization/0.2"

# RFC 3986 2.3. Percent-encoding one of these is equivalent to not encoding it,
# so the decoded form is canonical. Everything else stays encoded: %2F is an
# encoded slash and is NOT a path separator, and decoding it would merge two
# different endpoints.
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _normalize_percent(text: str) -> str:
    """Uppercase percent-encoding triplets and decode unreserved characters."""
    out: list[str] = []
    i = 0
    while i < len(text):
        if text[i] == "%" and i + 2 < len(text):
            triplet = text[i : i + 3]
            try:
                char = chr(int(triplet[1:], 16))
            except ValueError:
                out.append(triplet)
            else:
                out.append(char if char in _UNRESERVED else "%" + triplet[1:].upper())
            i += 3
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _remove_dot_segments(path: str) -> str:
    """RFC 3986 5.2.4, as written. A trailing ``.`` or ``..`` segment leaves its
    slash (``/a/b/..`` is ``/a/``, not ``/a``: two different addresses), and empty
    segments are segments (``/a//../b`` is ``/a/b``)."""
    out: list[str] = []
    rest = path
    while rest:
        if rest.startswith("../"):
            rest = rest[3:]
        elif rest.startswith("./"):
            rest = rest[2:]
        elif rest.startswith("/./"):
            rest = rest[2:]
        elif rest == "/.":
            rest = "/"
        elif rest.startswith("/../") or rest == "/..":
            rest = "/" + rest[4:]
            if out:
                out.pop()
        elif rest in (".", ".."):
            rest = ""
        else:
            end = rest.find("/", 1)
            if end == -1:
                end = len(rest)
            out.append(rest[:end])
            rest = rest[end:]
    return "".join(out) or "/"


def _ascii_host(host: str) -> str:
    """A host name as compared: IDNA 2008 (UTS #46, non-transitional), lowercase,
    no trailing dot; an IPv6 literal in brackets. Python's own ``idna`` codec is IDNA
    2003, which maps ``ß`` to ``ss`` and so names a different domain."""
    host = host.rstrip(".")
    if ":" in host:  # urlsplit strips the brackets of an IPv6 literal
        return f"[{host.lower()}]"
    if host.isascii():
        return host.lower()
    try:
        return idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        return host.lower()


def normalize_endpoint(value: str | None) -> str | None:
    """Canonicalize an endpoint under `endpoint-normalization/0.2`.

    Two spellings of the same address must compare equal, and two different
    addresses must not. The rules, and why each is where it is:

    - **scheme and host** are lowercased; **the path is not.** A path may address
      distinct resources by case, so folding it would merge two endpoints.
    - **the default port for the scheme** is dropped.
    - **an empty path** becomes ``/``; **dot segments** are removed (RFC 3986
      5.2.4).
    - **percent-encoding** is uppercased, and **unreserved characters are
      decoded** (RFC 3986 2.3). Reserved ones stay encoded: ``%2F`` is an encoded
      slash, not a path separator.
    - **the query is byte-sensitive.** Its semantics belong to the server;
      reordering or dropping parameters would assert an equivalence this profile
      cannot know holds.
    - **the fragment is removed.** It is not sent to the server, so it cannot
      distinguish two endpoints as addresses.
    - **hostnames** are compared as punycode under IDNA 2008 (UTS #46,
      non-transitional), and a trailing dot is removed; an IPv6 literal keeps its
      brackets.

    ``0.2`` (0.15.2) corrects three rules of ``0.1``, under which two different
    addresses could compare equal: a trailing dot segment dropped its slash
    (``/a/b/..`` became ``/a``), an IPv6 literal lost its brackets, and host names
    were encoded under IDNA 2003.

    A non-URI or unparseable value is returned unchanged: still compared, just
    not normalized. Guessing at a shape we do not recognize would be worse than
    comparing it literally.
    """
    if value is None:
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return value
    if not parts.scheme or not parts.netloc:
        return value
    try:
        port = parts.port  # a non-numeric or out-of-range port raises here
    except ValueError:
        return value
    scheme = parts.scheme.lower()
    host = _ascii_host(parts.hostname or "")
    userinfo = ""
    if parts.username is not None:
        userinfo = parts.username + (f":{parts.password}" if parts.password is not None else "") + "@"
    netloc = userinfo + host
    if port is not None and str(port) != _DEFAULT_PORTS.get(scheme):
        netloc += f":{port}"
    path = _remove_dot_segments(_normalize_percent(parts.path or "/"))
    return urlunsplit((scheme, netloc, path, parts.query, ""))


# The digest canonicalization profile this module implements. Sources spell one
# SHA-256 differently: a `sha256:` prefix with hex, bare hex, or base64url of the
# raw bytes (the form a DNS SvcParam carries). Compared as strings, two honest
# sources serving the same document would produce a false `digest` divergence.
# This pins one canonical form; `test_digest_normalization` is its vector set.
DIGEST_NORMALIZATION = "digest-normalization/0.1"

_DIGEST_PREFIXES = ("sha256:", "sha-256:")
_HEX_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA256_BYTES = 32


def _base64_sha256(text: str) -> bytes | None:
    """Decode base64 or base64url text that is exactly one SHA-256, else None."""
    if len(text) == 43:
        text += "="
    elif not (len(text) == 44 and text.endswith("=")):
        return None
    try:
        raw = base64.b64decode(text.replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == _SHA256_BYTES else None


def normalize_digest(value: str | None) -> str | None:
    """Canonicalize a SHA-256 digest under `digest-normalization/0.1`.

    The canonical form is ``sha256:`` followed by 64 lowercase hex characters.
    Accepted spellings, each with an optional ``sha256:`` / ``sha-256:`` prefix
    (prefix matched case-insensitively):

    - 64 hex characters, any case;
    - base64url or standard base64 of the 32 raw bytes, padded or not.

    Anything else is returned unchanged: still compared, just not normalized. A
    value this profile does not recognize (another algorithm, a truncated
    digest, an opaque token) is compared literally rather than guessed at.
    """
    if value is None:
        return None
    body = value
    lowered = value.lower()
    for prefix in _DIGEST_PREFIXES:
        if lowered.startswith(prefix):
            body = value[len(prefix) :]
            break
    if _HEX_SHA256.match(body):
        return "sha256:" + body.lower()
    raw = _base64_sha256(body)
    if raw is not None:
        return "sha256:" + raw.hex()
    return value


@dataclass(frozen=True)
class RecordView:
    """A single registry's claim about one agent id.

    ``endpoint`` — the address the registry serves (typically unsigned; a lying
    registry can set it freely). Normalized per RFC 3986 in ``comparable()`` so
    two spellings of the same address are not a false divergence.
    ``did`` — the agent's key identity, present only when the registry served a
    record the caller could VERIFY (e.g. a valid signed attestation). An
    unverifiable identity contributes no ``did`` — one valid record plus one
    forged one is not a disagreement between two authorities.
    ``digest`` — the integrity digest of the terminal discovery object
    (``targetDigest``), when the registry serves one. Canonicalized in
    ``comparable()`` so two spellings of one SHA-256 are not a false divergence.

    The remaining members are **not compared**; they position the claim.
    ``sequence`` / ``sequence_scope`` — the registry's renewable-lease position
    for this binding and the authority scope that sequence counts in (the
    Authority Evidence ``issuer``). Exposed through ``binding()`` so the kernel
    attributes a lagging registry as ``stale_binding`` rather than comparing a
    superseded target against the current one. ``authority_issuer`` is the same
    issuer, carried for the record: two registries validating the same subject
    through different issuers is the ordinary multi-registry case, so the issuer
    is provenance, never a field whose disagreement is charged.
    """

    endpoint: str | None = None
    did: str | None = None
    digest: str | None = None
    sequence: int | None = None
    sequence_scope: str | None = None
    authority_issuer: str | None = None

    def comparable(self) -> Mapping[str, str | None]:
        return {
            ENDPOINT: normalize_endpoint(self.endpoint),
            DID: self.did,
            DIGEST: normalize_digest(self.digest),
        }

    def binding(self) -> Binding | None:
        if self.sequence is None:
            return None
        return Binding(self.sequence, self.sequence_scope)
