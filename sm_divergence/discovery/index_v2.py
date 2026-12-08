"""LEGACY two-hop shape. Kept for registries still exposing it; new deployments
should resolve through ``KnownSubjectResolver`` (the ``known-subject-resolution-03``
profile), under which a registry returns a terminal target and never another
registry — the two-hop "index points, registry proves" topology is exactly what
that profile forbids (no inter-registry forwarding; a target MUST NOT be a
generic Resolution Registry). Under it an index is one registry among several.

NandaIndexV2Resolver — a THIN adapter for a two-hop index resolve (v2 API).

This is the shape the whole kernel/layer seam exists to enable: a small file
that maps one registry's protocol onto the ``sm-resolver`` ``Resolver`` contract,
with no machinery of its own. The index is a *pointer* layer, so resolving
one agent is two hops:

    1. GET {index_url}/api/v1/resolve?locator={locator}
         → { "locator": "...", "identifier": "...",
             "index_record": { "registry_url": "...", ... } }
       ``registry_url`` lives nested inside ``index_record`` — never at the
       top level — per the server's own ``ResolveResponse``/``IndexRecord``
       types. It is also nullable (e.g. organizations published only in DNS have no registry to
       point at); this resolver's hop2 cannot follow a null registry_url,
       so that case is reported as ``"error"``, not silently skipped.
    2. GET {registry_url}{record_path with identifier}
         → the agent record (e.g. an ai-catalog CatalogEntry)

Both hops are performed here and normalized to ``(Status, RecordView)`` — so an
index claim diffs against a by-id registry claim with no special-casing downstream.

**Identity correspondence** is the caller's to define: the same agent is a bare
id on a by-id registry and a URN locator on the index. ``locator_for`` maps
the canonical id to the Index's locator (default: the id already *is* the
locator). See WHITEPAPER §6.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx
from sm_resolver import Status

from .client import RecordAdapter, default_adapter, looks_absent
from .views import RecordView

LocatorFn = Callable[[str], str]

DEFAULT_RESOLVE_PATH = "/api/v1/resolve"
DEFAULT_RECORD_PATH = "/agents/{id}"


def identity_locator(agent_id: str) -> str:
    """Default ``locator_for``: the watch id already *is* the Index locator."""
    return agent_id


class NandaIndexV2Resolver:
    """Resolve a canonical id through a two-hop index, v2 API (resolve → registry → record)."""

    def __init__(
        self,
        index_url: str,
        *,
        locator_for: LocatorFn = identity_locator,
        resolve_path: str = DEFAULT_RESOLVE_PATH,
        record_path: str = DEFAULT_RECORD_PATH,
        adapter: RecordAdapter = default_adapter,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
        label: str | None = None,
    ) -> None:
        self.index_url = index_url.rstrip("/")
        self.locator_for = locator_for
        self.resolve_path = resolve_path
        self.record_path = record_path
        self.adapter = adapter
        self.timeout = timeout
        self._transport = transport
        self._label = label or self.index_url

    @property
    def label(self) -> str:
        return self._label

    async def _hop1(self, client: httpx.AsyncClient, locator: str) -> tuple[Status, tuple[str, str] | None]:
        """Resolve the locator to ``(registry_url, identifier)``, or a claim state."""
        try:
            resp = await client.get(
                f"{self.index_url}{self.resolve_path}", params={"locator": locator}, timeout=self.timeout
            )
        except Exception:
            return "error", None
        if resp.status_code == 404:
            return "absent", None
        if resp.status_code != 200:
            return "error", None
        try:
            doc = resp.json()
        except Exception:
            return "error", None
        if not isinstance(doc, dict):
            return "error", None
        if looks_absent(doc):
            return "absent", None
        index_record = doc.get("index_record")
        identifier = doc.get("identifier")
        if not isinstance(index_record, dict):
            return "error", None
        registry_url = index_record.get("registry_url")
        if not isinstance(registry_url, str) or not registry_url:
            return "error", None
        if not isinstance(identifier, str) or not identifier:
            return "error", None
        return "present", (registry_url.rstrip("/"), identifier)

    async def _hop2(
        self, client: httpx.AsyncClient, registry_url: str, identifier: str
    ) -> tuple[Status, RecordView | None]:
        """Fetch the pointed-to record and map it to a RecordView."""
        url = registry_url + self.record_path.replace("{id}", identifier)
        try:
            resp = await client.get(url, timeout=self.timeout)
        except Exception:
            return "error", None
        if resp.status_code == 404:
            return "absent", None
        if resp.status_code != 200:
            return "error", None
        try:
            doc = resp.json()
        except Exception:
            return "error", None
        if not isinstance(doc, dict):
            return "error", None
        if looks_absent(doc):
            return "absent", None
        try:
            return "present", self.adapter(doc)
        except Exception:
            return "error", None

    async def resolve(self, agent_id: str) -> tuple[Status, RecordView | None]:
        locator = self.locator_for(agent_id)
        async with httpx.AsyncClient(transport=self._transport) as client:
            status, pointer = await self._hop1(client, locator)
            if status != "present" or pointer is None:
                return status, None
            registry_url, identifier = pointer
            return await self._hop2(client, registry_url, identifier)
