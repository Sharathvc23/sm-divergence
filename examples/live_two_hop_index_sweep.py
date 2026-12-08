"""Corroborate a live two-hop index against two independent registries.

Unlike the other examples (network-free, mocked transports), this one talks to
REAL running services. It needs three base URLs, each given as a command-line
option or an environment variable:

  --index        SM_DIVERGENCE_INDEX_URL        the two-hop index (hop 1 resolves
                                                the URN locator to a registry_url)
  --registry     SM_DIVERGENCE_REGISTRY_URL     the registry that the index's
                                                registry_url points at (hop 2)
  --independent  SM_DIVERGENCE_INDEPENDENT_URL  an INDEPENDENT registry hosting
                                                its own separate claim about the
                                                same agent identity, unrelated to
                                                the index's own pointer

Three claims about the same watched id, from three independent sources:
  1. via the index's two-hop resolve (locator -> registry_url -> record)
  2. by asking the registry directly (bypassing the index)
  3. by asking the independent registry directly (a second registry that was
     never told about the index's copy at all)

Sources (1) and (2) always agree by construction: they resolve to the same
backend. Source (3) is the one that can diverge, and did, in a real run
captured in the transcript: creating an agent in the registry and an
independent card for the same identity in the independent registry, both
pointing at the same real URL, then editing ONLY the independent copy
(bypassing both the index and the registry) reproduced a live DIVERGENT
verdict:

    divergence-demo: DIVERGENT
     claim   index-v2 (via resolve)     present  endpoint=https://real.example/agent
     claim   registry-a (direct)        present  endpoint=https://real.example/agent
     claim   host-b (independent card)  present  endpoint=https://attacker.example/hijacked
     finding endpoint suspected {'field': 'endpoint', 'values': {
         'host-b (independent card)': 'https://attacker.example/hijacked',
         'index-v2 (via resolve)': 'https://real.example/agent',
         'registry-a (direct)': 'https://real.example/agent'}}

Restoring the independent copy re-swept back to AGREE. Full transcript in
examples/live_two_hop_index_sweep.OUTPUT.md (this script's setup steps aren't
reproduced here since they involve one-time registration calls against each
service; see that file for the setup calls used).

Both registries answer with an ai-catalog-shaped record (field `url`, not the
library's default `endpoint`), so a custom adapter maps `url` -> `endpoint`.

Run (after seeding matching records on all three services):
    python examples/live_two_hop_index_sweep.py \\
        --index https://index.example \\
        --registry https://registry-a.example \\
        --independent https://host-b.example
"""

from __future__ import annotations

import argparse
import asyncio
import os
from typing import Any

from sm_divergence import DivergenceDetector
from sm_divergence.discovery import HttpByIdResolver, RecordView
from sm_divergence.discovery.index_v2 import NandaIndexV2Resolver

DEFAULT_ORG_DOMAIN = "acme-corp.test"
DEFAULT_INDEPENDENT_DOMAIN = "divergence-demo.test"
DEFAULT_AGENT_ID = "divergence-demo"


def ai_catalog_adapter(record: dict[str, Any]) -> RecordView:
    """ai-catalog / A2A card records use `url`, not the library's default `endpoint`."""
    url = record.get("url")
    return RecordView(endpoint=str(url) if isinstance(url, str) and url else None)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Corroborate one agent across a live two-hop index, the registry it "
        "points at, and an independent registry.",
    )
    parser.add_argument(
        "--index",
        default=os.environ.get("SM_DIVERGENCE_INDEX_URL"),
        help="base URL of the two-hop index (env: SM_DIVERGENCE_INDEX_URL)",
    )
    parser.add_argument(
        "--registry",
        default=os.environ.get("SM_DIVERGENCE_REGISTRY_URL"),
        help="base URL of the registry the index points at (env: SM_DIVERGENCE_REGISTRY_URL)",
    )
    parser.add_argument(
        "--independent",
        default=os.environ.get("SM_DIVERGENCE_INDEPENDENT_URL"),
        help="base URL of the independent registry (env: SM_DIVERGENCE_INDEPENDENT_URL)",
    )
    parser.add_argument(
        "--org-domain",
        default=DEFAULT_ORG_DOMAIN,
        help=f"domain in the index locator urn:ai:domain:<domain>:agent:<id> (default: {DEFAULT_ORG_DOMAIN})",
    )
    parser.add_argument(
        "--independent-domain",
        default=DEFAULT_INDEPENDENT_DOMAIN,
        help=f"path prefix of the card on the independent registry (default: {DEFAULT_INDEPENDENT_DOMAIN})",
    )
    parser.add_argument(
        "--agent-id",
        default=DEFAULT_AGENT_ID,
        help=f"watched agent id (default: {DEFAULT_AGENT_ID})",
    )
    args = parser.parse_args(argv)
    missing = [
        flag
        for flag, value in (
            ("--index", args.index),
            ("--registry", args.registry),
            ("--independent", args.independent),
        )
        if not value
    ]
    if missing:
        parser.error(f"missing base URL(s): {', '.join(missing)} (pass the option or set its environment variable)")
    return args


async def main(args: argparse.Namespace) -> None:
    org_domain: str = args.org_domain

    def locator_for(agent_id: str) -> str:
        return f"urn:ai:domain:{org_domain}:agent:{agent_id}"

    detector = DivergenceDetector(
        [
            NandaIndexV2Resolver(
                args.index,
                locator_for=locator_for,
                record_path="/agents/{id}",
                adapter=ai_catalog_adapter,
                label="index-v2 (via resolve)",
            ),
            HttpByIdResolver(
                args.registry,
                path="/agents/{id}",
                adapter=ai_catalog_adapter,
                label="registry-a (direct)",
            ),
            HttpByIdResolver(
                args.independent,
                path=f"/{args.independent_domain}/{{id}}.json",
                adapter=ai_catalog_adapter,
                label="host-b (independent card)",
            ),
        ]
    )

    print(f"registries: {detector.registries}")
    results = await detector.check([args.agent_id])
    for r in results:
        print(f"\n{r.agent_id}: {r.verdict}")
        for c in r.claims:
            print(f"  claim  [{c.source}] status={c.status} view={c.view}")
        for f in r.findings:
            print(f"  finding [{f.kind}/{f.confirmation}] {f.detail}")


if __name__ == "__main__":
    asyncio.run(main(parse_args()))
