# sm-divergence — catch a cheating registry by corroboration

**Integrity for the sources agents resolve through. A registry (or a name
service, or a DID method) can lie by omission, tampering, or equivocation;
signing an artifact closes only tampering. This asks several sources the same
questions and makes any disagreement loud.**

Agents reach each other through middlemen — registries, indexes, DID methods —
and a middleman can lie:

- **tamper** — serve a false endpoint (or key) for an agent,
- **omit** — hide an agent that is actually registered,
- **equivocate** — tell different clients different things.

A self-certifying artifact (a signed AgentFacts-style record, a `did:key`)
defeats tampering — it can't be altered without breaking its signature. But *no
signature can prove what a source chose **not** to serve.* Omission and
equivocation are invisible to a single source.

The cheap, robust defense is one decentralized discovery already hands you:
**corroboration.** If an agent is reachable through two or more sources, ask all
of them the same question and treat any disagreement as a signal. That is all
this library does — enough to turn a silently cheating source into a loudly
diverging one. See the [whitepaper](WHITEPAPER.md) for the argument and the
[spec](SPEC.md) for the normative procedure.

This is the **reference implementation** of the IETF Internet-Draft
[*Multi-Source Corroboration for AI Agent Discovery*](https://datatracker.ietf.org/doc/draft-chandra-agent-registry-corroboration/):
the [`sm-resolver`](https://pypi.org/project/sm-resolver/) kernel is the claim
model and diff, and this package is the signing layer — the agent
self-description and the signed
[Corroboration Record](#the-corroboration-record) — plus the reference discovery
and identity layers.

`-02` is the published revision (submitted 30 October 2026) and is what this
release implements: it adds the claim-outcome vocabulary, requires a record to name
its signature algorithm, and aligns corroboration with **registry-assisted
resolution of known subjects** — the DAWN-aligned profile under which a
registry resolves a Known Subject (an agent name, an email, a DID) to a
*terminal* target in one hop, as a renewable lease with a `sequence`. This
release reads that sequence: a registry one step behind is attributed as
`stale_binding`, never accused of tampering, and two registries agreeing on an
address but not on its `targetDigest` are reported as `digest` — substitution
at the host, which an endpoint comparison cannot see. Both revisions and the diff between them are on the
datatracker, and the text of each is committed under [`draft/`](draft/),
byte-identical to what the IETF serves.

Requires Python 3.11 or later. The core has no cryptography dependency;
signing and verification live in the `attestation` extra, so you pull it only
when you use it.

> **The registry points; corroboration proves.** Resolution is one registry's
> answer for one known subject: a target, its authority evidence, its lease
> position. Corroboration is what a verifier does when it holds two such
> answers. This library never evaluates authority evidence — whether a target's
> authority is acceptable is local policy, and a sweeper that let it move the
> verdict would be doing trust evaluation. The issuer is carried as provenance
> and as the scope a sequence counts in. The sweeper is an auditor over a
> bounded, explicitly configured source set, and every lookup is exact: no
> enumeration, no fan-out beyond that set, no registry-to-registry forwarding.

> **Records carry their algorithm, bound to the key.** From
> `corroboration/0.3` a record names its signature algorithm, and a verifier
> derives the algorithm from the key type the sweeper's `did:key` encodes rather
> than trusting the record. Records issued at earlier versions carry no such
> member and remain verifiable.

> **Not a transparency log.** Corroboration catches a source that disagrees with
> its peers; it does not stop a *single* source lying *consistently* to a
> first-time caller. That last mile is transparency-log territory (WHITEPAPER §7).

## Where it fits

A **DNS/CA-pillar** primitive in the [Project NANDA](https://projectnanda.org)
four-pillar model (DNS / CA / Orchestration / Attestation): it protects the
integrity of *discovery and identity resolution themselves*. NANDA's discovery is
multi-source **by design** — a lean Index delegating to a quilt of registries —
and corroboration is only *possible* because of it: the redundancy built for
resilience doubles as an integrity check. This library turns that latent property
into an active one, the concrete mechanism behind **accountable discovery** — a
federated registry that is not merely decentralized but *auditable*.

## Install

```bash
pip install sm-divergence                 # omission + endpoint/key checks (httpx only)
pip install "sm-divergence[attestation]"  # + verified-DID checks (Ed25519/did:key)
pip install "sm-divergence[dns]"          # + a DNS zone as a source (SVCB / TXT)
pip install "sm-divergence[ans]"          # + a registration log, with receipt verification
pip install "sm-divergence[attestation,pq]"  # + optional post-quantum (ML-DSA) signatures on records
```

## Quick start

```python
import asyncio
from sm_divergence import check_once

results = asyncio.run(
    check_once(
        ["https://registry-a.example", "https://registry-b.example"],
        ["agent-1", "agent-2"],
    )
)
for r in results:
    print(r.agent_id, r.verdict)  # agent-1 DIVERGENT   (AGREE / DIVERGENT / INSUFFICIENT)
    for f in r.findings:
        print(" ", f.kind, f.confirmation, f.detail)
        # endpoint suspected {'field': 'endpoint',
        #                     'values': {'https://registry-a.example': 'https://real.example/',
        #                                'https://registry-b.example': 'https://attacker.example/'}}
```

Each `check` returns one `SweepResult` per subject — a **verdict** (`AGREE`,
`DIVERGENT`, or `INSUFFICIENT` when fewer than two sources answered decisively),
the claims, and the findings. A finding is `suspected` when first seen and
`confirmed` once re-observed past the detector's `staleness_window_s` (so
legitimate propagation lag isn't mistaken for tampering).

Long-running? Keep a detector and route new findings to your alert sink — it
deduplicates, so a persisting divergence fires your callback once:

```python
from sm_divergence import DivergenceDetector

detector = DivergenceDetector(
    ["https://registry-a.example", "https://registry-b.example"],
    on_finding=lambda f: alert(f.kind, f.agent_id, f.detail),
    staleness_window_s=300,
)
await detector.check(watch_ids=my_agent_ids)  # call each poll cycle
```

### The Corroboration Record

Every sweep can be sealed into a signed, content-addressed **Corroboration
Record** (draft §9) — the auditable proof that the checks ran, emitted for every
subject *whatever the verdict* (the `AGREE` record is the positive attestation,
not just the `DIVERGENT` ones):

```python
from sm_divergence import sign_sweep, verify_corroboration_record

records = sign_sweep(results, sweeper_private_key=my_ed25519_key)  # needs [attestation]
# record_id = SHA-256(JCS(body)); signed by the sweeper's did:key
assert all(verify_corroboration_record(r) for r in records)  # verifies offline
```

#### Post-quantum signatures (optional)

A record can also carry ML-DSA (FIPS 204) signatures next to its Ed25519
signature, in the hybrid container of the profile `sm-signing/hybrid/v1`
(SPEC §13.3). It needs the `pq` extra. The record stays `corroboration/0.4`:
every earlier release still verifies it, and a record issued without
`pq_signer` is byte-for-byte what it always was.

```python
from sm_signing import SigAlg, generate_secret, load_signer
from sm_divergence import check_corroboration_record, sign_sweep

ml_dsa = load_signer(SigAlg.ML_DSA_65, generate_secret(SigAlg.ML_DSA_65))
records = sign_sweep(results, sweeper_private_key=my_ed25519_key, pq_signer=ml_dsa)

# The keys you trust, indexed by sweeper AND kid. The resolver is asked about
# the record's own sweeper only, and a sweeper may sign with several keys (two
# entries while it rotates keys); a map from sweeper to one key would fail the
# other entry and reject the record.
from sm_signing import key_id

pk = ml_dsa.public_key_bytes()
trusted = {(my_sweeper_did, key_id(pk)): pk}
result = check_corroboration_record(
    records[0],
    pq_policy="pq-required",  # or "auto"; the default is "classical"
    pq_key_resolver=lambda issuer, alg, kid: trusted.get((issuer, kid)),
)
result.ok, result.pq_status, result.pq_reason, result.pq_key_source
# (True, 'verified', 'verified', 'resolver')
```

Verification defaults to `pq_policy="classical"`, which ignores the container:
`auto` would reject a record with a damaged container that earlier releases
accept, so checking it is the verifier's choice. Under `auto` an entry that
cannot be checked (no backend, no key) leaves the record accepted on Ed25519 and
reported `not-checked`, never `verified`. Under `pq-required` the record needs a
post-quantum signature that verifies under a key you trust (your resolver, or a
key pinned with `pq_binding_store`); the record's own `pub` is not enough unless
you pass `pq_trust_inline_pub=True`.

When you give a resolver and it returns `None` for the record's sweeper and
`kid`, that key is unknown to you, and the record's own `pub` does not stand in
for it: the entry is `not-checked` / `key-untrusted`, so a key you hold for one
sweeper, or a key someone put in `pub`, is never reported `verified` for another
sweeper's record. Under `auto` such a record is still accepted on its Ed25519
signature alone, as a record with no container would be; under `pq-required` it
is rejected. `pq_trust_inline_pub=True` is the explicit way to count it, and
with a resolver it needs one that can say "this sweeper is enrolled": build it
with `pq_issuer_key_resolver({sweeper_did: [multibase ML-DSA key, ...]})`, or set
`__sm_pq_issuer_aware__ = True` on your own resolver once it raises
`PQKeyNotEnrolledError` (never returns `None`) for an unknown `kid` of a sweeper
it holds keys for. Any other resolver with `pq_trust_inline_pub=True` raises
`ValueError`. `pq_verified` is `True` only for a key from your resolver or a pin.

The marker is a promise about behaviour. `functools.partial`, a lambda and a
bound method that wrap a marked resolver drop it, so the call then raises.
`functools.wraps` / `update_wrapper` and `functools.lru_cache` copy it, so such a
wrapper must keep the contract: never swallow `PQKeyNotEnrolledError`, and never
return `None` for a sweeper the resolver holds keys for. Asked about an unknown
`kid` of an enrolled sweeper, the helper's resolver raises
`PQKeyNotEnrolledError`: under `auto` the record is then accepted on its Ed25519
signature as `not-checked` / `key-untrusted`; under `pq-required` it is rejected.
The low-level `sm_divergence.pq.check` applies the same guard, and treats any
truthy switch as asking for trust on first use.

`pq_pin_new=True` pins the key of a record that passed every check, never of one
that was rejected, and only a key your resolver returned or that is already
pinned. A key that only the record's own `pub` vouches for is pinned only with
`pq_trust_inline_pub=True`: that is trust on first use, and whoever signs first
for that sweeper decides the pin.

#### Algorithms of formats this library only verifies

A transparency log's receipt and status token (COSE, ES256) and the signed
record behind the verified-DID adapter (Ed25519) are formats defined elsewhere,
so this library does not add algorithms to them. Each has an explicit
allow-list, `allowed_algs`, whose default is the one algorithm earlier releases
accepted; anything else is refused with a reason that names the algorithm
(`ReceiptError.reason`, `verify_signed_record(...).reason`). SPEC §13.1 lists
every place a signature is verified.

## CLI

```bash
python -m sm_divergence check \
    --resolution-registry https://registry-a.example \
    --resolution-registry https://registry-b.example \
    --watch orders@moon-bakery.example
```

Exit **0** when the sources agree, **2** when any divergence is found (so a cron
or CI step fails loudly), **1** on a usage error. `--resolution-registry URL` is
a Resolution Registry implementing the `known-subject-resolution-03` profile
(`POST /resolve`; `--identity-type` sets the Subject Identity type, default
`agent-name`); `--registry URL` a NEST-style by-id registry; `--nanda-index URL`
the legacy two-hop Index. They mix freely. Add `--json` for machine output,
`--attestation` to also compare verified DIDs.

## What it compares

Every finding is `omission` (present on one source, positively absent on another)
or the name of a view field whose values disagree. The detail is uniform:
`{"field": <name>, "values": {source: value}}` (or `{"present_on", "missing_from"}`
for omission), so a consumer parses findings the same way at every layer.

| Kind | Meaning |
| --- | --- |
| `omission` | One source serves the id; another **positively** reports it absent (404 / soft-404). An *unreachable* source is excluded — a timeout is not a claim. |
| `endpoint` | Discovery sources disagree on an agent's endpoint. |
| `digest` | Discovery sources agree on the endpoint but disagree on the integrity digest of what it serves (`targetDigest`) — the same host serving two documents. Compared only when both sides carry one. |
| `stale_binding` | A registry serves a subject-to-target binding whose lease `sequence` is below the current one in the same authority scope. Attributed to that source and withheld from the field comparison: being behind is not disagreeing. |
| `did` | Discovery sources with a **verified** attestation disagree on the key. One valid record + one forged one is *not* a disagreement — only proven DIDs count. |
| `key` | Identity sources (DID methods) disagree on the agent's verification key. |
| `source_equivocation` | One source, observed from several **vantages**, disagrees with *itself* on a field — equivocation by that source, distinct from disagreement between sources. |
| `agent_equivocation` | The agent's *own key* signed two different self-descriptions at the same `seq` — key compromise or a lying agent (the one finding about the agent, not a source). |
| `stale_description` | A source serves a self-description behind the highest `seq` (replay / lag). |

## Architecture — a kernel and its layers

The primitive factors into a source-agnostic **kernel** and a **layer** per thing
a middleman can be asked. Each layer supplies its own view and thin resolvers;
the kernel is untouched.

```
sm-resolver  (dependency)  the source-agnostic kernel — Resolver[T], the View
                           contract, Claim, diff_claims, Corroborator, SweepResult
sm_divergence/
  discovery/   registry-integrity layer — RecordView + KnownSubjectResolver
               + HttpByIdResolver (NEST) + NandaIndexV2Resolver + AnsV2Resolver
               + AnsLogResolver (a registration log's public badge)
               + CatalogResolver (a published AI Catalog document)
               + DnsSvcbResolver / DnsTxtResolver (a DNS zone as a source)
  identity/    key-consistency layer — DidView + DidKeyResolver / DidWebResolver
               / UniversalResolverResolver + signed self-description
  record.py    the signed Corroboration Record (draft §9)
```

The kernel now lives in its own package,
[`sm-resolver`](https://github.com/Sharathvc23/sm-resolver) — `sm-divergence` is
the reference set of layers built on it. Everything below is re-exported from the
top level, so `from sm_divergence import Corroborator, Finding, …` is unchanged.

**Sources of different formats mix in one run.** A `Resolver` hides one source's
wire format and normalizes its answer to the same view the diff understands:

```python
from sm_divergence import DivergenceDetector, HttpByIdResolver, NandaIndexV2Resolver

await DivergenceDetector(
    [
        HttpByIdResolver("https://nest.example"),  # GET /api/agents/{id}
        NandaIndexV2Resolver("https://index.example"),  # two-hop resolve → record
    ]
).check(["agent-1"])
```

**A DNS zone is a source too.** `DnsSvcbResolver` reads the SVCB rows at the
agent's FQDN and `DnsTxtResolver` the `v=ans1` TXT rows at `_ans.{fqdn}`, so
what a zone publishes can be corroborated against what a registry answers:

```python
from sm_divergence import DivergenceDetector, DnsSvcbResolver, KnownSubjectResolver

await DivergenceDetector(
    [
        KnownSubjectResolver("https://registry.example"),  # POST /resolve
        DnsSvcbResolver(protocol="a2a"),  # SVCB at the agent's FQDN
        # the same zone through a second recursive resolver: a zone that answers
        # differently by vantage is reported as source_equivocation
        DnsSvcbResolver(protocol="a2a", nameservers=["192.0.2.53"], vantage="resolver-b"),
    ]
).check(["agent.example.com"])
```

`DnsZoneResolver` is the two as one source — SVCB first, TXT only when the zone
publishes no SVCB row — so a zone that uses one record shape is not reported as
an omission by the other. `DohQuery(url)` reaches a recursive resolver by DNS
over HTTPS: pass it as `query=` where UDP port 53 is filtered, or to observe a
zone through a second, independent resolver.

By default the zone's claim is the **descriptor** it names (compared with a
registry's terminal target) and that descriptor's digest; pass
`target="service"` to compare the service endpoint instead. The agent-specific
SvcParamKeys have no assigned code point, so `SvcParamKeyMap` says which key
plays which role. `require_dnssec=True` turns an answer — or a denial — the
recursive resolver did not authenticate into an `error`, never an `absent`. The
adapter makes no HTTP request: it does not fetch the descriptor or check the
digest against it. Needs the `dns` extra.

**A registration log is a source too.** `AnsLogResolver` reads a transparency
log's public badge for an agent — no credential — and reduces the DNS records
that badge attests by the same rules as the DNS resolvers, so the log and the
live zone are read alike:

```python
from sm_divergence import AnsLogResolver, DivergenceDetector, DnsSvcbResolver

await DivergenceDetector(
    [
        AnsLogResolver("https://log.example", protocol="a2a"),  # located via _ans-badge.{fqdn}
        DnsSvcbResolver(protocol="a2a"),  # what the zone publishes now
    ]
).check(["agent.example.com"])
```

A zone record changed after it was sealed is an `endpoint` or `digest` finding.
A revoked or expired registration is an `error` claim with that outcome, never
an `absent`; so is a name with no badge row, since the log was never asked.
Needs the `dns` extra.

Give it the log's verification keys and nothing unsigned is used: the event is
read from the log's signed receipt (signature and Merkle inclusion proof
checked) and the status from its signed, short-lived status token. Anything that
does not verify is `error`/`unverifiable`.

```python
AnsLogResolver("https://log.example", root_keys=open("pinned-root-keys.txt").read())
```

Pin the keys out of band: keys fetched from the log being read show only that it
is self-consistent. A verified receipt proves inclusion under the root it
states, not that the root is current or that no later event supersedes it.
Needs the `cose` extra (`pip install "sm-divergence[ans]"` brings both).

`AnsV2Resolver` reads a by-id record route instead. Because such a route may
answer `404` for an agent the caller is not allowed to see, a `404` there is no
claim by default, never a false `absent`; pass `not_found_is_absent=True` only
where a `404` can mean nothing but "does not exist". It reads the record's
`endpoints[]` list — `protocol=` picks the entry, `target=` the descriptor or
the service endpoint.

**A published catalog is a source too.** `CatalogResolver` reads a publisher's
AI Catalog document (by default `/.well-known/ai-catalog.json`) and takes the
entry whose `identifier` names the subject: its `url` is the descriptor and its
`digest` the descriptor's digest.

```python
from sm_divergence import CatalogResolver, DivergenceDetector, DnsSvcbResolver

await DivergenceDetector(
    [
        CatalogResolver("https://agent.example.com", artifact_type="application/a2a-agent-card+json"),
        DnsSvcbResolver(protocol="a2a", owner_for=lambda agent_id: "agent.example.com"),
    ]
).check(["urn:air:agent.example.com:support"])
```

No catalog at all is an `error` — the publisher said nothing — and so is a
subject not found while part of the listing sits in a nested catalog that was
not read (`follow_nested=True` reads them, within bounds). Only a catalog read
in full that lists no such identifier is `absent`. A redirect is not followed
unless `follow_redirects=True`. Artifacts are never fetched.

Some directories give every revision of an agent a new, content-addressed
identifier and carry the agent card inline. `match_on="displayName"` compares
another entry member instead, the latest revision is taken, and
`inline_endpoint=a2a_interface_url("JSONRPC")` reads the agent's service
endpoint out of the inline card.

**One subject, many names.** A zone knows an agent by FQDN, a log by an entry
id, a catalog by an identifier. `SubjectMap` holds those names and hands each
resolver its mapping:

```python
subjects = SubjectMap({"support-agent": {"fqdn": "agent.example.com", "catalog": "urn:air:example.com:support"}})
DnsZoneResolver(owner_for=subjects.name("fqdn"))
CatalogResolver("https://example.com", identifier_for=subjects.name("catalog"))
```

A subject with no name for a source is an `error` claim from that source —
excluded, never `absent` — so a gap in the mapping cannot show up as an
omission.

`examples/live_sweep.py` runs any of these against live sources from the command
line: `python examples/live_sweep.py agent.example.com --zone --doh <resolver>
--log <log> --log-keys <file>`.

Digests are canonicalized before they are compared (`digest-normalization/0.1`),
so one SHA-256 served as hex by a registry and as base64url by a zone is not a
false `digest` divergence.

**Identity layer** — catches a `did:web` (or a Universal Resolver) serving a
different verification key than the agent's self-certifying `did:key` root, a
`key` divergence (the identity analogue of a tampered endpoint):

```python
from sm_divergence import Corroborator, DidKeyResolver, DidWebResolver

await Corroborator(
    [
        DidKeyResolver(did_for=lambda a: agent_did_key[a]),  # offline root of truth
        DidWebResolver(did_for=lambda a: agent_did_web[a]),  # fetched, may be hijacked
    ]
).check(agent_ids)
```

**A new format or layer is a thin adapter** — a view with a `comparable()` and a
`Resolver` that returns it; the generic `Corroborator` + `diff_views` do the rest:

```python
from collections.abc import Mapping
from dataclasses import dataclass
from sm_divergence import Corroborator


@dataclass(frozen=True)
class MyView:
    field: str | None = None

    def comparable(self) -> Mapping[str, str | None]:
        return {"field": self.field}


class MyResolver:
    label = "src-a"

    async def resolve(self, agent_id): ...  # -> (Status, MyView | None)


await Corroborator([MyResolver(), ...]).check(agent_ids)
```

**Signed correspondence** — the same agent is a bare id on one registry, a URN
locator on an Index, a `did:web` on a domain, and corroboration can't infer that
these are the same agent. Instead of trusting a caller-supplied mapping, let the
agent *sign* its own aliases + endpoints; verify offline and drive the resolvers
from the verified names, so a source that disagrees is contradicting the agent's
own signature:

```python
from sm_divergence import (
    build_self_description,
    HttpDescriptionResolver,
    corroborate_descriptions,
    signed_alias_for,
    DidWebResolver,
    AliasClosureResolver,
    binds_by_key,
)

# the agent signs (bumping seq on every re-issue), with its did:key's private key.
# The bundle is the draft §8 shape: {version, subject, seq, aliases, endpoints, signature}.
bundle = build_self_description(
    aliases={"web": "did:web:acme.org", "nanda": "urn:ai:…:acme"},
    endpoints=["https://acme.example/agents/acme"],
    private_key=agent_ed25519_private_bytes,
    seq=5,
)

# a consumer fetches the description from EVERY source and reconciles it —
# omission / replay / agent-equivocation on the description itself become findings:
recs = await corroborate_descriptions(
    [HttpDescriptionResolver(s) for s in source_urls],
    ["acme"],
)
canonical = recs["acme"].canonical  # None if the agent equivocates
sds = {"acme": canonical} if canonical else {}

# drive resolvers from the PROVEN aliases, with closure so a claimed alias that
# doesn't bind back to the did:key contributes no claim (never a false divergence):
web = DidWebResolver(did_for=signed_alias_for(sds, "web"))
web = AliasClosureResolver(web, lambda a: sds[a].subject if a in sds else None, binds_by_key)
```

> The kernel lives in [`sm-resolver`](https://github.com/Sharathvc23/sm-resolver);
> `sm-divergence` is the reference layers built on it. The top-level public API is
> unchanged.

For verified-DID comparison over signed records shaped
`{"record": {..., "did": "did:key:z…", "endpoint": …}, "sig": "<b64 ed25519 over JCS(record)>"}`,
use the built-in adapter (needs the `attestation` extra):

```python
from sm_divergence import DivergenceDetector, signed_record_adapter

DivergenceDetector(registries, adapter=signed_record_adapter())
```

## Related packages

| Package | Role |
| --- | --- |
| [`sm-bridge`](https://github.com/Sharathvc23/sm-bridge) | NANDA-compatible registry endpoints + Quilt-style deltas — *produces* the multi-source surface this corroborates across. |
| [`sm-chapter`](https://github.com/Sharathvc23/sm-chapter) | Minimal registry/discovery server — a natural *consumer* that runs a divergence check each cycle. |
| [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) | The shared Ed25519 / JCS signing convention this library's optional DID check verifies. |

## Develop

```bash
make ci-local   # uv: sync → ruff → format → mypy --strict → pytest
```

## License

[MIT](LICENSE)

---

*First published: 2026-07-04 | Last modified: 2026-10-30*

*Published by [Stellarminds.ai](https://stellarminds.ai) under the MIT licence.
Aligned with [Project NANDA](https://projectnanda.org) standards.*
