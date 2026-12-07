# Corroboration Divergence — Detection Procedure

**Spec version:** `divergence/0.4-draft`
**Status:** DRAFT / Working Draft
**Version identifier (wire):** `divergence/0.3`
**Last edited:** 2026-12-06
**Signing/identity substrate (optional):** JCS canonicalization, Ed25519, `did:key` — the convention shared across the `sm-*` family. Optional post-quantum (ML-DSA, FIPS 204) signatures on the Corroboration Record follow the hybrid profile `sm-signing/hybrid/v1` (§13.3).

The keywords MUST, MUST NOT, SHOULD, SHOULD NOT, MAY are to be interpreted as in RFC 2119.

This procedure is specified normatively in the IETF draft [*Multi-Source
Corroboration for AI Agent Discovery*](https://datatracker.ietf.org/doc/draft-chandra-agent-registry-corroboration/)
(revision `-02`); `sm-divergence` is that
draft's reference implementation. Parenthesised `draft §N` citations below point
at the corresponding draft section. **CORR-DIGEST** is `lowercase-hex(SHA-256(JCS(v)))`; values in
digest-bearing fields MUST NOT be JSON floats.

---

## 1. Introduction

A consumer that reaches an agent through more than one **source** — two
registries, two DID methods, two catalogs — can detect a cheating source by
comparing what each claims. This document specifies that comparison: how one
source's claim about one agent is classified, how a claim is reduced to a
comparable **view**, and how views across sources are diffed into findings.

The procedure is source-, format-, and layer-agnostic. It fixes the *decision
procedure* (claim classification, the view contract, the diff) normatively and
treats the byte-level fetch as an injectable detail, because the value is in the
diff, not the wire format. The same procedure serves a **discovery** layer
(comparing registries about an agent's endpoint) and an **identity** layer
(comparing DID methods about an agent's key); §7 gives both.

### 1.1 Scope

Owns:

- The **claim classification** for one source × vantage × agent: `present`,
  `absent`, or `error` (§3).
- The **view contract** — how a present claim is reduced to comparable fields,
  with canonicalization (§4).
- The **diff** turning claims into `omission`, `source_equivocation`, and
  per-field findings, with confirmation (§5).
- The **verdict** per subject and the signed **Corroboration Record** (§6, §9).

Does NOT own: the source itself; the record/document format or its signing (a
consumer supplies a resolver that maps a source answer to a view); remediation or
policy on a finding; and any append-only/witnessed transparency log.

### 1.2 Why a separate procedure

Tampering is defeated by self-certifying records — an orthogonal mechanism that
verifies the *content* of a served artifact. Omission and equivocation cannot be
defeated that way (a withheld artifact has no signature; two equivocating
artifacts are each individually valid), so they require a distinct procedure —
comparison across sources — with a distinct failure mode and distinct evidence.

## 2. Terminology

| Term | Meaning |
| --- | --- |
| **Source** | Anything that answers "what do you have for agent *X*?" — a registry, a DID method, a catalog. |
| **Vantage** | A network perspective a source is observed from (a region, a resolver instance); MAY be `null`. Preserved as a distinct axis from *source* (draft §3). |
| **Watch set** | The agent ids a consumer compares across sources. |
| **Claim** | One source's answer about one agent from one vantage at one instant: `(source, vantage, status, view, observed_at)`, classified `present`/`absent`/`error` (§3). |
| **View** | The comparable reduction of a present claim: named string fields via `comparable()` (§4). |
| **Resolver** | The per-source adapter: canonical id → `(Status, View)` (§6). MAY expose a `vantage`. |
| **Corroborator** | The orchestration: resolve all (source, vantage), diff, confirm, and return a verdict per subject (§6). |
| **Finding** | One detected disagreement: `{kind, agent_id, confirmation, detail}` (§5). |
| **Verdict** | A subject's sweep outcome: `AGREE`, `DIVERGENT`, or `INSUFFICIENT` (§6). |

## 3. Classifying one source's claim

For a source *S* and agent *A*, a consumer MUST resolve exactly one of:

- **`present`** — *S* served a claim for *A*, reduced to a view (§4).
- **`absent`** — *S* positively asserts *A* is unknown. A consumer MUST treat an
  HTTP `404` as `absent`, and SHOULD treat a `200` whose body positively signals
  not-found (e.g. `{"success": false}`, or an `error` containing "not found") as
  `absent` (the "soft-404" some sources return).
- **`error`** — any other outcome: connection failure, timeout, non-`404` error
  status, unparseable body, or an answer the resolver cannot map to a view.

An `error` claim MUST be excluded from the diff (§5) entirely. It is NOT `absent`.
This is normative and central: **a source that failed to answer has asserted
nothing, and MUST NOT be treated as claiming the agent is absent** — otherwise
every transient fault becomes a false omission.

## 4. The view contract

A `present` claim MUST be reduced to a **view**: an object exposing
`comparable() → Mapping[field_name, str | None]`. The map's keys are the fields
that participate in the diff; a value of `None` never participates (an
unverifiable or missing field is not a disagreement). The view type is the
layer's choice — discovery uses `RecordView{endpoint, did}`, identity uses
`DidView{key}` — and the diff (§5) is identical regardless.

**Canonicalization (draft §5).** A layer MUST canonicalize a field before it
enters the view, so two references to the same resource compare equal. For
URI-valued fields (e.g. `endpoint`) an implementation MUST apply RFC 3986 §6
syntax-based normalization — lowercase scheme and host, drop the scheme's default
port, empty path → `/`. The reference implementation pins one profile,
`endpoint-normalization/0.2` (`ENDPOINT_NORMALIZATION`, `normalize_endpoint`):
dot segments are removed per RFC 3986 §5.2.4 as written (a trailing `.` or `..`
segment keeps its slash), an IPv6 literal keeps its brackets, host names are
compared as A-labels under IDNA 2008 (UTS #46, non-transitional, without STD3
rules), and a value whose port is not a number in range is not a URI this profile
recognises and is compared unchanged. For key-valued fields the `did:key`
multibase form is the comparison encoding. Where a field carries its own proof (a signed record's `did`,
a key), the resolver MUST populate it only from a verified artifact whose subject
binds to the outer id; on any verification failure the field is `null`, and an
unverified value MUST NOT produce a divergence against a verified one
(no-laundering).

**Profile versions and stored records (0.15.2).** `endpoint-normalization/0.2`
(sm-divergence 0.15.2) changes the normalized view of some inputs that
`endpoint-normalization/0.1` (0.15.1 and earlier) normalized differently, so
sweepers on 0.15.1 and on 0.15.2 sign **different views for the same input**. The
inputs affected are: an IPv6 literal (`0.1` dropped its brackets), a host name with
a character IDNA 2003 and IDNA 2008 treat differently (`ß` and final `ς` are mapped
to `ss` and `σ` under `0.1` and kept under `0.2`; a name IDNA 2008 refuses, such as
one with a joiner outside its context, falls back to the lowercased raw name), and
a path whose dot-segment removal differs (a trailing `.` or `..` segment, or `..`
after an empty segment such as `//`). Every other input normalizes as before.

A Corroboration Record (§9) embeds each claim's view as it was normalized when it
was sealed, and **carries no profile marker**: neither the record nor its
`version` says which normalization produced a view, and the record version is
`corroboration/0.4` under both releases. A verifier therefore:

1. verifies the signature and `record_id` over the bytes as stored, and never
   re-normalizes a stored view first. Records sealed by either release verify
   under either release;
2. reads a stored `endpoint` as a value, not as an input to normalize again.
   `0.1` output cannot be mapped to `0.2` output in general (the brackets, the `ß`
   and the trailing slash are gone);
3. compares `endpoint` values across records only when it knows both were sealed
   under the same profile: from the sweeper's release, which a deployment should
   pin and record beside each sweeper key, or from `observed_at` against the date
   that sweeper moved to 0.15.2. When it does not know, a difference between two
   such values whose inputs fall in the classes above is inconclusive, not a
   divergence, and agreement between them is not evidence of agreement either.

A finding inside one record was computed from views normalized by one profile, so
re-deriving it from that record's own claims is unaffected.

## 5. The diff

Input is the set of claims for one agent in one sweep (each a `(source, vantage,
status, view, observed_at)` tuple). `error` claims contribute nothing. For each
id in the watch set:

### 5.1 `omission`

Emit an `omission` finding iff the id is `present` on ≥1 source AND `absent` on
≥1 other. Both sides MUST be positive claims; an `error` (no-claim) source
contributes to neither. Detail: `{present_on, missing_from}` (sorted source
lists).

### 5.2 `source_equivocation` (draft §6.3)

For each source observed from more than one vantage, if that source's vantages
yield differing non-`None` values for a field, emit a `source_equivocation`
finding attributing that source. Detail: `{source, field, values}` where `values`
maps vantage labels to values. A source under `source_equivocation` for a field
contributes **no** single agreed value to §5.3 for that field (a source that
disagrees with itself cannot corroborate); its per-vantage values are retained for
audit.

### 5.3 Field divergence

For each field name appearing in any present view's `comparable()`, take each
non-equivocating source's value agreed by its vantages. Emit a finding of `kind =
<field name>` iff more than one distinct value appears **across sources**. Detail
is uniform: `{"field": <name>, "values": {source: value}}`. Thus discovery yields
`endpoint` / `did` findings and identity yields `key` findings, from the same code.

### 5.4 Determinism

The diff MUST be pure: deterministic ordering, no I/O, no raising. A single id
MAY produce multiple findings (e.g. an `omission` and a field divergence).

### 5.5 Confirmation (draft §7)

Every claim carries `observed_at` (epoch seconds). Every finding carries a
`confirmation` state: **`suspected`** on first observation, **`confirmed`** once
re-observed in a later sweep whose `observed_at` exceeds the first observation by
at least the deployment's configured **staleness window** (derived from the
sources' propagation characteristics). The window absorbs legitimate propagation
lag; only persistent disagreement is confirmed. Confirmation is evaluated
deterministically from recorded timestamps — no external clock — and a finding's
dedup fingerprint MUST exclude `confirmation`. Consumers SHOULD treat `suspected`
as a monitoring signal and `confirmed` as evidence.

## 6. Resolver and Corroborator

A **Resolver** hides one source's wire format: given a canonical agent id it
performs *that* source's query, applies *that* source's native verification, and
returns `(Status, View)` (§3–4). A resolver MUST NOT raise — an unreachable or
unparseable source is `error` (§3), never a false `absent` — and carries a stable
`label` naming the source in findings. Because every resolver returns a view,
§5's diff is unchanged by format heterogeneity; resolvers of different formats
MAY be compared in one run.

A **Corroborator** takes two or more resolvers, resolves each watch id against
each `(source, vantage)`, applies §5, and returns one result per subject: a
**verdict** and the claims (with `error` claims retained for audit) and findings.
Resolvers are deduped by `(label, vantage)`. The verdict is **`INSUFFICIENT`**
when fewer than two decisive (`present`/`absent`) claims exist (nothing to
corroborate — a Corroborator MUST NOT report agreement in that case),
**`DIVERGENT`** when any finding is present, else **`AGREE`**. It SHOULD
deduplicate emitted findings by a stable fingerprint over `{kind, agent_id,
detail}`, so a persisting divergence notifies once while still appearing in each
check's full result.

## 7. Layer instantiations (reference)

### 7.1 Discovery layer — `RecordView{endpoint, did, digest}` + lease position

The compared fields are `endpoint`, `did`, and `digest`. The view also carries a
**lease position** — `sequence` and `sequence_scope` — exposed through
`binding()` per kernel SPEC §3b, and an `authority_issuer` for the record. None
of those three is compared: two registries validating the same subject through
different issuers is the ordinary multi-registry case, and a sequence is only
meaningful within one issuer's scope. The kernel's supersession rule (kernel
SPEC §4e) uses the position to attribute a lagging registry as `stale_binding`
and withhold its superseded target from the field comparison.

- **Known-subject resolver** — the registry-assisted resolution profile for a
  Known Subject without a usable DNS Discovery Anchor (`known-subject-resolution-03`),
  one hop:
  1. `POST {base}/resolve` with `{identity, identityType, maxResults,
     acceptedMethods}`; the request MUST NOT carry intent, capability query, or
     a next-registry field;
  2. `200` with `targets: []` → `absent`; `404` → `absent`; a 4xx Problem
     Details (`RFC 9457`) `code` → `error` with the outcome it maps to
     (`unverifiable` / `revoked` / `stale` → `unverifiable`, `revoked`,
     `expired`; `policy-rejected`, `unsupported-target` → `refused`;
     `malformed-response` → `unparseable`); 5xx/transport → `error`;
  3. one Resolution Target Object is selected (default: first non-`fallback`
     target of an accepted method); a target whose `method` was not accepted —
     in particular another registry, which the profile forbids as a terminal
     target — is `error`/`refused`;
  4. a target past `expiresAt`, or lacking it, or lacking `sequence`, is
     `error` (`expired` / `unverifiable`) — a binding the profile says MUST be
     treated as stale is not a claim of absence;
  5. `targetUrl` → `endpoint`; `targetDigest` → `digest`; `sequence` and
     `authority.issuer` → the lease position. No `did`: Authority Evidence is
     not an agent-signed record.
  Optionally the response's `registry.id` MUST equal the configured expected
  identity, else `error`/`unverifiable`: provenance from a registry other than
  the one configured is not a claim by the one configured. The resolver never
  evaluates Authority Evidence (§10) and never fans out; one instance is one
  configured registry.
- **By-id resolver** — `GET {base}/api/agents/{id}` (path injectable), classified
  per §3, endpoint read from a top-level field.
- **DNS SVCB resolver** — a zone as a source: the SVCB rows (`RFC 9460`) at the
  agent's FQDN, one row per agent protocol. The canonical id maps to that FQDN
  via a caller-supplied `owner_for`; an id that does not map to a name of at
  least two labels is `error`/`unparseable` and no query is sent — a bare id is
  not a DNS name, and querying it would turn an identity-correspondence gap into
  a false `absent`.
  1. The name is lowercased, encoded to A-labels under IDNA 2008 (UTS #46,
     non-transitional; IDNA 2003 before 0.15.2) and queried as an absolute
     name; the search list MUST NOT be applied.
  2. `NXDOMAIN` and an empty answer → `absent`. A timeout → `error`/`timeout`;
     a transport failure, `SERVFAIL` or any other rcode → `error`/`unreachable`;
     `REFUSED` → `error`/`refused`; a response holding a record that cannot be
     read → `error`/`unparseable`. With `require_dnssec`, an answer **or a
     denial** the recursive resolver did not authenticate (AD bit clear) →
     `error`/`unverifiable`; this check precedes the absence checks.
  3. If the RRset holds an AliasMode row, its ServiceMode rows are ignored
     (`RFC 9460` §2.4.1) and the TargetName is queried in turn, at most
     `max_alias_hops` times (default 1); a longer chain → `error`/`unparseable`.
     A TargetName of `.` → `absent` (`RFC 9460` §2.5.1). AliasMode rows naming
     different targets → `error` with the ambiguous-RRset outcome below.
  4. A row whose `mandatory` lists a key that is neither registered
     (`RFC 9460` §14.3.2) nor in the configured key map is ignored (`RFC 9460`
     §8). If rows existed and all were ignored → `error`/`unparseable`, never
     `absent`.
  5. With a `protocol` configured, only rows for it are kept: a row that
     declares an agent protocol matches on that value alone; a row that declares
     none matches when the protocol is one of its `alpn` ids. No row kept →
     `absent`.
  6. The lowest-priority rows are reduced to views. Rows tied on priority whose
     views differ → `error` with outcome `ai.stellarminds.dns.ambiguous-rrset`:
     the zone gave two answers to one question, and choosing between them would
     be the resolver's claim, not the zone's.
  7. The view. The **service endpoint** is `https://{host}{:port}{path}` — host
     is TargetName, or the row's owner when TargetName is `.`; port defaults to
     443; path defaults to `/`. The **descriptor** is the value of the descriptor
     key, else `https://{owner}/.well-known/{suffix}` from the well-known key
     (the suffix MUST be a single path segment), else none. `endpoint` is the
     descriptor (default) or the service endpoint, as configured; a row naming no
     descriptor contributes `endpoint = null` and MUST NOT have the service
     endpoint substituted. `digest` is the value of the descriptor-digest key.
     No `did` and no lease position: a zone carries neither.
  The agent-specific SvcParamKeys have no assigned code point, so the key map is
  configuration; the default reads the Private Use keys 65400 (descriptor), 65401
  (descriptor digest), 65402 (agent protocol) and 65409 (well-known suffix). The
  resolver performs no HTTP request: it does not fetch the descriptor, does not
  check a digest against content, and does not read TLSA. A zone answering
  differently by recursive resolver is observed by running the source from more
  than one vantage (§5.2). A recursive resolver MAY be reached by DNS over HTTPS
  (`RFC 8484`, wire format); the classification above is unchanged, with an
  HTTP status other than `200` treated as a transport failure.
- **DNS zone resolver** — one zone as one source, whichever record shape it
  uses: the DNS SVCB resolver first, and the DNS TXT resolver only when that is
  `absent`. An SVCB result that is `error` is returned as it is and the TXT
  shape is not consulted: falling through would hide rows that could not be
  read. Asking the two shapes as two sources instead would report a zone that
  uses one of them as an `omission` by the other.
- **DNS TXT resolver** — the `v=ans1` TXT rows at `_ans.{fqdn}`, one row per
  agent protocol (`v=ans1; version=…; p={protocol}; mode=…; url={endpoint}`).
  Query-name and response classification are as for the SVCB resolver. The
  character-strings of each record are joined; `url` is read to the end of the
  value. Rows without `v=ans1` are ignored; with a `protocol` configured, only
  rows whose `p` equals it are kept; no row kept → `absent`. A kept row whose
  `url` is not an absolute `http`/`https` URI → `error`/`unparseable`. Kept rows
  whose `url` values differ → `error` with the ambiguous-RRset outcome. `url` →
  `endpoint`; nothing else is populated.
- **Transparency-log resolver** — a registration log's public badge as a source,
  one hop: `GET {log}/v1/agents/{agentId}`, no credential. The badge is the
  latest sealed event for the agent, and that event attests the DNS records the
  agent's zone held when it was sealed.
  1. The canonical id maps to the log's `agentId` via a caller-supplied
     `agent_id_for`, or — when none is given — through the badge TXT row at the
     FQDN, whose `url` is `{log}/v1/agents/{agentId}`. The row is published as
     `v=ans-badge1` at `_ans-badge.{fqdn}` or as `v=ra-badge1` at
     `_ra-badge.{fqdn}`; the owner labels are queried in that order and the
     first that holds a badge row is used. A version tag counts only under its
     own owner label. A row
     naming a log other than the one configured → `error`/`unverifiable`:
     provenance from another log is not a claim by this one. No such row
     (including `NXDOMAIN`) → `error` with outcome
     `ai.stellarminds.ans.no-badge`: the log was never asked, so it claimed
     nothing. Rows naming different entries → `error` with the ambiguous-RRset
     outcome. A failed lookup keeps its outcome.
  2. `404` → `absent`; `401`/`403` → `error`/`refused`; any other non-`200` or a
     transport failure → `error`/`unreachable`; a timeout → `error`/`timeout`; a
     body that cannot be read as a badge → `error`/`unparseable`.
  3. Badge `status` `ACTIVE`, `WARNING` or `DEPRECATED` is a live registration.
     `REVOKED` → `error`/`revoked` and `EXPIRED` → `error`/`expired`: the log
     holds no current binding, which is neither a claim of absence nor a value
     to compare. Any other status → `error`/`unparseable`.
  4. When the expected FQDN is known (an `owner_for` is configured, or the entry
     was located through the badge row), an entry whose attested host differs →
     `error`/`unverifiable`.
  5. The view is reduced from `attestations.dnsRecordsProvisioned`, published
     either as a list of `{name, type, data}` objects or as a map from owner
     name to value (whose entries are TXT records): the SVCB rows
     at the attested host by steps 4–7 of the DNS SVCB resolver (no AliasMode row
     is followed); else the `v=ans1` TXT rows at `_ans.{host}` by the DNS TXT
     resolver's rules; else an empty view — a live registration with nothing to
     compare. If the reduced view carries no `digest`, it is taken from
     `attestations.metadataHashes` for the configured protocol, or from its only
     entry when no protocol is configured.
  6. **Verification.** Without verification keys the badge is read as served:
     the view is the log's unsigned claim, compared like any registry's
     `endpoint`. With verification keys configured, nothing unsigned is used and
     the badge route is not requested:
     - `GET {log}/v1/agents/{agentId}/receipt` MUST verify as a receipt under a
       configured key: a COSE_Sign1 whose protected-header algorithm is in the
       verifier's allow-list (default and only supported value ES256, `-7`;
       §13.2), an attached payload,
       and an inclusion proof under which `SHA-256(0x00 || payload)` walks to
       the stated root (`RFC 9162` §2.1.3.2). The event is the one sealed in that
       payload, and its `ansId` MUST equal the `agentId` asked for.
     - `GET {log}/v1/agents/{agentId}/status-token` MUST verify as a COSE_Sign1
       under a configured key, name that `agentId`, and be current: not issued
       in the future and not expired, each within a configured leeway. The
       status is the one it states.
     - A `404` on the receipt route → `absent`. Any verification failure, and a
       `404` on the status-token route, → `error`/`unverifiable`: a sealed event
       with no proven status is not a claim about the present. Other responses
       keep their classification from step 2.
     Steps 3–5 then apply to the verified status and event. A key is trusted
     only by its `kid`, the first four bytes of `SHA-256(SPKI DER)`; a key line
     whose stated key hash is not its key's MUST be rejected.
  Verification shows that a configured key signed the event and its status. The
  inclusion proof and root sit in the unprotected header, outside the signature,
  so they are consistent with the event but not authenticated: a holder of the
  receipt can replace them. It does not show the receipt's root to be the log's current one, nor that no
  later event supersedes the one sealed; and keys obtained from the log being
  read establish only that the log is self-consistent. The view carries no
  `did` in either mode.
- **Catalog resolver** — a publisher's AI Catalog document as a source. The
  configured paths are tried in order (default `/.well-known/ai-catalog.json`)
  and the first that is served is the catalog; a document is a catalog when it
  is a JSON object with a string `specVersion` and an array `entries`.
  1. `404` at every configured path → `error` with outcome
     `ai.stellarminds.catalog.no-catalog`: the publisher made no claim. `401`/`403`
     → `error`/`refused`; another non-`200` or a transport failure →
     `error`/`unreachable` (the remaining paths are not tried); a redirect, when
     redirects are not being followed (the default), → `error` with outcome
     `ai.stellarminds.catalog.redirected`: the origin asked did not itself serve
     a catalog; a timeout →
     `error`/`timeout`; a body that is not a catalog → `error`/`unparseable`.
  2. The canonical id maps to an entry `identifier` via a caller-supplied
     `identifier_for`; identifiers are compared exactly. Where a catalog's
     identifiers are content-addressed — a new one for every revision of the
     same agent — the resolver MAY be configured to compare another entry member
     (`displayName`, say) instead; the revisions it matches are then ordered by
     step 4. Entries are searched in
     the root and in every nested catalog carried inline, to a depth bound
     (default 4). A nested catalog referenced by `url` is read only when
     `follow_nested` is set, within the depth bound and a document bound, and
     never the same document twice.
  3. No matching entry → `absent`, but only if the listing was read in full. If
     any nested catalog was not read (not followed, beyond a bound, or
     unreadable) → `error` with outcome `ai.stellarminds.catalog.nested-not-read`.
  4. Of several entries for one identifier the latest is taken: by `version`
     when every one is `major.minor.patch`, else by `updatedAt` when every one
     carries an offset timestamp; otherwise all are kept. A matched entry that is
     itself a nested catalog contributes its children as candidates. With an
     `artifact_type` configured, only candidates whose `type` (or the earlier
     member name `mediaType`) equals it are kept; no candidate kept → `absent`.
  5. A candidate MUST carry exactly one of `url` and `data`. `url` → `endpoint`;
     `digest` → `digest`; an entry carrying `data` contributes `endpoint = null`,
     unless the resolver is configured to read an address out of the inline
     artifact. For an inline agent card that address is the `url` of the
     `supportedInterfaces[]` entry with the configured `protocolBinding` (or the
     card's top-level `url` when it has no such list); it is the agent's service
     endpoint, not a descriptor. More than one address remaining → `error` with
     the ambiguous-entry outcome.
     Candidates whose views differ → `error` with outcome
     `ai.stellarminds.catalog.ambiguous-entry`. A malformed candidate →
     `error`/`unparseable`; a malformed entry for another identifier is ignored,
     as are unknown members.
  The resolver never fetches an artifact and never checks a digest against
  content. No `did` and no lease position.
- **Identity correspondence.** A sweep asks every source about one canonical
  id, and each source files the subject under its own name. The mapping from the
  canonical id to a source's name is the caller's. When that mapping has no name
  for a subject — the callable raises — the source's claim MUST be `error` and
  no request is sent: a subject a source cannot be asked about is excluded from
  that source, never reported `absent`, so a correspondence gap cannot surface
  as an omission finding.
- **By-id resolver, `404` on a credentialed route.** Where a by-id route requires
  a credential and answers `404` both for an agent that does not exist and for
  one the caller may not see, a `404` is not a claim of absence and MUST be
  classified `error`, not `absent` (§3). The same holds for a `200` body that
  says "not found". The Agent Name Service by-id resolver therefore classifies
  both as `error` by default; a deployment MAY classify them `absent` only on a
  route whose not-found answer can mean nothing but that the agent does not
  exist. That resolver reads the record's `endpoints[]` list: the entry for the
  configured protocol gives `metaDataUrl` (descriptor) or `agentUrl` (service
  endpoint) as `endpoint`, as configured, and `metaDataHash` as `digest`;
  entries that reduce to different views → `error`.
- **Digest canonicalization (`digest-normalization/0.1`).** Sources spell one
  SHA-256 differently, and a literal comparison would report two honest sources
  serving the same document as a `digest` divergence. `digest` MUST be
  canonicalized before it enters the comparison: the canonical form is `sha256:`
  followed by 64 lowercase hex characters. Accepted spellings, each with an
  optional `sha256:` or `sha-256:` prefix (matched case-insensitively), are 64
  hex characters of any case, and base64url or standard base64 of the 32 raw
  bytes, padded or not. Any other value is compared literally, unchanged.
- **NANDA Index v2 resolver (legacy)** — a two-hop pointer resolve, kept for
  registries still exposing it. Under the known-subject profile a registry
  returns a terminal target and never another registry, so an index is one
  registry among several and this shape is not used:
  1. `GET {index}/api/v1/resolve?locator={locator}` → `{registry_url, identifier}`
     (`404`/soft-404 → `absent`; missing/empty fields → `error`);
  2. `GET {registry_url}{record_path}` (default `/agents/{identifier}`) → the
     record, classified and mapped per §3–4.
  The canonical id maps to the Index locator via a caller-supplied `locator_for`.
- **Verified-DID extraction (optional)** — the `did` field is populated only from
  a *proven* self-certifying record, so it is meaningful across sources:
  1. the record carries `{record, sig}` where `record` has a `did:key` and the
     attested fields;
  2. decode the Ed25519 key from the `did:key` (multicodec `0xED01` + 32-byte
     key, base58btc, `did:key:z…`);
  3. verify `sig` (base64) over the JCS-canonical (`RFC 8785`) `record`;
  4. on any failure, or a non-Ed25519 DID, contribute **no** `did`;
  5. a consumer SHOULD require the attestation subject (`record.agent_id`) to
     equal the outer id — a source MUST NOT dress agent *B*'s record in *A*'s
     valid attestation.
  This is offline: a `did:key` *is* the key, so the (possibly hostile) source
  endpoint is never contacted to verify.

### 7.2 Identity layer — `DidView{key}`

The compared field is the agent's Ed25519 verification key, in `did:key`
multibase form (`z…`) — the encoding both `did:key` DIDs and
`Ed25519VerificationKey2020` `publicKeyMultibase` use, so keys compare as strings
with no decoding.

- **`did:key`** — resolved offline: the key is the multibase after the prefix.
  The self-certifying root of truth.
- **`did:web`** — fetch the document (`https://{domain}/.well-known/did.json`, or
  path-mapped), read the first Ed25519 `publicKeyMultibase`. `404` → `absent`.
- **Universal Resolver** — `GET {base}/1.0/identifiers/{did}`; read the key from
  the returned `didDocument`.

A method that serves a different key than the root `did:key` for the same agent
is a `key` divergence. The canonical id maps to each method's DID via a
caller-supplied `did_for` — the identity-correspondence input (§8).

## 8. Portable-identity self-description (optional)

Corroboration across differently-named sources requires knowing that each
source's name refers to the same agent — *identity correspondence*. The
procedure cannot infer it; §7's resolvers take it as a caller-supplied mapping
(`locator_for` / `did_for`). A **self-description** lets that mapping be
*proven* instead of trusted: the agent signs a bundle asserting its own aliases
and service endpoints with its `did:key`.

Bundle (draft §8 — a flat object; `signature` is a member, over the JCS of every
other member):

```
{
  "version": "self-description/0.1",
  "subject": "did:key:z…",          // the signer's did:key
  "seq": 7,                          // monotonic counter
  "aliases":   { "<namespace>": "<name>", … },
  "endpoints": [ "<uri>", … ],
  "signature": "<base64 Ed25519 over JCS of all other members>"
}
```

Verification:

1. `version` MUST equal `self-description/0.1`; `seq` MUST be an integer (not a bool);
2. decode the Ed25519 key from `subject`;
3. verify `signature` (base64) over the JCS-canonical bundle **minus** `signature`;
4. `aliases` MUST be a string→string map, `endpoints` a list of strings.

There is no expiry: freshness is supersession by `seq` (§8.1), so verification is
offline (the `did:key` is the key) and consults no clock.

### 8.1 Supersession and agent equivocation

A signed description stays validly signed forever, so a source could replay a
superseded description. `seq` orders them: **the highest `seq` supersedes.** When
descriptions are collected from multiple sources (§8.2), a consumer MUST reconcile
by `seq`:

- among the descriptions at the highest observed `seq`, if two carry different
  JCS bytes (different `subject`/`aliases`/`endpoints`), the agent's own key
  signed two conflicting statements — **`agent_equivocation`** (key compromise or
  a lying agent). Correspondence MUST fail closed (no canonical description).
- a source presenting a description below the highest `seq` is **stale** (a
  `stale_description` signal); it does not override the winner.

`agent_equivocation` is the one finding the corroboration framework raises about
the *agent* rather than a source.

### 8.2 Distribution (the description is itself corroborated)

The description MUST NOT be trusted from a single source under test — that source
controls whether and which version is served (omission and replay apply to the
description too). A consumer SHOULD fetch it from every source and reconcile
(§8.1): a source that omits it (`omission`), serves a stale one, or serves an
unverifiable one (no claim) is surfaced rather than silently trusted.

### 8.3 Driving correspondence, and alias closure

A consumer SHOULD derive each resolver's per-source name from the canonical
description's `aliases`. A source whose name or endpoint contradicts it is then
diverging from the agent's own signature. Two rules bound this:

- **Fallback.** An absent, unverifiable, or equivocating description MUST fall
  back to the caller's mapping — a forged description MUST NOT redirect a resolver.
- **Closure.** A self-description proves the agent *claims* an alias, not that the
  named source agrees. A record fetched via a claimed alias that does not bind
  back to the same `did:key` MUST contribute **no claim** (never a divergence) —
  axiom "resolve FROM the identity, verify BACK to it", so a malicious agent
  naming a victim's alias cannot manufacture a divergence against the victim. The
  bind-back is layer-specific: discovery — the record's verified `did` equals the
  description's `subject`; identity — the resolved key equals the `subject`
  `did:key`'s key.

## 9. The Corroboration Record (draft §9)

An implementation SHOULD seal each sweep into a signed, content-addressed
**Corroboration Record** — one per `(sweep, subject)`, **whatever the verdict**.
A trail recording only disagreements cannot prove its checks ran; the `AGREE`
record is the positive attestation a downstream consumer binds.

```
{
  "version": "corroboration/0.4",
  "record_id": "<CORR-DIGEST of every member except record_id and signature>",
  "subject": { "agent_id": "<id>", "did": "<did:key or null>" },
  "observed_at": "<RFC 3339 UTC, Z>",
  "staleness_window_s": <integer>,
  "verdict": "AGREE" | "DIVERGENT" | "INSUFFICIENT",
  "claims":   [ { "source", "vantage", "status", "view", "outcome", "binding"? }, … ],
  "findings": [ { "kind", "agent_id", "confirmation", "detail" }, … ],
  "sweeper": "did:key:z…",
  "signature": "<base64 Ed25519 over JCS of all other members>"
}
```

Rules:

1. `record_id` MUST equal the CORR-DIGEST of the record minus `record_id` and
   `signature`; a verifier MUST recompute and compare.
2. `signature` MUST verify against the key `sweeper` encodes (offline). A record
   MAY additionally be anchored in an append-only transparency service; a consumer
   MUST NOT report that anchored tier without verifying an inclusion proof against
   a log key it trusts.
3. Count/window/time values are exact integers or strings; no JSON float appears.
4. `claims` MUST include `error`-status entries (excluded from the diff, retained
   for audit).
5. From `corroboration/0.4` a claim entry whose view exposes a lease position
   carries `binding: {sequence, scope}`. A `stale_binding` finding names the
   sequences it compared; the entries are where a verifier re-derives that
   comparison from recorded bytes. A record with no `binding` members reads as
   "no binding", which is the conservative interpretation, and earlier
   versions remain verifiable.
6. A record MAY carry post-quantum signatures in the OPTIONAL member
   `stellarminds.ai.hybrid_signatures` (§13.3). It is an ordinary member for
   rules 1 and 2: `record_id` and `signature` cover it. A verifier that does not
   implement §13.3 verifies such a record unchanged.
7. A record does not name the normalization profile its views were built under.
   Records sealed by 0.15.1 and 0.15.2 can carry different `endpoint` views for
   the same input; see §4, "Profile versions and stored records", for how a
   verifier treats them.

## 10. Ownership map (what this is *not*)

- **The record/document format and its signing** — the AgentFacts /
  self-certifying-record / DID-document layer. This procedure verifies (§7) but
  does not define or issue artifacts.
- **Tampering defense** — closed by self-certifying records, not by this.
- **A transparency log / witness network** — the stricter, stateful primitive for
  single-source consistent lying (out of scope; see WHITEPAPER).
- **Remediation policy** — what a caller does on a finding.

## 11. Conformance (corpus plan)

A conforming implementation MUST reproduce, for a fixed set of per-source claim
inputs, the exact finding set of §5 and verdict of §6, including: agreement →
`AGREE`, none; `present` + `absent` → `DIVERGENT`, `omission` with correct
`present_on`/`missing_from`; distinct cross-source field values → `DIVERGENT`, a
finding of that field's `kind` with `{field, values}`; a source's vantages
disagreeing → `DIVERGENT`, `source_equivocation` (and no spurious cross-source
divergence for that field); two spellings of one URI (RFC 3986) → none; a single
or identical field value → none; one verified value beside one `None` → none;
fewer than two decisive claims → `INSUFFICIENT`; `error`/unreachable source →
excluded (no `omission`); soft-404 → `absent`; one id → multiple simultaneous
findings where applicable. A sealed Corroboration Record (§9) MUST round-trip:
recomputed `record_id` and `signature` verify. The corpus is view-agnostic and
reused by every layer.

## 12. Deferred

- A quorum reducer over findings (*k*-of-*n* agreement) for >2 sources.
- Durable per-source divergence history (source reputation).
- A normative wire schema for a shareable `Finding` (cross-tool interchange).

## 13. Signature algorithms

### 13.1 Inventory

Every place this library verifies a signature, or reads key material that a
signature would rest on, in one of three classes: **(a)** formats this library
defines and signs itself; **(b)** formats it only verifies, defined elsewhere;
**(c)** places where no signature is verified at all.

| # | Object | Code | Class | Algorithm today | Agility in this release |
|---|--------|------|-------|-----------------|-------------------------|
| 1 | Corroboration Record (§9) | `record.py` | (a) | Ed25519 over JCS of every member but `signature`; key from the `sweeper` `did:key`; `alg` member bound to that key type | Optional hybrid ML-DSA container (§13.3) |
| 2 | Self-description (§8) | `identity/selfdesc.py` | (a) | Ed25519 over JCS; key from `subject` | None (§13.3, scope) |
| 3 | Operator description | `identity/operator.py` | (a) | Ed25519 over JCS; key from `subject` | None (§13.3, scope) |
| 4 | Answer Scope | `licensing/answer_scope.py` | (a) | Ed25519 over JCS; key from `subject` | None (§13.3, scope) |
| 5 | Signed record behind the verified-DID adapter | `discovery/attestation.py` | (b) | Ed25519 over JCS of `record`; key from `record.did` | JOSE allow-list, default `{EdDSA}` (§13.2) |
| 6 | Transparency-log receipt (COSE_Sign1) | `discovery/log_receipt.py` `verify_receipt` | (b) | ES256 (`-7`), P-256 key pinned by `kid` | COSE allow-list, default `{-7}` (§13.2) |
| 7 | Transparency-log status token (COSE_Sign1) | `discovery/log_receipt.py` `verify_status_token` | (b) | ES256 (`-7`) | COSE allow-list, default `{-7}` (§13.2) |
| 8 | Log verification keys | `discovery/log_receipt.py` `parse_root_keys` | (b), key only | ECDSA P-256 SPKI; stated key hash checked | Unchanged: the key type follows the receipt algorithm |
| 9 | `did:key` resolution | `identity/didkey.py` | (c) | Key read from the identifier and compared | None needed |
| 10 | `did:web` document; `UniversalResolverResolver` result | `identity/didweb.py`, `identity/universal.py` | (c) | The first `publicKeyMultibase` is read and compared; the document is not signed | None needed |
| 11 | `AnsV2Resolver` record | `discovery/ans_v2.py` | (c) | Verification is the injected adapter's; this library verifies nothing | Caller's |
| 12 | DNS answers | `discovery/dns_records.py` | (c) | DNSSEC is validated by the recursive resolver (the AD bit), not here | None needed |
| 13 | `history_proof` envelope | `licensing/history.py` | (c) | Opaque; never verified by this library | None needed |
| 14 | Demo in-browser verifier | `demo/static/verify.js` | (a), reader | Ed25519 only; it checks records the demo site issued, which never carry a container | Unchanged by design |

### 13.2 Formats this library only verifies

For (b) the algorithm is the format's choice. This library MUST NOT add an
algorithm to such a format, post-quantum or otherwise. Each verifier's single
algorithm is an explicit allow-list (`sm_divergence.algs`) whose default is
the one algorithm earlier releases accepted:

- **COSE** (rows 6 and 7). `allowed_algs` holds COSE algorithm identifiers
  (IANA COSE Algorithms registry: `-7` ES256, `-8` EdDSA, RFC 9053; `-48`,
  `-49`, `-50` ML-DSA-44/65/87, RFC 9964). The supported set, and the default,
  is `{-7}`. The algorithm is read from the protected header only. A missing
  algorithm is refused with reason `alg-missing`; an identifier that is not a
  known signature algorithm with `alg-unknown`; a known one outside the
  allow-list with `alg-not-allowed`. The message names the algorithm. In
  `AnsLogResolver` each of these is `error`/`unverifiable`, like any other
  verification failure.
- **JOSE names** (row 5). `allowed_algs` holds JOSE algorithm names (RFC 7518,
  RFC 8037, RFC 9964). The supported set, and the default, is `{EdDSA}`. The
  key type is read from the `did:key` multicodec and is authoritative. A
  `did:key` of another recognised type (P-256, P-384, secp256k1, ML-DSA-44/65/87)
  is refused with reason `alg-unsupported`, naming the algorithm
  (`verify_signed_record`); no DID enters the comparison, as before.
- An allow-list that names an algorithm the verifier cannot check, or is empty,
  is a caller error and raises `ValueError` when it is configured. It is never
  accepted and then silently left unchecked.

Identifiers are bounded before they are decoded: a `did:key` longer than
`MAX_DID_KEY_CHARS` (4,104) and a signature longer than `MAX_SIGNATURE_CHARS`
(8,192) are refused undecoded.

**Ed25519 keys that identify nobody (0.15.2).** Every Ed25519 verification in
class (a) and (b) refuses a public key that encodes a point of small order (any
of its encodings) or is not canonically encoded (`y ≥ p`, RFC 8032 §5.1.3). Nobody
holds the private key of such a point, and under the neutral point a single
signature verifies every message. An object signed under one does not verify.

**What 0.15.0 refused that earlier releases accepted.** Exactly two kinds of
input, both non-canonical encodings that no conforming signer emits:

1. An Ed25519 signature (a Corroboration Record's `signature`, or the `sig` of
   the signed record behind the verified-DID adapter) longer than
   `MAX_SIGNATURE_CHARS`. Earlier releases decoded base64 without validation,
   which ignores characters outside the alphabet, so a valid 88-character
   signature padded with any number of such characters verified.
2. A COSE receipt or status token whose protected `alg` is a floating-point
   number equal to `-7` (for example `-7.0`). It is now refused as
   `alg-unknown`, and `AnsLogResolver` reports it `error`/`unverifiable` where
   earlier releases reported `present`. A COSE algorithm identifier is an
   integer.

In 0.15.0 every other input got the verdict it got before. Inputs that made
earlier releases raise (a record too deeply nested to canonicalize, a list or
object as a record's `version`, a signed record containing NaN or a non-string
member name) are rejected without raising.

0.15.2 refuses one more kind of signed input, an Ed25519 key that identifies
nobody (above). Separately from signatures, it changes the normalized `endpoint`
of some inputs (§4, "Profile versions and stored records"), so the view a sweeper
signs can differ from the one 0.15.1 signed for the same input; it does not change
whether any stored record verifies.

### 13.3 Post-quantum signatures on the Corroboration Record

A record MAY carry one or more ML-DSA (FIPS 204) signatures next to its Ed25519
`signature`, in the hybrid container of the profile `sm-signing/hybrid/v1`, held
by the OPTIONAL member `stellarminds.ai.hybrid_signatures`:

```
"stellarminds.ai.hybrid_signatures": {
  "v": 1,
  "signatures": [
    { "alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>" }
  ]
}
```

`alg` is one of `ml-dsa-44`, `ml-dsa-65` (recommended), `ml-dsa-87`. `kid` is
`sha256:` and the lowercase hex SHA-256 of the raw ML-DSA public key. `sig` is
padded standard base64. `pub`, OPTIONAL, is multibase base58btc of the
multicodec (`0x1210`/`0x1211`/`0x1212`) and the raw public key; without it a
verifier needs a key resolver or a pin. The record's `version` stays
`corroboration/0.4`: a record carrying the member is a valid record under §9 for
a verifier that has never heard of it, and every earlier release verifies it.

The member name is shared on purpose with every other implementation of the
profile in this suite, so that the same code finds and verifies the container
in any of their objects; that is why it does not follow the `ai.stellarminds.*`
names this specification uses elsewhere.

**Signing order.**

1. Build the record body (every member but `record_id` and `signature`) with
   the container embedded, its entries holding `alg`, `kid` (and `pub`) but no
   `sig`.
2. The post-quantum signing input is `"sm-signing/hybrid/v1" || 0x00 || C`,
   where `C` is the JCS of the record **without `record_id` and `signature`**
   and with every entry's `sig` absent. `record_id` is left out because it is
   the CORR-DIGEST of the completed body, container included, so it cannot be an
   input to a signature inside that container; it is a function of the members
   the post-quantum signature does cover.
3. Fill each entry's `sig`.
4. Compute `record_id` (§9 rule 1) and the Ed25519 `signature` (§9 rule 2)
   exactly as before. Both now cover the completed container. Removing or
   altering a post-quantum signature therefore breaks `record_id` and the
   Ed25519 signature.

**Verification.** The checks of §9 run first and unchanged: version, structure,
`trusted_sweeper`, `record_id`, `alg`, the Ed25519 signature. The container is
checked last, under the verifier's `pq_policy`:

- `classical` — the container is ignored. **This is the default.** A default of
  `auto` would reject a record carrying a damaged container, which every earlier
  release accepts; checking the container is therefore the verifier's explicit
  choice.
- `auto` — every entry that can be checked (backend installed and a key
  available) MUST verify; a wrong signature, a `kid` that does not match the
  key, a malformed container or an unknown `alg` rejects. An entry that cannot be
  checked leaves the record accepted on its Ed25519 signature, reported
  `not-checked`. A key the verifier does not know is such an entry (see
  "Whose key" below).
- `pq-required` — a container MUST be present and at least one entry MUST
  verify under a key the verifier trusts: one its key resolver returned, or one
  pinned for the sweeper. A key that only the record's own `pub` vouches for
  does not count (`key-untrusted`) unless the verifier opts in with
  `pq_trust_inline_pub`. Missing backend, missing key and missing container all
  reject.

The result reports separately: the Ed25519 outcome (`classical_ok`), whether a
container is present (`pq_present`), the post-quantum status (`verified`,
`failed` or `not-checked`, never collapsed), the reason, and where the key came
from (`resolver`, `pinned` or `inline`).

**Whose key.** The key resolver is called as `resolver(issuer, alg, kid)` where
`issuer` is the record's `sweeper`, the Ed25519 `did:key` whose signature has
just verified. It returns the raw key it trusts for that sweeper and `kid`, or
`None`. A key is trusted only for the sweeper it was registered for. A resolver
SHOULD be indexed by sweeper and `kid`: a sweeper may sign with several keys (two
entries during a key rotation), and a resolver that answers with one key per
sweeper fails every other entry (`kid-mismatch`), which rejects the record.

**An unknown key is not an inline key.** When the verifier supplied a resolver
and it returns `None` for this sweeper's `kid`, the entry's own `pub` does not
stand in for the missing key. A signature that verifies only under that `pub` is
`not-checked` / `key-untrusted`: under `auto` the record is accepted on its
Ed25519 signature alone, exactly as if it carried no container, and is never
reported `verified`; under `pq-required` it is rejected. The verifier may opt in
with `pq_trust_inline_pub`. Without that opt-in, a key held for sweeper A never
verifies a record whose sweeper is B, and a key an Ed25519 forger put in `pub` is
never reported verified. Without a resolver, `auto` checks the signature under `pub` and reports
the key source `inline`; `pq-required` never counts such a key unless
`pq_trust_inline_pub` is set. A `RecordVerification`'s `pq_verified` is `True`
only for a key the verifier vouches for (`resolver` or `pinned`); for an
inline-only key it is `None`, while `pq_status` still says `verified`.

**Trust on first use needs a resolver that can say "enrolled".** Trust on first
use applies only to a sweeper the verifier has no key for and no pin. A resolver
that returns `None` for an enrolled sweeper's unknown `kid` cannot be told apart
from one that has never heard of the sweeper, and the opt-in would then let the
record's own `pub` stand in for the enrolled key (accepted, counted under
`pq-required`, and pinned with `pq_pin_new`). So `pq_trust_inline_pub=True`
together with a resolver is honoured only when the resolver is marked
issuer-aware: its attribute `__sm_pq_issuer_aware__` is `True`. Any other
resolver combined with the opt-in raises `ValueError` at call time. An
issuer-aware resolver that holds keys for the sweeper but not the named `kid`
raises `PQKeyNotEnrolledError`: that entry has no key, as with `None`, and the
opt-in does not apply to that sweeper (`key-untrusted`, never pinned).
`pq_issuer_key_resolver(trusted)` builds such a resolver from
`{sweeper: [multibase ML-DSA public key, ...]}`, indexed by sweeper and `kid`, so
a sweeper may hold several keys. A caller may set the attribute on a resolver of
their own that follows the same rule. The opt-in without a resolver is
unchanged.

The marker travels with the function object. `functools.partial`, a lambda and a
bound method that wrap a marked resolver do not carry it, so the call raises;
`functools.wraps`, `update_wrapper` and `lru_cache` copy it, so a wrapper built
that way must keep the contract (never swallow `PQKeyNotEnrolledError`, never
return `None` for a sweeper it holds keys for) or must not keep the marker. For
an unknown `kid` of an enrolled sweeper the reference resolver raises
`PQKeyNotEnrolledError`, so under `auto` the record is accepted on its Ed25519
signature as `not-checked` / `key-untrusted`, and under `pq-required` it is
rejected. The low-level check applies the same guard and treats any truthy value
of the opt-in as the opt-in.

**Key binding.** The sweeper's Ed25519 `did:key` stays its name. The ML-DSA key
is bound to it by the record itself (the Ed25519 signature covers `kid` and
`pub`; the post-quantum signature covers `sweeper`), and by a binding store that
pins the key per sweeper. A pin for a sweeper makes `auto` as strict as
`pq-required` for that sweeper. Verification never writes a pin unless asked
(`pq_pin_new`), and then only for a record that passed every check: the
container is the last check, so a record rejected anywhere leaves no pin.
**Never pin an inline-only key.** A pin is written only when every entry
verified under a key the verifier vouches for (its resolver, or the existing
pin). A key that only the record's own `pub` vouches for is pinned only when the
verifier also passes `pq_trust_inline_pub`. That is trust on first use: whoever
first presents a record for an unpinned sweeper decides its pin, so an attacker
holding the sweeper's Ed25519 key could pin an ML-DSA key of their own and lock
the real sweeper out. Without that opt-in such a pin is never written.

**Limitation.** Once Ed25519 can be broken, a binding between a sweeper and its
ML-DSA key is only as good as the record of it made before that point. Pin (or
log) bindings early. A record whose post-quantum signature is checked only
against the record's own `pub` resists nothing an attacker able to forge Ed25519
could do: that attacker chooses the `pub`.

**Without the implementation.** The profile is implemented by the `sm-signing`
package (the `pq` extra), imported only when needed. Without it a container is
reported `not-checked` / `backend-unavailable` under `auto`, rejected under
`pq-required`, and a pinned sweeper's records are rejected under `auto` too.
Issuing a hybrid record without it is an error, never a record silently issued
without the post-quantum signature.

**Scope.** The self-description, operator description and Answer Scope (rows
2–4) carry no post-quantum signature in this release. They are verified when a
sweep fetches them and superseded by `seq`; what persists as evidence of a sweep
is the Corroboration Record, which binds an Answer Scope by its digest. None of
the three defines an extension member, and adding one would need the same
treatment as §13.3 on every path that verifies them.
