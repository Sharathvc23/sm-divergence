# Internet-Draft

`draft-chandra-agent-registry-corroboration` — *Multi-Source Corroboration for AI
Agent Discovery*.

## Revisions

| | Status |
| --- | --- |
| `-00` | Submitted 2026-07-04. Superseded. |
| `-01` | Submitted 2026-08-27. Superseded. |
| `-02` | Submitted 2026-10-30. **Current published revision.** Expires 2027-05-03. Tag `draft-02` ↔ sm-divergence 0.12.0 + sm-resolver 0.7.0. |

- Datatracker: <https://datatracker.ietf.org/doc/draft-chandra-agent-registry-corroboration/>
- HTML: <https://datatracker.ietf.org/doc/html/draft-chandra-agent-registry-corroboration>
- `-02` text: <https://www.ietf.org/archive/id/draft-chandra-agent-registry-corroboration-02.txt>
- `-01` text: <https://www.ietf.org/archive/id/draft-chandra-agent-registry-corroboration-01.txt>

**The files here are the bytes that were submitted.** `-01` was verified
byte-identical to what the IETF serves; `-02` was verified against the served
copy by header, dates, section structure and Acknowledgements (the raw `.txt`
was not fetchable from the environment that checked it; confirm with
`curl -s https://www.ietf.org/archive/id/draft-chandra-agent-registry-corroboration-02.txt | cmp - draft/draft-chandra-agent-registry-corroboration-02.txt`); do not rebuild them in place. A rebuild
changes the date line and therefore the expiry, and the published revision is
immutable.

## Queued for the next revision (-03)

Nothing here has been submitted. The `-02` files in this folder stay as published.

- **Section 5, endpoint normalization profile.** `-02` names its rules
  `endpoint-normalization/0.1`. sm-divergence 0.15.2 implements them as
  `endpoint-normalization/0.2`, because the code before it did not follow the
  draft's own rule on dot segments (RFC 3986 Section 5.2.4 as written: a trailing
  `.` or `..` segment keeps its slash). The next revision should:
  - name the profile `endpoint-normalization/0.2` and say what changed from `0.1`;
  - say which IDNA processing produces the A-label: IDNA 2008 through UTS #46,
    non-transitional, without STD3 rules, and what happens to a name it refuses
    (compared as the lowercased raw name);
  - say that an IPv6 literal keeps its brackets (and decide whether RFC 5952
    canonical text is required, which 0.15.2 does not apply);
  - say that a value whose port is not a number in range is compared unchanged.
- **Section 10, Corroboration Record.** A record carries no normalization
  profile marker, so records sealed under `0.1` and `0.2` can carry different
  views for the same input and a reader cannot tell them apart. The next revision
  should either add the profile to the record (a new record version) or state the
  verifier guidance in SPEC §4 of sm-divergence: verify the stored bytes, never
  re-normalize a stored view, and compare views across records only under a known,
  shared profile.

## What -02 adds

**Alignment with registry-assisted resolution of known subjects** (the
DAWN-aligned profile, `draft-raskar-agentic-web-federated-resolution-03`):

- **Section 2** defines *Binding* (a renewable lease with a `sequence` per
  authority scope) beside the agent's own self-description `seq`.
- **Section 4.1** seeds `expired` and `revoked` outcomes.
- **Section 5** lets a view carry a lease position; neither it nor the
  authority issuer is ever compared.
- **Section 6.4 (new)** Supersession: a claim below the current sequence in its
  scope is `stale_binding`, attributed and withheld from the field diff. Lag is
  attributed, not accused. Implemented in `sm-resolver` 0.7.0.
- **Section 10** claim entries carry `binding`; record version
  `corroboration/0.4`. Implemented in `sm-divergence` 0.12.0.
- **Section 11** the discovery view gains `digest`; a known-subject resolver
  (`POST /resolve`) is the first discovery resolver; the two-hop index resolver
  is legacy.
- **Section 12 (new)** states the relationship: resolution is one source's
  answer, corroboration the comparison; no forwarding; bounded fan-out and
  exact lookup; authority evidence is provenance, never verdict; the direct DNS
  path as a source; Answer Scope beside target scope.
- **Section 15** adds *Fan-out and enumeration* and *Authority laundering*.
- Related Work cites the DAWN charter, terminology and requirements drafts.

Sections 12-15 of the earlier `-02` text are renumbered 13-16.

**Earlier -02 changes** (claim outcomes, `alg`):

Two gaps a review of `-01` identified, both now implemented and released before
the text was written rather than after:

- **Section 4.1** makes claim outcomes a seeded vocabulary. `-01` left the member
  free-form, so implementations would have minted incomparable strings for the
  same condition. Implemented in `sm-resolver` 0.5.0.
- **Section 10** adds `alg` and requires a verifier to derive the algorithm from
  the key type the `sweeper` `did:key` encodes rather than trusting the record.
  `-01` named no algorithm at all. Record version becomes `corroboration/0.3`.
  Implemented in `sm-divergence` 0.10.0.

It also carries the ASCII cleanup prepared after `-01` was submitted, so `-02` is
ASCII-only and does not draw the non-ASCII line-length reports `-01` did.

The `.mkd` is authoritative. The 2026-10-30 `.xml` was produced by porting the
`.mkd` edits into the previous kramdown-rfc output by hand (kramdown-rfc was
unavailable in the build environment) and rebuilt to `.txt` with xml2rfc; a
`kramdown-rfc` rebuild from the `.mkd` before submission is advisable and
should produce the same document. Rebuild with:

```
kramdown-rfc draft-chandra-agent-registry-corroboration-01.mkd \
  > draft-chandra-agent-registry-corroboration-01.xml
xml2rfc draft-chandra-agent-registry-corroboration-01.xml \
  -o draft-chandra-agent-registry-corroboration-01.txt
```

## What changed in -01

The Answer Scope (Section 9) and everything that follows from it. See the
**Changes from -00** appendix in the draft itself for the full list.

Sections 9–14 of `-00` are renumbered to 10–15, because the Answer Scope is
inserted beside the Self-Description rather than appended.
