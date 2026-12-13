# Evidence model and research rules

## Certificate and trust concepts

A TLS endpoint presents a leaf certificate and may present one or more intermediate certificates. A client builds a path from the leaf through available intermediates to a locally trusted trust anchor. The trust anchor may not be sent by the server.

- A leaf issuer is not necessarily the root CA.
- A presented intermediate is not a root trust anchor.
- A chain viewer's displayed root is one observed path, not necessarily the only valid path.
- Cross-signing and alternate chains can produce different paths for the same leaf.
- CT records show issuance, not current service or client trust-anchor selection.
- A public scanner's result is scoped to its time, location, resolver, network path, and TLS implementation.
- A verified trust anchor can be non-self-issued; do not assume every anchor is a root CA.

## Evidence required for a candidate

1. Exact service hostname and observation timestamp.
2. Vantage label and whether its geographic location is independently verified.
3. Operating system, architecture, Python/OpenSSL versions, TLS implementation, and trust-store source/locations.
4. Full leaf/intermediate chain in DER or PEM form where available.
5. Hostname and chain validation result.
6. Selected trust anchor, distinguished from certificates merely sent by the server.
7. SHA-256 fingerprint computed from DER certificate bytes.
8. Publisher/root-program source URL and independently fetched certificate fingerprint.
9. Applicable root-program status, validity, distrust/revocation information, and any constraints.
10. Notes on alternate paths, cross-signs, CDN/DNS behavior, and independent observations.

Incomplete or conflicting evidence stays unresolved. Never infer a root from a subject/issuer string alone.

## Current observations and authoritative checks

The initial GitHub Actions artifact observed:
- google.com and www.google.com validating to GTS Root R4, SHA-256 349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d.
- ghcr.io validating to Sectigo Public Server Authentication Root R46, SHA-256 7bb647a62aeeac88bf257aa522d01ffea395e0ab45c73f93f65654ec38f25a06.

The first macOS matrix artifact recorded 11 distinct trust anchors across 25 configured hostnames, with no unresolved path validations in that artifact. The fingerprints are recorded as unapproved candidates and mapped to publisher sources in evidence/root-sources.json. Automated source retrieval is implemented separately from TLS observation. A matching fingerprint establishes certificate identity only; it is not an approval or proof of global necessity.

## Platform and vantage scope

GitHub-hosted Ubuntu and macOS jobs provide different OS trust-store observations. They are not guaranteed to run in different geographic regions. The workflow does not claim that they are independent geographic vantage points.

Operators can run the collector from separately administered locations and set MINIMAL_CA_VANTAGE_LABEL to a truthful label. Geographic provenance should be supported by runner/operator records, not inferred from IP geolocation alone.

This project does not schedule periodic repeat observations. Runs occur on pushes or manual dispatch. This avoids treating repeated observations from the same runner as geographic diversity.

## Approval

The collector must never edit approved-roots.json. A human reviewer must verify the fingerprint against its authoritative source, check root-program inclusion and relevant distrust/revocation status, assess alternate paths and platform stores, document scope and rationale, and make policy changes manually.

candidate-roots.json is a research queue, not a trust policy. approved-roots.json remains empty until explicit review.

## Current prototype limitations

- The service inventory is initial and not exhaustive; CDN and mirror endpoints may be dynamic.
- Hosted runner locations are not guaranteed or asserted.
- A single path per hostname does not enumerate every possible alternate chain.
- CT results may be incomplete when crt.sh is unavailable.
- The current project does not modify any operating-system trust store.
