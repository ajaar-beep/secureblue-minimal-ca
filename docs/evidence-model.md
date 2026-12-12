# Evidence model and research rules

## Why a certificate chain is not a root allowlist

A TLS endpoint presents a leaf certificate and may present one or more intermediate certificates. The client builds a path from that leaf through available intermediates to a locally trusted trust anchor. The trust anchor may not be sent by the server.

Therefore:
- The leaf issuer is not necessarily the root CA.
- A presented intermediate is not a root trust anchor.
- The root named by a chain viewer is an observed path, not necessarily the only valid path.
- Cross-signing and alternate chains can produce different paths for the same leaf.
- A CT log records issuance; it does not report the trust anchor selected by a particular client.
- A public scanner's result is scoped to its time, location, resolver, network path, and TLS implementation.

## Required evidence for a candidate root

Before a root can be considered for approval, collect:

1. Exact service hostname and observation timestamp.
2. TLS observation source and vantage point.
3. Full leaf/intermediate chain in DER or PEM form, where available.
4. Validation result and client/tool version.
5. The selected trust anchor, explicitly distinguished from certificates merely sent by the server.
6. Root SHA-256 fingerprint calculated from DER certificate bytes.
7. Authoritative source for the root certificate (for example, the CA's own repository or a recognized root-program publication).
8. Notes on alternate paths, cross-signs, and independent observations.

A candidate with incomplete evidence stays unresolved. Do not infer the root from the issuer display name alone.

## Approval

The collector must never edit `approved-roots.json`. A human reviewer compares evidence, checks the fingerprint against the authoritative root certificate, documents the rationale, and makes any policy change manually.

## Scope of this prototype

The current collector only retrieves CT records from crt.sh. It is an initial data-gathering component, not a root-discovery engine. Public TLS chain observations and authoritative root-certificate verification are subsequent milestones.
