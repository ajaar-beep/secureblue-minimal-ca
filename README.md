# Secureblue Minimal CA

A research-first project for identifying the root CA trust anchors needed by a selected set of HTTPS services.

**Current status: research prototype.** This project does not modify the host trust store and does not automatically trust any certificate authority.

## Initial targets

- `google.com`
- `www.google.com`
- `ghcr.io` (GitHub Container Registry)

## Evidence model

The project deliberately separates three different things:

1. **Observed certificates** — certificates seen in Certificate Transparency (CT) records or TLS handshakes.
2. **Observed chains** — a particular server's presented certificate chain at a particular time and vantage point.
3. **Trust anchors** — root certificates a client may use to validate a chain.

A CT record is evidence that a certificate was issued; it does **not** prove which root a client needs. An intermediate issuer name is not a root CA. Alternate chains, cross-signing, CDN behavior, geography, and client trust-store differences can change validation outcomes.

Every candidate must carry source evidence and a SHA-256 fingerprint. New roots remain candidates until a human explicitly approves them.

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
python -m minimal_ca collect-ct --targets targets/services.yaml --out reports/ct-observations.json
pytest
```

The CT collector queries the public crt.sh JSON endpoint. It records certificate/issuer observations only; it does not infer or approve root trust anchors.

## Repository layout

- `targets/` — services in scope.
- `src/minimal_ca/` — research tooling.
- `policies/` — human-maintained approval and block lists.
- `reports/` — generated research output (not authoritative policy).
- `.github/workflows/` — scheduled, non-destructive research runs.

## Safety rules

- No system trust-store modification.
- No automatic trust decisions.
- No promotion from candidate to approved without explicit human review.
- Preserve conflicting observations and their timestamps.
- Treat remote data as untrusted input.

## Roadmap

- [x] Establish research-only repository structure.
- [ ] Collect CT observations for initial targets.
- [ ] Add independently sourced public TLS-chain observations.
- [ ] Verify candidate root certificates against authoritative CA repositories.
- [ ] Add reproducible reports and review workflow.
- [ ] Design (but do not yet implement) an opt-in host trust-store manager.

## TLS and root-bundle research commands

After installing the project, the following commands are available:

```bash
minimal-ca probe-tls --host google.com --out reports/google-tls.json
minimal-ca probe-tls --host ghcr.io --out reports/ghcr-tls.json
minimal-ca fetch-google-roots --out reports/google-roots.json
```

The TLS probe runs OpenSSL from the machine executing the command. GitHub Actions therefore provides a cloud-runner observation, not a worldwide measurement. It records the certificates sent by the endpoint and attempts hostname/chain validation using that runner's configured trust store. The server-sent list usually does not include the root trust anchor.

The Google bundle command fingerprints the certificates in Google's publisher-maintained `roots.pem` bundle. This is authoritative evidence of Google's published CA set, not evidence that each root is currently used by each endpoint.

For Google's own services, see the [Google Trust Services FAQ](https://pki.goog/faq/): Google says certificate chains are dynamic and advises clients to keep the complete published GTS root bundle current rather than pinning a single root. See also the [GTS alternate chains update](https://pki.goog/updates/march2025-alternate-chains.html).

Reports are uploaded as GitHub Actions artifacts. They are deliberately not committed as policy changes. No command in this version modifies the operating-system trust store.


### Consolidate observed trust anchors

Once TLS reports and the Google bundle report exist:

```bash
minimal-ca analyze-anchors --tls-reports reports/tls-google.com.json reports/tls-www.google.com.json reports/tls-ghcr.io.json --google-roots reports/google-roots.json --out reports/anchor-observations.json
```

This output groups selected trust anchors by exact SHA-256 fingerprint, records which endpoint observations selected them, distinguishes self-issued roots from non-self-issued trust anchors, and notes whether a fingerprint appears in Google's published bundle. It never writes to the approved policy.
