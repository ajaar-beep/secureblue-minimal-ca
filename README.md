# Secureblue Minimal CA

**Goal:** build a minimal TLS trust set from zero for Secureblue's essential online dependencies. This is not a reduction of the host's existing CA store.

**Initial scope:** Fedora/Secureblue package repositories, GitHub (including GHCR), and Flathub. Other services and clients are out of scope until this baseline works.

## Method

1. Capture the certificate chains for the scoped endpoints.
2. Verify candidate root identities against publisher-controlled certificate sources and SHA-256 fingerprints.
3. Test endpoints with an explicitly empty trust store.
4. Test again with only the scoped candidate roots.
5. Perform leave-one-root-out tests before claiming any root is necessary.
6. Keep all candidates unapproved. Never modify the host trust store in this research workflow.

## Run locally

Requires Python 3.11+ and OpenSSL:

    python -m venv .venv
    . .venv/bin/activate
    pip install -e ".[dev]"
    pytest
    minimal-ca verify-root-sources --manifest evidence/root-sources.json --out reports/root-source-verification.json --bundle-out reports/secureblue-candidate-roots.pem
    minimal-ca probe-targets --targets targets/services.yaml --out-dir reports/empty-trust --empty-trust-store
    minimal-ca probe-targets --targets targets/services.yaml --out-dir reports/candidate-trust --trust-bundle reports/secureblue-candidate-roots.pem

## Limitations

- CI uses one Linux runner as a convenient first research environment; final acceptance must run on Secureblue itself.
- Fedora mirror selection and CDN routing can change. This inventory is a starting point, not an exhaustive dependency map.
- A server often omits its root. Candidate roots must be independently fetched and fingerprint-verified from their publishers.
- A successful candidate bundle proves sufficiency only for the observed paths, not minimality.
- No macOS, Windows, geographic runner, scheduled observation, or host trust-store modification is part of this initial milestone.

## Safety

- Empty trust is the starting condition for controlled tests.
- Candidate roots are not automatically approved.
- No system trust-store changes.
- Preserve failed and incomplete observations.
- TLS success alone does not establish that a service or CA is trustworthy.
