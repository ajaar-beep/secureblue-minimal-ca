# Secureblue Minimal CA

Research-first tooling to discover and verify the certificate-authority trust anchors needed by selected HTTPS services, with the long-term goal of a small, auditable trust bundle.

**Status: research prototype.** Nothing in this repository changes the host trust store. Observed certificates are not automatically trusted, and no root has been approved by this project.

## Current implementation

- Collects Certificate Transparency records from crt.sh (best-effort; CT is not trust-anchor evidence).
- Captures server-presented TLS chains and validates paths against the runner's native trust store.
- Records selected trust anchors and SHA-256 fingerprints when path validation succeeds.
- Records runner/platform/trust-store metadata and supports Linux and macOS observations.
- Fingerprints Google's publisher-maintained root bundle.
- Downloads selected root certificates from authoritative publisher sources and compares their fingerprints with observed candidates.
- Consolidates evidence without changing policy files.
- Runs on GitHub-hosted Ubuntu and macOS runners. Geographic location of GitHub-hosted runners is not asserted.

## Initial service inventory

See targets/services.yaml for the endpoint inventory and targets/ct-services.yaml for the smaller representative CT query set. The endpoint inventory includes endpoint sets for Google, GitHub, Docker Hub, Fedora, Flathub, Quad9, AdGuard DNS, Wikipedia/Wikimedia, YouTube, and SSL.com.

This is an initial, reviewable endpoint inventory—not a claim that every dependency or CDN hostname has been discovered. Services may redirect, use dynamic CDN endpoints, or require additional API, authentication, update, and download hosts. Add hostnames only with a documented reason and source.

## Evidence model

Keep these concepts separate:

1. **Issued certificates:** CT records show that certificates were logged; they do not prove a certificate is currently served or identify the client's trust anchor.
2. **Server-presented chain:** the leaf and any intermediates sent by a server from one vantage point.
3. **Verified path:** the path a specific TLS implementation builds using a specific trust store.
4. **Trust anchor:** the certificate at the end of that validated path. A trust anchor is not automatically a self-issued root.
5. **Authoritative root identity:** a root certificate fetched from its publisher or a recognized root-program record and independently fingerprinted.

Different OS trust stores, client implementations, CDNs, DNS answers, locations, and alternate chains can produce different valid paths. A single observed path is not a minimal global allowlist.

## Quick start

Requires Python 3.11+ and OpenSSL.

    python -m venv .venv
    . .venv/bin/activate
    pip install -e ".[dev]"
    pytest
    minimal-ca collect-ct --targets targets/ct-services.yaml --out reports/ct-observations.json
    minimal-ca probe-targets --targets targets/services.yaml --out-dir reports/tls
    minimal-ca fetch-google-roots --out reports/google-roots.json
    minimal-ca verify-root-sources --manifest evidence/root-sources.json --out reports/root-source-verification.json
    minimal-ca analyze-anchors --tls-reports reports/tls/*.json --google-roots reports/google-roots.json --out reports/anchor-observations.json

CT failures are preserved as partial/unavailable observations and do not block TLS collection. TLS endpoint failures are recorded per host so one failed endpoint does not stop the rest.

## Independent observations

The workflow runs probes on GitHub-hosted Ubuntu and macOS. These are separate OS trust-store observations, but GitHub does not promise a fixed or geographically independent region for hosted runners. Reports therefore record location as unknown unless explicitly supplied.

For a geographically independent observation, register a dedicated Linux x64 self-hosted GitHub Actions runner in the desired region and add the runner label ca-research. Then use Actions → CA research observations → Run workflow, enable include_self_hosted, and provide a truthful vantage label and location. Set location_verified only when the runner's region or physical location is independently known. The workflow records these values in the report.

Alternatively, run the CLI directly on a machine in the desired region and set a truthful vantage label:

    MINIMAL_CA_VANTAGE_LABEL="operator-runner-eu-west" minimal-ca probe-targets --targets targets/services.yaml --out-dir reports/tls-eu-west

Do not label a location based on guesswork. Preserve raw reports and metadata from each vantage. This project intentionally has no scheduled repeat-observation job; collection is triggered by main-branch pushes, pull-request updates, or manual dispatch. The optional geographic job runs only when explicitly enabled and a self-hosted runner with the ca-research label is registered.

## Root-source verification

Current observed candidates are listed in policies/candidate-roots.json with fingerprints calculated from the observed trust-anchor certificates. evidence/root-sources.json maps all 11 macOS-observed anchors to publisher-hosted certificate sources and expected SHA-256 values drawn from publisher/root-program references. The automated verifier fetched all 11 publisher certificates and confirmed exact SHA-256 matches over certificate DER in the successful Ubuntu matrix run. A match verifies certificate identity; it does not approve the root or prove that it is needed by every endpoint.

Google explicitly warns that its certificate chains are dynamic and advises applications connecting to Google services to keep the complete, regularly updated GTS CA bundle current rather than pinning a single root: https://pki.goog/faq/ and https://developers.google.com/public-key-infrastructure/faq/ca-hierarchy.

## Safety rules

- No system trust-store modification.
- No automatic trust decisions or policy promotion.
- Candidate roots remain unapproved until human review.
- Preserve conflicting, failed, and incomplete observations.
- Treat network responses and certificate metadata as untrusted input.
- Never infer a root from an issuer display name alone.

## Roadmap

- [x] Research-only repository and policy separation.
- [x] CT collection with retries and partial-result handling.
- [x] TLS chain capture and trust-anchor identification on Linux and macOS.
- [x] Multi-platform Linux/macOS observation workflow and environment metadata.
- [x] Expand initial service endpoint inventory.
- [x] Implement publisher-source certificate fetching and exact fingerprint verification.
- [x] Complete and review the 11-candidate publisher-source verification run.
- [ ] Add independently operated geographic vantage points and validate their provenance.
- [ ] Expand service-specific dependency discovery and alternate-chain analysis.
- [ ] Review candidates against applicable root-program status, distrust, and revocation information.
- [ ] Produce a defensible, service-scoped evidence report before proposing any allowlist.
- [ ] Design an opt-in trust-store manager with dry-run, backup, rollback, and recovery (not implemented).

## Reports and artifacts

GitHub Actions uploads reports as per-platform artifacts. Reports are research evidence, not policy. The workflow does not commit generated reports or change the approved/blocked policy files.
