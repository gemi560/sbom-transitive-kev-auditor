# Transitive SBOM, OSV CVE, CISA KEV & EPSS Supply-Chain Auditor (Go + MCP)

High-throughput **compiled Go 1.24** supply-chain intelligence engine that resolves **full transitive dependency graphs** across **npm, PyPI, Cargo, Go, and Maven** and cross-joins every direct and indirect node against 4 live security & compliance feeds — in seconds, with zero headless browser and ~18 MB RAM.

## Why This Engine Beats Direct-Only Scanners
Most dependency scanners only check top-level lines in `package.json` or `requirements.txt`, missing **70%+ of real-world supply-chain CVEs buried 2–5 hops deep**.

1. **Full Transitive Graph + Shortest-Path Traces (`api.deps.dev/v3`):** Reconstructs exact hop distance (`hopDepth`) and shortest path (`express@4.18.2 → body-parser@1.20.1 → qs@6.11.0`) for every hidden vulnerability.
2. **Live CISA KEV Active Exploit Tagging:** Cross-references every resolved CVE against CISA's live Known Exploited Vulnerabilities catalog (including ransomware campaign flags).
3. **FIRST.org EPSS 30-Day Exploit Probability:** Scores real-world exploitation likelihood (`0.00–1.00` + percentile) so security teams prioritize actual attack risk instead of CVSS noise.
4. **Transitive Copyleft License Contamination:** Flags `GPL`, `AGPL`, `SSPL`, and `EUPL` licenses sneaking in through transitive dependencies.
5. **Enterprise Deliverables:** Deterministic CI Pass/Fail Gate (`PASS` / `WARN` / `FAIL`), **CycloneDX 1.5 SBOM** (`CYCLONEDX_SBOM` in Key-Value Store), Apify Dataset items, and Standby HTTP/MCP (`POST /mcp`).
