# Agensi.io Submission Log

- **Skill**: Global Regulatory Compliance MCP Suite
- **Listing Type**: Free (`$0`, no payouts / Stripe / Zoneless USDC configured)
- **Submission ID**: `43887b26-5122-4222-81ac-ec0e2b815146`
- **Current Status**: LIVE (Approved 2027-01-01 22:15 KST)
- **Live URL**: https://www.agensi.io/skills/global-regulatory-compliance-mcp-suite

## Timeline

- **2027-01-01 14:06 KST** — Agensi.io outreach: `sbom-transitive-kev-auditor as an agent skill, Apify included`.
- **2027-01-01 19:09 KST** — Agensi confirmed: 70/30 revenue share applies to the skill price only (not Apify usage credits); paid listings that require external accounts are not accepted; a **Free** listing pointing to external Apify actors is allowed with no payout/KYC setup required.
- **2027-01-01 19:20 KST** — v1.0 submitted as Free (`Global Regulatory Compliance MCP Suite`).
- **2027-01-01 21:39 KST** — Action needed from Agensi review (Terms 6.3a): the package was only connected to the 5 pay-per-event Apify MCP servers (`fond_thunderclap/*`) with no standalone way to run checks. Agensi requested making the skill standalone-first with Apify servers strictly optional.
- **2027-01-01 22:02 KST** — **v1.1 resubmitted** as **100% standalone**: `SKILL.md` + 6 reference files + `README.md` (8 files total; zip 32,853 bytes) with built-in checklists and a report template covering:
  1. **Cosmetics labeling & ingredients** (`COS-01`–`COS-20`: EU 1223/2009 / CPNP, US MoCRA, KR MFDS)
  2. **Food labeling & additives** (`FOD-01`–`FOD-18`: US 21 CFR 101, EU 1169/2011, KR MFDS)
  3. **AI Act readiness** (`AIA-01`–`AIA-13`: EU AI Act, KR AI Basic Act)
  4. **Product certification** (`CER-01`–`CER-12`: KC, CE, FCC)
  5. **Cross-border privacy & transfers** (`PRV-01`–`PRV-14`: GDPR Art. 44–49, KR PIPA Art. 28-8)
  6. **SBOM transitive dependency & KEV audit** (`SBM-01`–`SBM-14`: local CycloneDX/SPDX, OSV, CISA KEV)

  The 5 `fond_thunderclap/*` Apify MCP servers (`cosmetics-compliance-mcp`, `food-label-compliance-mcp`, `ai-act-korea-compliance-mcp`, `product-cert-compliance-mcp`, `privacy-transfer-compliance-mcp`) were moved to an **Optional Extra (Not Required)** section only. Listing metadata was updated to standalone-first (Summary, Description, Technical Details, Demo, FAQ; Permissions: Network Access and Environment Variables unchecked, Read Files only).
- **2027-01-01 22:15 KST** — **Approved & Live**: Global Regulatory Compliance MCP Suite passed review and the 8-point security scan (13 minutes after v1.1 resubmission). Public URL: https://www.agensi.io/skills/global-regulatory-compliance-mcp-suite

## Package contents (v1.1)

| File | Purpose |
| --- | --- |
| `SKILL.md` | Standalone pre-screening workflow, domain routing, guardrails, disclaimer |
| `references/cosmetics-food-checklists.md` | Cosmetics (`COS-*`) and food (`FOD-*`) checklists |
| `references/ai-product-privacy-checklists.md` | AI Act (`AIA-*`), product certification (`CER-*`), privacy & transfers (`PRV-*`) |
| `references/sbom-kev-checklist.md` | SBOM transitive dependency & KEV audit (`SBM-*`) |
| `references/report-template.md` | Standard Markdown report template |
| `references/actors.md` | Optional extra: links to the author's Apify MCP servers |
| `references/mcp-setup.md` | Optional extra: MCP server setup (not required) |
| `README.md` | Overview, file map, optional automation note |

## Follow-up

- **Approval complete** — the skill is live and the public listing URL is verified: https://www.agensi.io/skills/global-regulatory-compliance-mcp-suite (live page shows `Security scan passed today` for the 8-point scan; Free listing, `$0`).
- Future revisions are submitted by resubmitting the skill package through the same Agensi submission (Submission ID above); record each review result in the timeline.
- Keep this file updated when new public actors are published or the checklists are revised.
