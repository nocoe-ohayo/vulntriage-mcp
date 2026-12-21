# VulnTriage MCP for Jira

[![test](https://github.com/nocoe-ohayo/vulntriage-mcp/actions/workflows/test.yml/badge.svg)](https://github.com/nocoe-ohayo/vulntriage-mcp/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Codegeist 2026** · Category: Apps for Software Teams · Bonus: Best app with Atlassian MCP

Android security teams drown in reports: every HackerOne submission, scanner
finding and researcher email needs severity, SLA, owner and a Jira ticket.
VulnTriage turns that judgment into **deterministic MCP tools** any Rovo
agent (or third-party MCP client) can call — same input, same score, with
the rationale spelled out. No LLM guessing, no black box.

![VulnTriage demo: five synthetic reports scored, ranked, deduplicated, Jira draft generated](docs/demo.png)

Demo video: https://youtu.be/f6VIFpMoMG4

## Tools (Forge `rovo:mcp` module)

| Tool | What it does |
|---|---|
| `score-vuln` | 0–100 score (severity capped at the impact tier), severity, SLA days, indicative bounty band, per-factor rationale, consistency warnings, embedded CVSS 3.1 + 4.0 |
| `classify-component` | Maps a component to its attack-surface class (provider, deeplink/WebView, installer/OTA, TEE, native…) |
| `suggest-remediation` | Class-specific fix steps + verification checklist |
| `generate-jira-issue` | Ready-to-file Jira Bug draft; creates it only on explicit `create=true` + project key |
| `triage-batch` | Scores and ranks a batch of reports into a prioritized queue, flagging likely duplicates |
| `export-cvss` | CVSS 3.1 **or 4.0** vector + base score: derive each metric from triage fields with rationale, override any metric, or score a supplied vector (version auto-detected) |
| `find-duplicates` | Duplicate detection by explainable token + bilingual (zh/en) concept similarity — shared terms/concepts and per-signal rationale, no embeddings |

Scoring weighs impact, exploitability, exported-without-permission state,
user interaction, privilege escalation, persistence and version spread —
the factors Android triagers actually argue about.

CVSS 3.1 export follows the FIRST base-score specification exactly
(including its round-up rule), and CVSS 4.0 export implements the official
MacroVector lookup (270 entries, from FIRST's BSD-2-Clause reference
implementation) plus interpolation — both verified against known vectors
in the test suite (3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8;
4.0 `…/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` = 9.3). Pass `cvssVersion: "4.0"`
to `export-cvss`, or just hand it a `CVSS:4.0/…` vector. The silent-install
demo report derives 3.1 **9.3 Critical** and 4.0 **9.4 Critical**
(subsequent-system impact mirrors the impact tier when privilege
escalation is set), and both vectors plus `cvss-9.3` / `cvss4-9.4` labels
land in the generated Jira Bug.

Duplicate detection tokenizes title/summary/component (camelCase and
package names split, stopwords dropped; Chinese reports are segmented with
`Intl.Segmenter` plus character bigrams) and computes token Jaccard
similarity. A second, bilingual signal maps Chinese and English keywords
to canonical concepts （联系人/contacts, 静默安装/silent install,
中间人/MITM, …) and takes the concept-set Jaccard, so the same bug filed
in Chinese and in English — near-zero shared tokens — still matches.
Same-component (+0.15) and same-class (+0.05) bonuses apply on top, a
data-type conflict (contacts vs SMS provider) caps the score below
`duplicate`, and every verdict returns the shared terms/concepts behind
it (`duplicate` ≥ 0.60, `likely-duplicate` ≥ 0.40,
`possible-duplicate` ≥ 0.25). The demo's reworded contacts-provider
report matches the original at 0.95.

Measured on a 40-pair hand-labelled set (20 duplicate / 20 distinct,
en–en + zh–zh + zh–en, hard negatives included;
[docs/dedupe-eval.md](docs/dedupe-eval.md), reproduce with
`npm run eval:dedupe`):

| Threshold | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| ≥ 0.40 (flag for review) | 20 | 5 | 0 | 15 | 0.800 | 1.000 |
| ≥ 0.60 (`duplicate` verdict) | 20 | 0 | 0 | 20 | 1.000 | 1.000 |

All 8 cross-language duplicate pairs are judged `duplicate`; before the
concept map they scored 0.00–0.29 (`distinct`). The set is synthetic and
authored in-repo — a regression benchmark, not a held-out estimate; see
the eval doc for the false positives and limitations.

## Try it in 30 seconds (no Atlassian account)

Requires **Node.js ≥ 20** (declared in `package.json` `engines`).

```bash
npm test        # 64 unit tests (incl. CVSS reference vectors, handler tests, MCP smoke test, dedupe eval)
npm run demo    # scores 5 synthetic reports with CVSS, duplicate check, ranked queue + Jira draft
npm run mcp:local   # stdio MCP server; point any MCP client at it
npm run eval:dedupe # duplicate-detection precision/recall on the 40-pair labelled set
```

Naming note: the Forge/Rovo tools use hyphens (`score-vuln`,
`generate-jira-issue`, …) because that's the Forge action-key style; the
local stdio MCP server exposes the same seven tools with underscores
(`score_vuln`, `generate_jira_issue`, …), the usual MCP convention. Same
functions underneath, just spelled for their platform.

## Use it from Claude / Cursor (local MCP)

Clone, then point your MCP client at the stdio server — no Atlassian
account, no API key, everything runs locally (Node.js ≥ 20 required):

```json
{
  "mcpServers": {
    "vulntriage": {
      "command": "node",
      "args": ["/absolute/path/to/vulntriage-mcp/src/mcp-local.js"]
    }
  }
}
```

- **Claude Desktop**: paste into `claude_desktop_config.json`
  (Settings → Developer → Edit Config), restart. If the server fails to
  start because `node` isn't found — GUI apps often don't inherit your
  shell's `PATH` — run `which node` in a terminal (`where node` on
  Windows) and use that absolute path as the `command` instead, e.g.
  `"/opt/homebrew/bin/node"`.
- **Cursor**: paste into `.cursor/mcp.json` in your project (or
  `~/.cursor/mcp.json` globally).
- **Claude Code**: `claude mcp add vulntriage -- node /absolute/path/to/vulntriage-mcp/src/mcp-local.js`

Note: the local stdio server has no Jira write path, so
`generate_jira_issue` there **always returns a draft only** — passing
`create: true` (or a project key) is silently ignored, since those
fields aren't even in the local tool's schema. Actually creating the
issue requires the Forge/Rovo version below, where `create=true` plus a
project key files it via `api.asUser()`.

Then ask: *"Score this report: exported ContactsProvider, no permission
guard, high impact, functional exploit"* — or hand it a batch and ask
for the ranked queue.

## Deploy to an Atlassian site

Requires a free Atlassian Cloud developer site (Jira) with Rovo enabled and
Forge CLI ≥ 13.3.0.

```bash
npm install -g @forge/cli@latest
forge login
forge register          # assigns real app.id into manifest.yml
forge deploy -e production
forge install --site <your-site>.atlassian.net --product Jira -e production
# Installation link: developer console → app → Distribution →
# Distribution controls → Edit → Sharing → select Jira → copy link
```

Then in Jira: **Ask Rovo → Create agent → Add tools → Connected apps →
VulnTriage MCP**, and ask: *"Score this report: exported ContactsProvider,
no permission guard, high impact, functional exploit."*

Version note: `package.json` (and the local MCP server's reported
version) tracks the deployed Forge app version — currently **2.2.0**,
the 7-tool build. Forge assigns its own deployment version on every
`forge deploy`, so after a redeploy the Forge console may show a newer
number than the repo until `package.json` is bumped to match; the tool
surface in `manifest.yml` is the source of truth either way.

## Architecture

```
manifest.yml        rovo:mcp module + 7 actions, read/write jira-work scopes
src/index.js        Forge entry; wires the real Jira create call into handlers
src/handlers.js     Handler logic (JSON-string fallbacks, draft-vs-create gate)
src/lib/triage.js   Pure scoring/CVSS/duplicate/remediation core (no I/O)
src/mcp-local.js    Stdio MCP server serving the same tools locally
demo/               Synthetic reports + demo runner
eval/               Labelled dedupe pairs (40) + precision/recall runner
test/               node:test unit tests (core + handlers + manifest consistency)
```

Safety: scoring tools are read-only (`actionType: GET`); the single write
path requires explicit `create=true` and runs `api.asUser()`, so it can
never file issues the invoking user couldn't.

Privacy: no personal data is collected, stored, or sent anywhere — see
[PRIVACY.md](PRIVACY.md). Terms: [TERMS.md](TERMS.md). Code: MIT,
see [LICENSE](LICENSE).

## nocoe's Android security toolbox

- [MetaXray](https://github.com/nocoe-ohayo/metaxray) — zero-upload image metadata audit/scrub in the browser, re-audit 100→0
- [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) — Chinese Android SDK fingerprint database + detector CLI, 56 SDKs
- [APKHawk](https://github.com/nocoe-ohayo/apkhawk) — zero-dependency APK security scanner CLI, 30 rules, SARIF output
- [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) — 13 agent skills that audit APKs like an Android security researcher
- **VulnTriage MCP** (this repo) — deterministic vuln triage MCP tools: scoring / CVSS / dedupe / Jira drafts
