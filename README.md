# VulnTriage MCP for Jira

**Codegeist 2026** · Category: Apps for Software Teams · Bonus: Best app with Atlassian MCP

Android security teams drown in reports: every HackerOne submission, scanner
finding and researcher email needs severity, SLA, owner and a Jira ticket.
VulnTriage turns that judgment into **deterministic MCP tools** any Rovo
agent (or third-party MCP client) can call — same input, same score, with
the rationale spelled out. No LLM guessing, no black box.

## Tools (Forge `rovo:mcp` module)

| Tool | What it does |
|---|---|
| `score-vuln` | 0–100 score, severity, SLA days, indicative bounty band, per-factor rationale, embedded CVSS 3.1 |
| `classify-component` | Maps a component to its attack-surface class (provider, deeplink/WebView, installer/OTA, TEE, native…) |
| `suggest-remediation` | Class-specific fix steps + verification checklist |
| `generate-jira-issue` | Ready-to-file Jira Bug draft; creates it only on explicit `create=true` + project key |
| `triage-batch` | Scores and ranks a batch of reports into a prioritized queue, flagging likely duplicates |
| `export-cvss` | CVSS 3.1 vector + base score (FIRST formula): derive each metric from triage fields with rationale, override any metric, or score a supplied vector |
| `find-duplicates` | Duplicate detection by explainable token similarity — shared terms and per-signal rationale, no embeddings |

Scoring weighs impact, exploitability, exported-without-permission state,
user interaction, privilege escalation, persistence and version spread —
the factors Android triagers actually argue about.

CVSS export follows the FIRST CVSS v3.1 base-score specification exactly
(including its round-up rule) and is verified against known calculator
vectors in the test suite, e.g. `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8.
The silent-install demo report derives
`CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` = **9.3 Critical**, and the
vector, derivation and a `cvss-9.3` label land in the generated Jira Bug.

Duplicate detection tokenizes title/summary/component (camelCase and
package names split, stopwords dropped), computes Jaccard similarity,
adds same-component (+0.15) and same-class (+0.05) signals, and returns
the shared terms behind every verdict (`duplicate` ≥ 0.60,
`likely-duplicate` ≥ 0.40, `possible-duplicate` ≥ 0.25). The demo's
reworded contacts-provider report matches the original at 0.73.

## Try it in 30 seconds (no Atlassian account)

```bash
npm test        # 26 unit tests (incl. CVSS reference vectors + MCP smoke test)
npm run demo    # scores 5 synthetic reports with CVSS, duplicate check, ranked queue + Jira draft
npm run mcp:local   # stdio MCP server; point any MCP client at it
```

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

## Architecture

```
manifest.yml        rovo:mcp module + 7 actions, read/write jira-work scopes
src/index.js        Forge handlers (thin); Jira create only on explicit request
src/lib/triage.js   Pure scoring/CVSS/duplicate/remediation core (no I/O)
src/mcp-local.js    Stdio MCP server serving the same tools locally
demo/               Synthetic reports + demo runner
test/               node:test unit tests
```

Safety: scoring tools are read-only (`actionType: GET`); the single write
path requires explicit `create=true` and runs `api.asUser()`, so it can
never file issues the invoking user couldn't.
