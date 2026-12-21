# Devpost submission draft — VulnTriage MCP for Jira

**Tagline:** Deterministic Android vulnerability triage as MCP tools for Rovo agents — score, classify, remediate, and file the Jira Bug in one conversation.

**Category:** Apps for Software Teams · **Bonus:** Best app with Atlassian MCP

## Inspiration
Android triage is judgment-heavy and repetitive: severity debates, SLA math,
"which component class is this", copy-pasting remediation boilerplate into
Jira. Agents are great at conversation but bad at consistent scoring.

## What it does
Seven MCP tools exposed via Forge `rovo:mcp`: score-vuln (0–100 + severity +
SLA + rationale + embedded CVSS 3.1 and 4.0), classify-component
(attack-surface class), suggest-remediation, generate-jira-issue (draft,
creates only on explicit request), triage-batch (ranked queue with duplicate
flags), export-cvss (CVSS 3.1 or 4.0 vector + base score — 3.1 via the exact
FIRST formula, 4.0 via the official MacroVector lookup plus interpolation;
derive each metric from triage fields with rationale, override any metric, or
score a supplied vector with the version auto-detected), and find-duplicates
(explainable token similarity with shared terms, no embeddings). Same input →
same score, every factor explained.

## How we built it
Forge app (nodejs24.x) with a pure, framework-free scoring core shared by
the Forge actions, a local stdio MCP server, demo and 74 tests — so judges
can verify logic with `npm test` / `npm run demo` even before installing.
CVSS scores are checked against official calculator vectors
(3.1: 9.8 / 6.1 / 7.8 / 10.0 / 0; 4.0: 9.3 / 8.6 / 8.7 / 7.3 / 4.6).

## Challenges
Encoding triager judgment (exported-without-guard, no-user-interaction,
privilege escalation) into transparent weights instead of an opaque model.

## What's next
JQL-backed duplicate search against existing Jira issues, Confluence runbook
links per component class.

## Video script (<5 min, public YouTube)
1. Problem (30s): inbox of Android reports, inconsistent severity.
2. Rovo agent + VulnTriage tools (90s): score the silent-install report → Critical 7-day SLA with rationale, CVSS 3.1 9.3 and CVSS 4.0 9.4 vectors derived metric by metric.
3. Duplicate check (30s): reworded contacts-provider report → 0.95 duplicate, shared terms shown.
4. Batch triage (45s): 5 reports → ranked queue.
5. Generate + create Jira Bug (60s): draft → issue in project.
6. Local MCP + tests (30s): same 7 tools in any MCP client; 74 tests green, deterministic core.
7. Close (15s): category + MCP bonus fit.

## Checklist before submit
- [x] Devpost account + join Codegeist 2026
- [x] Atlassian developer site (Jira + Rovo), forge login/register/deploy/install
- [x] `forge sharing enable` → installation link for judges
- [x] Screenshots: Rovo agent tool list, scoring answer, created Jira issue
- [x] Demo video <5 min, public YouTube
- [x] Fill Devpost form: category, bonus prize, explanation, install instructions
- [x] Submit before 2026-12-22 12:00 PT (2026-12-23 04:00 Taipei)

- [ ] Current 7-tool build (CVSS 3.1 + 4.0 export, duplicate detection,
      74 tests) redeployed and Devpost description/video updated before
      2026-12-23 04:00 Taipei
