# Privacy Policy — VulnTriage MCP for Jira

Last updated: 2026-12-21

Short version: this app does not collect, store, sell, or share personal
data. There is no analytics, no tracking, and no external server operated
by the author.

## What the app does with your input

The seven triage tools (score, classify, remediation, Jira draft, batch,
CVSS export, duplicate check) are deterministic pure functions. The fields
you pass in — report title, summary, component name, impact and similar
triage metadata — are used only to compute the result returned to you in
the same request. Nothing is written to any database, Forge storage, or
log by this app, and nothing is sent to the author or any third party.

Processing happens inside Atlassian Forge on your own Atlassian Cloud
site, under Atlassian's infrastructure and privacy terms. The local MCP
server variant (`src/mcp-local.js`) runs entirely on your own machine and
makes no network calls at all.

## Jira issue creation

`generate-jira-issue` only returns a draft by default. It creates an
actual Jira issue only when the caller explicitly passes `create=true`
together with a project key, and it does so as the invoking user
(`api.asUser()`), so the issue lands in your own Jira project under your
own permissions. The app requests the `read:jira-work` and
`write:jira-work` scopes solely for that optional create call.

## What we never do

- No collection of names, emails, account IDs, or usage telemetry.
- No cookies, no advertising identifiers, no fingerprinting.
- No training of models on your reports; there is no LLM in the loop.
- No retention: when the request finishes, the input is gone.

One practical note: vulnerability reports can themselves be sensitive.
Whatever you paste into a Rovo agent or MCP client is handled by that
client and your Atlassian site — check your own site's data policies if
a report contains embargoed details.

## Contact

Questions or concerns: open an issue on the project repository,
https://github.com/nocoe-ohayo/vulntriage-mcp/issues
