# Terms of Use — VulnTriage MCP for Jira

Last updated: 2026-12-21

By installing or using VulnTriage MCP for Jira you agree to these terms.
If you don't agree, don't install it — the source is MIT-licensed (see
LICENSE), so you can also just read it and run your own copy.

## What this is

A set of deterministic triage helpers for Android vulnerability reports:
scoring, component classification, remediation checklists, CVSS 3.1
export, duplicate detection, and Jira Bug drafts. Same input, same
output, with the rationale spelled out.

## Advisory only

Scores, severity bands, SLA suggestions, bounty bands, and CVSS
derivations are triage aids, not ground truth. They are computed from
the fields you supply — garbage in, confidently formatted garbage out.
A human still needs to verify a report before acting on it, and the
indicative bounty band is a rough order of magnitude, not a promise
from anyone.

## Your responsibilities

- Only submit reports you are authorized to handle, and only create
  Jira issues in projects you have permission to file in. Issue
  creation runs as you (`api.asUser()`) and only on explicit
  `create=true`; what gets filed is on you.
- Don't paste embargoed or third-party confidential material into
  agents or clients whose data handling you haven't checked. See
  PRIVACY.md for what this app itself does (short version: nothing
  is collected or stored).

## No warranty

The app is provided "as is", without warranty of any kind, as stated
in the MIT License. To the extent permitted by law, the author is not
liable for mis-triaged reports, missed SLAs, duplicate tickets, or any
other damages arising from use of the tool. Atlassian, Jira, Rovo, and
Forge are trademarks of Atlassian; this is an independent project and
is not endorsed by Atlassian.

## Changes

These terms may be updated in the repository; the version in the repo
at the time you read it is the current one. Continued use after a
change means you accept the updated terms.
