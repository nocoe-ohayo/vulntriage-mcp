# launch drafts

draft only. nothing here is posted. numbers below were true
when written, check them again before posting anywhere:
24 tools, 235 tests, local build 3.19.0, deployed Forge
still the 3.2.1 7-tool build. say that part out loud,
people find out anyway.

repo: https://github.com/nocoe-ohayo/vulntriage-mcp
demo video: https://youtu.be/jKtHPykmuuk
try it: `npm run example` (fake inbox csv in, weekly report out)

## the one-liner

same android bug filed three times, zh/en/scanner, and
nobody wrote the jira issue yet. this scores it, dedupes
it, routes it, plans the sprint. rules, not an LLM, same
report same score every time, and it shows why.

## Show HN draft

title: Show HN: VulnTriage MCP – deterministic Android vuln
triage (score, zh/en dedupe, CVSS, Jira) as MCP tools

body:

i do android security stuff. finding bugs is ok, triage
is the annoying part: same bug filed in chinese, then
english, then by a scanner, three tickets, severity
argument, no jira issue yet.

so: 24 MCP tools. score 0-100 with per-factor rationale,
duplicate check with token similarity + a hand-written
zh/en concept map (contacts bug in chinese vs english:
token jaccard 0.128, concept match carries it to 0.8),
CVSS 3.1 and 4.0, jira draft, batch queue, owners,
sprint plan, weekly report, notification payloads,
jira update diff. runs in Jira as a Forge/Rovo app, or
locally as a stdio MCP server, or as a CLI.

scoring is rules i wrote, not an LLM. same input, same
score, and every verdict shows its signals. dedupe eval
is 40 pairs i labelled myself, regression check, not
held-out proof, readme says so.

`npm run example` runs a fake inbox end to end.
honest bit: deployed Forge build is still the older
7-tool one, the 24-tool build is local until next deploy.

## r/androiddev / r/netsec draft

check the subreddit self-promo rules first. if it's
against the rules, don't post it there, simple.

title: i got tired of triaging the same exported-provider
bug three times, so i built deterministic triage tools

body: short version of the HN one. lead with the zh/en
duplicate story, it's the part people actually hit.
link the repo once, answer questions, don't bump.

## X draft

same bug. chinese report morning. english afternoon.
scanner third time. three tickets bro.

built vulntriage-mcp: score, zh/en dedupe, CVSS 3.1+4.0,
jira draft, owners, sprint, weekly. rules not LLM, same
report same score, shows why.

npm run example, fake inbox in, weekly out.
https://github.com/nocoe-ohayo/vulntriage-mcp

## before posting checklist

- [ ] rerun `npm test`, `npm run example`, `npm run demo`,
      paste real numbers, not remembered ones
- [ ] silent install example still Critical 96,
      CVSS 3.1 9.3 / 4.0 9.4
- [ ] readme tool count / test count / version match code
- [ ] Forge line stays honest: deployed 3.2.1, 7 tools
- [ ] no traction claims. stars/views are what they are
- [ ] one channel first, watch replies, then the next
- [ ] demo video link still opens
