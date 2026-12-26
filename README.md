# VulnTriage MCP for Jira

English | [简体中文](README.zh-CN.md)

[![test](https://github.com/nocoe-ohayo/vulntriage-mcp/actions/workflows/test.yml/badge.svg)](https://github.com/nocoe-ohayo/vulntriage-mcp/actions/workflows/test.yml)
[![M8ven score](https://m8ven.ai/badge/mcp/nocoe-ohayo-vulntriage-mcp-j8ctnk?v=f0975c75324977bf21e87c4d01fca612)](https://m8ven.ai/mcp/nocoe-ohayo-vulntriage-mcp-j8ctnk?s=readme)

demo video first: https://youtu.be/jKtHPykmuuk

ok so. the bug report problem.

morning, someone files in chinese. exported ContactsProvider. no permission guard. any app can read contacts.

afternoon, same bug again. english this time. "unguarded exported provider leaks contacts DB".

then scanner files it third time. different words again.

bro it's the same bug. three tickets. and people still argue severity. nobody write the jira issue yet.

i do android security stuff. finding bug is ok. triage is the annoying part. so i built this for Codegeist 2026. Apps for Software Teams. also going for Atlassian MCP bonus.

28 MCP tools. Rovo agent call them inside Jira. score report. check duplicate. do CVSS. draft jira issue.

scoring is rules. i wrote them. not LLM. same report, same score, every time. and it tells you why. which factor push score up, which push down. you disagree? fine. at least you see why.

![npm run demo output: five messy inbox reports scored in arrival order, queue, zh/en duplicate match, Jira draft head](docs/demo.png)

live Rovo run, real one: silent install report. exported installer service. third-party app install package, user confirm nothing.

score 96/100. Critical. CVSS 3.1 is 9.3. CVSS 4.0 is 9.4. both go into the Jira Bug. labels too, `cvss-9.3` and `cvss4-9.4`. 666

`npm run demo` locally, inbox order, not sorted. one report didn't even
fill in impact. that's fine, defaults kick in and it says so:

```
[0] logcat 里有 bearer token 明文??
    Low 35/100 (impact/exploitability not filled in, defaults kicked in)
    warning: permissionGuard=true but exported=false: guard is moot on a non-exported component
[1] 静默安装 ExternalApiService 没验签
    Critical 96/100, SLA 7d, CVSS 3.1 9.3  CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
[2] ContactsProvider 导出没权限，通讯录能直接读
    High 78/100, SLA 30d, CVSS 3.1 7.3  CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L
...
queue: #1 96 > #2 78 > #4 50 > #0 35 > #3 35  (Critical 1, High 1, Medium 1, Low 2)
```

one command, whole morning. `examples/` has a fake inbox csv.
import, score, dedupe, owners, sprint, weekly report. all of it:

```bash
npm run example
```

```
1. import: 7 rows in, 6 imported, skipped closed 1

2. queue: 6 scored, 5 unique, SLA overdue 0, due soon 1
   row 2 Critical 96/100 CVSS 3.1 9.3 / 4.0 9.4 静默安装 ExternalApiService 没验签
   row 3 High 78/100 CVSS 3.1 7.3 / 4.0 7.0 ContactsProvider 导出没权限 通讯录能直接读
   row 4 High 78/100 CVSS 3.1 7.3 / 4.0 7.0 unguarded exported provider leaks contacts db
   duplicates: rows 3, 4 are one bug, representative row 3

3. owners: 5 assigned, 0 unassigned
   Critical 96 -> alice (installer-ota) 静默安装 ExternalApiService 没验签
   High 78 -> bob (content-provider) ContactsProvider 导出没权限 通讯录能直接读
   ...

4. sprint: 8/8 effort, 2 in, 3 deferred, 0 SLA at risk
   in  Critical 96 effort 5 静默安装 ExternalApiService 没验签
   in  High 78 effort 3 ContactsProvider 导出没权限 通讯录能直接读
   ...

5. weekly report: 44 lines markdown
```

swap in your own csv + owners. same pipeline.
date is pinned in the script. core never reads the clock.

## tools

Forge `rovo:mcp` module. 28 tools.

| Tool | what it do |
|---|---|
| `score-vuln` | 0–100 score. severity capped at impact tier. SLA days, due date if `reportedAt` given, overdue status if `asOf` given. completeness says which fields ate defaults. CWE candidates inside. bounty band (rough). per-factor rationale. consistency warnings. CVSS 3.1 + 4.0 inside |
| `classify-component` | component -> attack surface class. provider, deeplink/WebView, installer/OTA, TEE, native, that kind |
| `suggest-remediation` | fix steps for that class. plus verification checklist |
| `generate-jira-issue` | Jira Bug draft, ready to file. only creates if `create=true` + project key. explicit |
| `triage-batch` | batch of reports in. ranked queue out. duplicates flagged and clustered, representative picked, unique count given. `asOf` date in, SLA overdue/due-soon summary out |
| `export-cvss` | CVSS 3.1 or 4.0. derive metrics from triage fields, with rationale. override any metric. or give it a vector, it scores it. version auto-detect |
| `find-duplicates` | duplicate check. token similarity + bilingual zh/en concept similarity. shows shared terms/concepts. no embeddings |
| `map-cwe` | CWE candidates + OWASP MASVS controls from component class and report keywords. rationale + confidence each. candidates, not verdict |
| `compare-batches` | two batches in, trend out. added / gone / score+severity+SLA changes, matched after duplicate clustering so duplicates don't fake progress. same `id`/`jiraKey` matches even if retitled |
| `import-sarif` | SARIF 2.1.0 log in (CodeQL/semgrep/apkhawk), ranked queue out. suppressed/absent/pass skipped and counted. rule id, file:line, scanner-tagged CWE ride along on each item. impact from `security-severity` or level, exploitability not in SARIF so it stays unset and completeness says so |
| `export-sarif` | batch in, SARIF 2.1.0 log out, for GitHub code scanning / any SARIF consumer. rule per scanner-tagged CWE when re-exporting, else top CWE candidate, else component class. CVSS 3.1 rides as `security-severity`, score/SLA/CWE candidates in result properties. duplicates collapse to one result by default. locations only where the report had a file/component, never invented |
| `import-csv` | CSV table in (Jira issue export, HackerOne/Bugcrowd export, spreadsheet), ranked queue out. header aliases mapped (Jira `Summary` is the title when `Description` is present), delimiter sniffed (comma/semicolon/tab), closed/resolved/duplicate rows skipped and counted, unmapped columns listed not guessed, queue index is the spreadsheet row |
| `export-jira-csv` | batch in, CSV for the Jira CSV importer out: one row per issue, `Summary`/`Description`/`Issue Type`/`Priority`/`Labels`/`Component/s`, bulk-create ready. duplicates collapse to the representative by default, formula-injection cells neutralised. produces the file only, importing stays your explicit step |
| `route-owners` | batch + owners map in, assignments out. class -> owner (or pool, split by current load), `default` catches the rest, duplicates assign once, typo'd class keys come back as warnings not silence |
| `plan-fix-sprint` | batch + capacity (effort points) in, sprint plan out. overdue first then score, Critical 5 / High 3 / Medium 2 / Low 1 by default, overridable. item that doesn't fit defers, smaller one behind it can still fill the gap. deferred overdue/due-soon flagged SLA at risk |
| `export-report` | batch in, markdown triage report out, paste into Confluence / Jira comment. severity + SLA summary, unique queue top 20, duplicate clusters, which fields keep going missing. no date invented, pass `asOf` to stamp it |
| `exception-register` | batch + risk-acceptance register in, expiry check out. which unique reports a signed acceptance covers, what expires within `warnDays` (default 30), what already expired and is back in the queue. reminders name the approver. match by `reportId`/`jiraKey`/exact title, never fuzzy. `asOf` required, no clock reading. approves nothing, just does the bookkeeping |
| `trend-report` | 2–12 dated snapshots in, trend out. unique/severity/SLA/ageing buckets (0–7/8–30/31–90/91–180/181+ days) per snapshot, added/gone/changed per step and first-to-last, oldest reports in the latest snapshot named. direction call from four named signals, not a forecast. duplicates clustered before counting, each snapshot judged at its own `asOf` |
| `triage-quality` | batch in, report-quality scores out. specific title, summary depth, repro/evidence signal, named component, valid impact/exploitability, reachability fields, date, version range: 0–100, worst first. below the ready line (`minReadyScore`, default 70) it drafts the bounce-back asking for exactly what is missing. completeness only, not whether the bug is real, never auto-close on it |
| `sla-forecast` | batch + `asOf` in, breach forecast out. overdue / due within 7d / due within `horizonDays` (default 30) / beyond / unknown, breaching severity mix, next due date, how many would be overdue at the horizon if nothing gets fixed. no `reportedAt` = unknown, never counted as safe. duplicates collapsed |

| `component-risk` | batch in, component ranking out. unique reports per component (exact string as written, two spellings = two rows), severity mix, max/avg score, top report, oldest `reportedAt`, overdue/due-soon when `asOf` given (null, not zero, when not). no-component reports get their own row, class rollup included, `topN` default 10 |

| `exposure-summary` | batch in, reachability shape out. unique reports counted by stated fields: unguarded export, no user interaction, privilege escalation, persistent, and the open-door combo (all three). unstated fields are unknown, never false or safe; exported with guard unstated counted apart. per-field true/false/unknown, combos with indices, class rollup, riskiest ten by exposure points |
| `notification-payloads` | batch (+ owners map) in, ready-to-send payloads out, grouped by owner. Slack Block Kit or generic plain text. High+ by default, filtered counted. no owners = one unassigned payload. titles escaped, a report title cannot ping the channel. generates only, sends nothing |
| `jira-update-diff` | batch + existing Jira snapshot in, bulk-update diff out: create / update (priority, labels, assignee, reopen) / unchanged / not-in-batch. exact id or exact title matching, never fuzzy, matching the wrong issue updates the wrong issue. diff only, applies nothing |
| `duplicate-merge-plan` | batch in, merge plan per duplicate cluster out. keep the highest-scored one. fields it is missing get filled from cluster mates, source named. conflicting fields listed, human decides, title rewording is not a conflict. earliest `reportedAt` wins, widest version range wins. merged report rescored. close-as-duplicate drafts included. plan only, closes nothing |
| `redaction-check` | batch in, secret/PII scan out, before the reports go to a vendor or a weekly post. private keys, AWS keys, JWTs, bearer tokens, URL credentials, named secrets, emails, long hex, IPs. values masked, never echoed back, title hits replaced too. verdict per report: do-not-share / review / shareable. already-redacted text stays clean. pattern scan only, clean scan is not proof |
| `sibling-patterns` | batch in, pattern groups out. unique reports (duplicates already collapsed) grouped by component class + top CWE. different bugs, same root-cause shape. shared concepts, severity mix, distinct components, audit hint for the sibling components. no CWE candidate = counted, not forced into a group. leads, not proof the siblings are vulnerable |
| `jira-bulk-preview` | batch in, bulk-filing dry run out: would-create tickets (summary/priority/labels) vs held with reasons. duplicate cluster members held, secret-looking reports held (filing them copies the secret into Jira), exact already-in-Jira id/title held, quality below `minQuality` held. creates nothing, filing stays your explicit step |

score looks at: impact, exploitability, exported without permission, user interaction, privilege escalation, persistence, version spread.

basically the stuff triagers argue about.

## CVSS part

3.1 follows FIRST spec exactly. round-up rule included.

4.0 use official MacroVector lookup. 270 entries. from FIRST reference implementation, BSD-2-Clause. plus interpolation.

tests check known vectors. 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8. 4.0 `…/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` = 9.3.

want 4.0? pass `cvssVersion: "4.0"` to `export-cvss`. or just give `CVSS:4.0/…` vector. it figures out.

## EPSS / KEV part

optional. report can carry `cveId`, `epssScore`, `epssPercentile`,
`inKev`, `kevDueDate`, `knownRansomwareUse`. none given, score
same as before, byte for byte.

EPSS is FIRST probability of exploitation in next 30 days.
tiered boost, max +10. probability is not severity, so it
does not get to run the whole score.

KEV is CISA known-exploited list. listed = already exploited
in the wild, so score floors at 65 (High), SLA caps at
14 days. known ransomware use: +10, floor 75, SLA 7 days.
CISA due date earlier than our SLA date? CISA date wins.

dirty values (epss "banana", inKev "maybe") get ignored with
a warning, not a crash. out of range gets clamped, said so.

fetch helper in `src/lib/threat-intel.js`. real APIs, no key:
FIRST EPSS + CISA KEV catalog JSON. network down = reports
unchanged + note. no made-up numbers. try it:

```bash
node examples/threat-intel.js CVE-2021-44228
```

core stays pure, no network in scoring. EPSS/KEV fields
just ride along on reports, no extra tool for them.

## duplicate part

tokenize title/summary/component. camelCase split. package name split. stopwords dropped. chinese use `Intl.Segmenter` + character bigrams. then token Jaccard.

second signal: concept map. chinese and english keywords -> same concept. 联系人/contacts. 静默安装/silent install. 中间人/MITM. so zh report and en report, almost zero shared tokens, still match.

same component +0.15. same class +0.05. data-type conflict (contacts vs SMS provider) caps score below `duplicate`. don't want false merge.

verdicts: `duplicate` ≥ 0.60. `likely-duplicate` ≥ 0.40. `possible-duplicate` ≥ 0.25. every verdict shows shared terms/concepts. not black box.

in the demo the contacts bug arrives in chinese, then again in english.
token Jaccard is 0.128, basically nothing. concept match carries it to
0.8, duplicate. that's the whole point of the second signal.

measured on 40 pairs. i labelled them. 20 duplicate, 20 distinct. en–en, zh–zh, zh–en. hard negatives inside. [docs/dedupe-eval.md](docs/dedupe-eval.md). reproduce: `npm run eval:dedupe`

| threshold | TP | FP | FN | TN | precision | recall |
|---|---|---|---|---|---|---|
| ≥ 0.40 (flag for review) | 20 | 5 | 0 | 15 | 0.800 | 1.000 |
| ≥ 0.60 (`duplicate`) | 20 | 0 | 0 | 20 | 1.000 | 1.000 |

8 cross-language duplicate pairs. all judged `duplicate`. before concept map they were 0.00–0.29. `distinct`. lol.

but honest: set is synthetic. i authored it. regression benchmark. not held-out proof.

## bulk filing, dry run first

before 30 reports become 30 Jira tickets, preview it.
`jira-bulk-preview` on a 4-report batch (one good, its
duplicate, one with a live-looking bearer token in the
summary, one already filed): would create 1, held 3,
each held one says why. the secret itself never shows
up in the preview. creates nothing.

## try locally

no Atlassian account need. Node.js ≥ 20.

```bash
npm test            # 276 unit tests. CVSS vectors, handlers, MCP smoke, dedupe eval, CLI, fuzz
npm run demo        # 5 example reports, messy on purpose. score, dup check, queue, jira draft head, week-later compare, sarif import + export
npm run mcp:local   # stdio MCP server. point MCP client at it
npm run eval:dedupe # precision/recall on 40 labelled pairs
```

name thing: Forge/Rovo tools use hyphens. `score-vuln`. that's Forge action-key style. local MCP use underscores. `score_vuln`. normal MCP convention. same 28 tools. same functions. spelling different only.

## command line, for humans

MCP is for agents. this one is for you. reports.json in, queue out.

```bash
node src/cli.js batch --example --format md   # bundled demo reports, try it first
node src/cli.js batch reports.json --as-of 2026-12-23 --format md
node src/cli.js batch inbox.jsonl --format csv > queue.csv
cat reports.json | node src/cli.js batch -
node src/cli.js score one-report.json
node src/cli.js batch this-week.json --compare last-week.json --format md
node src/cli.js batch results.sarif --format md
node src/cli.js batch this-week.sarif --compare last-week.sarif --format md
node src/cli.js batch reports.json --format sarif > results.sarif
node src/cli.js batch jira-export.csv --format md
node src/cli.js batch reports.json --format jira-csv --project-key SEC > import.csv
node src/cli.js batch reports.json --owners owners.json --format md
node src/cli.js batch reports.json --capacity 13 --as-of 2026-12-23 --format md
node src/cli.js batch reports.json --format report --as-of 2026-12-23 > weekly.md
node src/cli.js batch reports.json --exceptions exceptions.json --as-of 2026-12-23 --format md
node src/cli.js trend snapshots.json --format md
node src/cli.js batch reports.json --quality --format md
node src/cli.js batch reports.json --sla-forecast --as-of 2026-12-23 --horizon-days 30 --format md
node src/cli.js batch reports.json --component-risk --as-of 2026-12-23 --format md
node src/cli.js batch reports.json --exposure --as-of 2026-12-23 --format md
node src/cli.js batch reports.json --notify --owners owners.json --as-of 2026-12-23 --format md
node src/cli.js batch reports.json --jira-diff existing.json --owners owners.json --format md
node src/cli.js batch reports.json --merge-plan --format md
node src/cli.js batch reports.json --redaction-check --format md
node src/cli.js batch reports.json --siblings --format md
```

json for scripts. md paste into weekly report. csv into spreadsheet.
JSONL works too. one report per line, scanner-export style.
one bad line? only that line fails, error says which line, rest still queue.
one bad report in the batch? queue still prints, exit code 1, script notices.
non-report junk in the array counts as dropped, same exit code, md says how many.
`--as-of` is the date you judge SLA against. core never reads the clock
itself. same input, same output, tomorrow too.

`--compare` is the weekly-report one. this batch vs an earlier batch.
added, gone, and the ones that moved: score delta, severity, SLA status,
duplicate cluster size. matching happens after duplicate clustering,
so a bug filed three times last week and once now is not "two fixed",
net change counts unique bugs only. same `id`/`jiraKey` on both sides
matches even if someone rewrote the title. no id? similarity decides,
`--threshold` moves the line (default 0.4).
`--as-of-before` / `--as-of-after` judge each side at its own date,
so a bug quietly ageing from due-soon to overdue shows up as changed
even when its score never moved.
gone means not in the newer batch. not proof anyone fixed it. bro.

scanner output is SARIF, not my report shape. fine. `batch` eats
SARIF 2.1.0 directly, CodeQL/semgrep/apkhawk, whatever. results
become reports, queue comes out, file:line and rule id on each
row. suppressed (human already pressed it), absent (not seen this
run) and pass results get skipped, counted in the header, not
silently swallowed. `--include-suppressed` digs the pressed ones
back up. impact comes from `security-severity` if the scanner
gave one, else level (error=high, warning=medium, note=low).
exploitability/exported are not in SARIF. i don't invent them.
they stay unset, completeness flags the defaults, score is
honest about what it doesn't know. fingerprint becomes report
`id`, so `--compare` last week's scan vs this week's still
recognises the same bug after the line moved. over 100 results?
keeps the 100 most severe, says how many it dropped.

other direction too. `--format sarif` (or the `export-sarif`
tool): triaged queue out as a SARIF 2.1.0 log, paste it into
GitHub code scanning or whatever eats SARIF. human reports
have no scanner rule, so rule comes from the top CWE candidate
(component class if none matched; scanner-tagged CWE wins when
you re-export an imported log, map-cwe's guess stays in
properties, apart). `security-severity` is the CVSS 3.1 score,
level is severity (Critical/High=error, Medium=warning,
Low=note), score/SLA/completeness ride in properties.
duplicates collapse to the representative, members listed on
it, `--keep-duplicates` / `uniqueOnly: false` exports every
report. fingerprint is your report `id` if you gave one, else
a hash of rule+component+title+file — line number not in the
hash, so the alert survives the line moving; rewrite the title
with no id and it is a new alert, that's the deal. no file on
the report? component goes in as logical location, path is
never invented. failed reports don't get exported, they're
counted in the log properties and on stderr, exit 1.

spreadsheet people: `batch` eats CSV directly. Jira issue
export, HackerOne/Bugcrowd export, your own sheet, whatever.
headers get mapped by alias (`Summary` = title when
`Description` is there, `severity_rating`, `Issue key`,
`Created`, `23/Dec/26` dates, that kind), delimiter sniffed
(comma/semicolon/tab, european Excel exports semicolons).
closed/resolved/duplicate rows skip and count,
`--include-closed` digs them back. columns i don't recognise
get listed as ignored, not guessed into some field. ragged
row (unquoted comma in a cell, classic) fails alone with its
row number, rest of the queue still comes out. impact comes
from the impact column, else severity/risk, else Jira
priority, else the CVSS score band. priority is not really
impact, i know, but in a Jira export it's the only severity-ish
column there is, and the mapping says where it came from.
over 100 rows keeps the 100 highest scored, says how many
dropped. `--compare` takes CSV on either side too, issue key
matches even after a retitle.

other direction: `--format jira-csv` (or `export-jira-csv`
tool). queue out as Jira CSV importer rows, one issue per
row, labels semicolon-separated, `--project-key SEC` adds the
Project Key column. duplicates collapse, collapsed count in
the description. title starting with `=cmd|...` gets
neutralised, spreadsheet formula injection is a real thing
and report titles are attacker-written. this only makes the
file. bulk create happens when you import it in Jira, your
call, not mine.

## Claude / Cursor, local MCP

clone first. point client at stdio server. no Atlassian account. no API key. all local. Node.js ≥ 20.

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

Claude Desktop: paste into `claude_desktop_config.json`. Settings → Developer → Edit Config. restart. node not found? GUI app don't inherit shell PATH sometimes. run `which node`. windows `where node`. use absolute path as `command`. like `"/opt/homebrew/bin/node"`.

Cursor: `.cursor/mcp.json` in project. or `~/.cursor/mcp.json` global.

Claude Code: `claude mcp add vulntriage -- node /absolute/path/to/vulntriage-mcp/src/mcp-local.js`

local server cannot create Jira issue. draft only. always. `create: true` not even in local schema. ignored. create need Forge/Rovo version. there `create=true` + project key, files via `api.asUser()`. project has no Bug type, or priority not on the create screen? it retries once as Task, no priority, and says `fallback: "task-no-priority"` in the result. can also pass `issuetype` directly.

then ask it: *"Score this report: exported ContactsProvider, no permission guard, high impact, functional exploit"*

or give batch. ask ranked queue.

## deploy to Atlassian

need free Atlassian Cloud developer site. Jira. Rovo enabled. Forge CLI ≥ 13.3.0.

```bash
npm install -g @forge/cli@latest
forge login
forge register          # assigns real app.id into manifest.yml
forge deploy -e production
forge install --site <your-site>.atlassian.net --product Jira -e production
# installation link: developer console → app → Distribution →
# Distribution controls → Edit → Sharing → select Jira → copy link
```

then Jira: Ask Rovo → Create agent → Add tools → Connected apps → VulnTriage MCP.

ask same thing: *"Score this report: exported ContactsProvider, no permission guard, high impact, functional exploit."*

version: `package.json` is 3.25.0 now, local build with 28 tools (latest: `jira-bulk-preview`) + CLI. deployed Forge version is still 3.2.1, 7-tool build, until next `forge deploy`. Forge assigns own deployment version every `forge deploy`. console may show newer number after redeploy, until package.json bump. `manifest.yml` tool surface is source of truth.

## limits, say it straight

dedupe numbers: 40 pairs, i labelled. regression check. not proof for your reports.

zh/en matching: concept map i wrote by hand. wording i didn't think of? slip through.

bounty band: rough guess. help prioritise only. not real payout table. don't quote to researcher bro.

local MCP: draft only. create need Forge.

Forge manifest inputs trimmed on purpose. more than 10 inputs, action rejected. Rovo Studio silently hides tools if inputs have no descriptions. learned hard way. commit history has it.

## code layout

```
manifest.yml        rovo:mcp module + 28 actions, write-only jira-work scope
src/index.js        Forge entry. wires real Jira create into handlers
src/handlers.js     handler logic. JSON-string fallbacks, draft-vs-create gate
src/lib/triage.js   pure core. scoring/CVSS/duplicate/remediation. no I/O
src/mcp-local.js    stdio MCP server. same tools, local
src/cli.js          command line for humans. batch in, queue out
demo/               example inbox reports + demo runner
examples/           one-command pipeline: inbox.csv -> owners -> sprint -> weekly
eval/               labelled dedupe pairs (40) + precision/recall runner
test/               node:test tests. core + handlers + manifest consistency
```

safety: scoring tools read-only. `actionType: GET`. only write path need explicit `create=true`. runs `api.asUser()`. so cannot file issue user couldn't file themselves. local MCP says same thing in `tools/list` annotations: 26 tools `readOnlyHint: true`, `generate_jira_issue` not read-only, because Forge version really files. Forge manifest has no annotations field, so nothing fake in there.

privacy: no personal data collected, stored, sent. [PRIVACY.md](PRIVACY.md). terms: [TERMS.md](TERMS.md). MIT: [LICENSE](LICENSE).

## other stuff i made

[metaxray](https://github.com/nocoe-ohayo/metaxray) image metadata check/scrub in browser, nothing uploaded. [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) chinese android SDK fingerprints, 63 so far. [apkhawk](https://github.com/nocoe-ohayo/apkhawk) APK scanner CLI, 57 rules, SARIF. [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) 19 agent skills for auditing APKs. vulntriage-mcp is this one.

