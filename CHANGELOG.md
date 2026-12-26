# changelog

## 3.25.0

- 28th tool `jira-bulk-preview`: dry run before bulk
  filing. would-create tickets (summary/priority/labels)
  vs held with reasons: duplicate cluster members,
  secret-looking reports, exact already-in-Jira id/title
  matches, quality below `minQuality`. creates nothing
- local MCP: every tool now declares `outputSchema` +
  `title`, and `tools/call` returns `structuredContent`
  next to the text, same object
- cli: `batch reports.json --bulk-preview
  [--existing existing.json] [--project-key SEC]
  [--min-quality N]`
- 276 tests

## 3.24.0

- EPSS/KEV threat intel, optional report fields:
  `cveId`, `epssScore`, `epssPercentile`, `inKev`,
  `kevDueDate`, `knownRansomwareUse`. none given =
  output identical to before. EPSS tiered boost,
  max +10. KEV listed floors score at 65 and caps
  SLA at 14 days; known ransomware use +10, floor
  75, SLA 7 days; earlier CISA due date wins.
  dirty values ignored/clamped with a warning,
  never a crash
- `src/lib/threat-intel.js`: fetch + merge helper
  for the real FIRST EPSS API and CISA KEV catalog
  JSON, no key needed. a source being down leaves
  reports unchanged with a note, no invented
  numbers. parsing is pure, tested offline on
  fixtures. `node examples/threat-intel.js
  CVE-2021-44228` runs the whole path live
- local MCP report schema carries the new optional
  fields. still 27 tools, manifest/Forge untouched
- 271 tests

## 3.23.0

- local MCP `tools/list` now carries annotations.
  26 tools read-only/idempotent/not open-world.
  `generate_jira_issue` not read-only: Forge version
  with `create=true` really files, local draft or not
  it should not get auto-approved as harmless.
  Forge manifest has no annotations field, left alone
- tests: all 27 tools now called through local MCP
  `tools/call`, not just the core functions. a few
  had never come in that door before
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 258 tests

## 3.22.0

- 27th tool `sibling-patterns`: dedupe finds the same
  bug filed twice, this finds different bugs with the
  same root-cause shape. unique reports (duplicates
  collapsed first) grouped by component class + top CWE
  candidate, shared concepts named, severity mix,
  distinct components, audit hint for checking the
  sibling components before the next report lands.
  `minGroupSize` default 2. no CWE candidate means
  counted and left out, not forced into a group.
  groups are leads, not proof the siblings are
  vulnerable
- cli: `batch reports.json --siblings [--min-group N]
  [--as-of YYYY-MM-DD]` (json/md)
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 256 tests

## 3.21.0

- 26th tool `redaction-check`: reports go to vendors,
  weeklies, csv exports. scan title/summary/component
  first for private keys, AWS keys, JWTs, bearer tokens,
  URL credentials, named secrets, emails, long hex
  strings, IP addresses. matched values masked, never
  echoed (the checker leaking the secret would be funny,
  once), title hits replaced before echo, verdict per
  report do-not-share / review / shareable, worst first.
  already-redacted text and version numbers stay clean.
  reports that fail scoring still get scanned. pattern
  scan only, no findings is not proof of clean
- cli: `batch reports.json --redaction-check` (json/md)
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 249 tests

## 3.20.0

- 25th tool `duplicate-merge-plan`: dedupe says these
  are the same bug, then what. per cluster: keep the
  highest-scored report, fill fields it is missing from
  cluster mates (source index named), earliest
  reportedAt and widest affectedVersions win, conflicting
  fields listed for a human instead of silently picking
  one (title rewording is not a conflict), merged report
  rescored with the delta shown, close-as-duplicate
  drafts. plan only, closes nothing
- cli: `batch reports.json --merge-plan [--as-of
  YYYY-MM-DD]` (json/md)
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 242 tests

## 3.19.0

- 24th tool `jira-update-diff`: next batch comes in,
  scores moved, priorities are stale. diff the unique
  queue against a snapshot of existing Jira issues:
  create / update (priority, labels add+remove,
  assignee with an owners map, reopen when closed but
  still reported) / unchanged / not-in-batch, plus
  possible duplicate issues already in Jira. matching
  is exact id/jiraKey or exact title/summary, never
  fuzzy. diff only, applies nothing, not-in-batch is
  not proof of a fix
- cli: `batch reports.json --jira-diff existing.json
  [--owners owners.json]` (json/md)
- `docs/launch.md`: launch post drafts + pre-post
  checklist. drafts only, nothing posted
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 235 tests

## 3.18.0

- 23rd tool `notification-payloads`: queue is ranked and
  routed, now people have to hear about it. payloads
  grouped by owner (owners map, route-owners rules; no
  owners = one unassigned payload), Slack Block Kit or
  generic plain text, High+ by default with the filtered
  ones counted, per-owner cap with the rest counted.
  report titles are escaped for Slack mrkdwn, so a title
  cannot ping the channel. generates only, sends nothing
- cli: `batch reports.json --notify [--owners owners.json]
  [--channel slack|generic] [--min-severity High]
  [--max-per-owner 5]` (json/md)
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 229 tests

## 3.17.0

- `examples/` end to end, one command: `npm run example`.
  fake inbox csv in (zh/en duplicate, one Duplicate row,
  fields not all filled), then import -> score/dedupe ->
  route owners -> sprint plan -> weekly markdown report,
  real output in the README. date pinned in the script,
  core still never reads the clock
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 222 tests

## 3.16.0

- 22nd tool `exposure-summary`: the score folds reachability
  into one number, this unfolds it back. unique reports
  counted by stated fields: exported without a guard, no
  user interaction, privilege escalation, persistent, and
  the open-door combo (unguarded + no interaction +
  privesc). a field nobody wrote is unknown, never false
  or safe; exported with the guard unstated counts apart
  from unguarded. per-field true/false/unknown, combos
  with indices, class rollup, riskiest ten by exposure
  points (unguarded 3, guard unstated 1, no interaction 2,
  privesc 2, persistent 1, all stated in the note)
- cli: `batch reports.json --exposure [--as-of YYYY-MM-DD]`
  (json/md)
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 219 tests

## 3.15.0

- 21st tool `component-risk`: the queue ranks reports, this
  ranks where they live. unique reports grouped by the
  component string exactly as written (two spellings, two
  rows, no silent merging), severity mix, max/average
  score, top report, oldest reportedAt, overdue/due-soon
  when `asOf` is given and null (not zero) when it is not.
  no-component reports get their own row instead of being
  spread over real ones, class rollup included, `topN`
  default 10. ranked by max score, then overdue, count, avg
- cli: `batch reports.json --component-risk [--as-of
  YYYY-MM-DD] [--top N]` (json/md)
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 211 tests

## 3.14.0

- 20th tool `sla-forecast`: the queue says what is overdue
  now, this says what breaches next. batch + `asOf` in,
  unique reports bucketed overdue / due within 7d / due
  within `horizonDays` (default 30) / beyond / unknown,
  breaching severity mix, next due date, and how many
  would be overdue at the horizon if nothing gets fixed.
  no `reportedAt` lands in unknown, never counted as safe.
  duplicates collapsed, `asOf` required, no clock reading
- cli: `batch reports.json --sla-forecast --as-of
  YYYY-MM-DD [--horizon-days N]` (json/md)
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 203 tests

## 3.13.0

- 19th tool `triage-quality`: half of triage is chasing
  missing fields, so grade the report as written. 0-100
  from specific title, summary depth, repro/evidence
  signal, named component, valid impact/exploitability,
  the four reachability fields (flags count), reportedAt,
  affected versions. invalid values (impact "critcal",
  exported "yes") get named instead of crashing the batch.
  worst first, missing-field tally, and below the ready
  line (`minReadyScore`, default 70) a bounce-back message
  asking for exactly what is missing, copy-paste ready.
  completeness only, not whether the bug is real; a short
  report can still be Critical, never auto-close on it
- cli: `batch reports.json --quality [--format md]`
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 195 tests

## 3.12.0

- 18th tool `trend-report`: compare was two batches, this
  is the whole month. 2-12 dated snapshots in (each with
  its own `asOf`, oldest first), per-snapshot unique count /
  severity / SLA / ageing buckets (0-7/8-30/31-90/91-180/
  181+ days from reportedAt, unknown stays unknown),
  added/gone/changed per step and first-to-last reusing
  compare matching, oldest reports in the latest snapshot
  named, stale-over-90 and Critical/High-over-30 counted.
  direction (improving/worsening/mixed/flat) is four named
  signals voting, not a forecast. duplicates clustered
  before counting, gone still is not proof of a fix
- cli: `vulntriage trend snapshots.json [--format md]`
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 187 tests

## 3.11.0

- 17th tool `exception-register`: the signed-off pile.
  batch + risk-acceptance register in, expiry check out:
  which unique reports a live acceptance covers, what
  expires within `warnDays` (default 30), what already
  expired and is back in the queue (resurfaced, the easy
  ones to lose). reminders name the approver. matching is
  reportId/jiraKey/issueKey or exact title, never fuzzy;
  entries without approver/reason/expiry are invalid, not
  silently accepted. `asOf` required, core still never
  reads the clock. it approves nothing, just bookkeeping
- cli: `--exceptions exceptions.json --as-of YYYY-MM-DD`
  (json/md)
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 179 tests

## 3.10.0

- 14th-16th tools, the stuff after the queue: `route-owners`
  assigns each unique report by component class (pool owners
  split by current load, `default` catches the rest, typo'd
  class keys warn instead of silently never matching),
  `plan-fix-sprint` picks what fits a capacity in effort
  points (overdue first, then score; an item that doesn't fit
  defers and smaller ones behind it fill the gap; deferred
  overdue/due-soon flagged SLA at risk), `export-report`
  writes the markdown weekly report (severity/SLA summary,
  unique queue top 20, duplicate clusters, missing-field
  tally, no invented date)
- cli: `--owners owners.json`, `--capacity N`,
  `--format report`
- classify: `InstallService` now lands in installer-ota
  (install keyword), it used to fall through to plain service
  and get generic remediation
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 171 tests

## 3.9.0

- 12th + 13th tools, CSV both ways. triage people live in
  spreadsheets: `import-csv` eats a Jira issue export /
  HackerOne / Bugcrowd export / your own sheet and returns
  the ranked queue, `export-jira-csv` turns a batch into
  Jira CSV importer rows for bulk create instead of filing
  issues one by one
- import: RFC4180-ish parser (quoted commas/newlines, BOM,
  CRLF), delimiter sniffed comma/semicolon/tab, header
  aliases mapped (Jira Summary=title when Description is
  present, severity_rating, Issue key, Created incl.
  23/Dec/26 dates), closed/resolved/duplicate rows skipped
  and counted (`includeClosed` digs them back), unmapped
  columns listed in ignoredColumns not guessed, ragged rows
  fail alone with their spreadsheet row number, impact from
  impact > severity/risk > Jira priority > CVSS band, over
  100 rows keeps the highest scored. ambiguous dates
  (03/04/2026) left unset with a warning, never guessed
- export: Summary/Description/Issue Type/Priority/Labels/
  Component/s columns, labels semicolon-separated, optional
  Project Key column, duplicates collapse to the
  representative (count noted in the description),
  formula-injection cells (=cmd|...) neutralised. file
  only — importing it in Jira stays an explicit human step
- cli: `batch jira-export.csv`, CSV sniffed on stdin too,
  `--compare` takes CSV on either side (issue key matches
  after a retitle), `--format jira-csv --project-key SEC`,
  `--include-closed`. queue index is the spreadsheet row
- deployed Forge is still 3.2.1 (7 tools), this is local
  until the next `forge deploy`
- 162 tests

## 3.8.0

- 11th tool `export-sarif`: batch in, SARIF 2.1.0 log out, for
  GitHub code scanning / any SARIF consumer. import was only
  half the trip — human reports triaged here had no way back
  into a scanner panel
- rule per scanner-tagged CWE when re-exporting an imported
  log (map-cwe's guess stays in properties, apart), else top
  CWE candidate, else component class. `security-severity` is
  the CVSS 3.1 score so import-back impact lands in the same
  band, level from severity, score/SLA/completeness in result
  properties where SARIF has no field for them
- duplicates collapse to the representative by default,
  members listed on it (`uniqueOnly: false` / CLI
  `--keep-duplicates` exports all). fingerprint is the report
  id when given, else a deterministic hash of
  rule+component+title+file — line excluded, so alerts survive
  line moves; no id + retitle = new alert, said out loud.
  locations only where the report had a file/component,
  never an invented path. failed reports counted in the log
  properties, not exported
- cli: `batch reports.json --format sarif > results.sarif`,
  pure log on stdout, counts on stderr, exit 1 on failures.
  SARIF in -> SARIF out keeps file:line and the original
  result index. demo ends with export + roundtrip import
- deployed Forge is still 3.2.1 (7 tools), this is local until
  the next `forge deploy`
- 141 tests

## 3.7.0

- 10th tool `import-sarif`: SARIF 2.1.0 log in (CodeQL / semgrep /
  apkhawk), ranked queue out. results become reports, rule id +
  file:line + scanner-tagged CWE ride along in `source`, kept
  apart from map-cwe's guessed candidates
- suppressed / absent / pass / malformed results skipped and
  counted, not silently swallowed. `--include-suppressed` /
  `includeSuppressed` digs the pressed ones back up
- impact from `security-severity` when the scanner gave one,
  else SARIF level. exploitability/exported are not in SARIF,
  left unset so completeness flags the defaults instead of
  inventing fields. fingerprint becomes report id, invocation
  time becomes reportedAt, java/kotlin paths become component
  names. over 100 results keeps the 100 most severe, says so
- cli: `batch results.sarif` (md/csv carry location, csv gains
  ruleId/location/sarifCwe), `--compare` takes SARIF on either
  side so scan-vs-scan diffs match by fingerprint. demo grows
  a sarif import at the end
- deployed Forge is still 3.2.1 (7 tools), this is local until
  the next `forge deploy`
- 130 tests

## 3.6.0

- 9th tool `compare-batches`: two batches in, trend out.
  added / gone / score+severity+SLA changes, matched after
  duplicate clustering, so a bug filed 3x last week and 1x
  now is not "two fixed" — net change counts unique bugs.
  same id/key/jiraKey matches even if the title was rewritten,
  identical content matches even when similarity is capped,
  otherwise similarity with a threshold (default 0.4)
- cli: `batch this-week.json --compare last-week.json`,
  json/md/csv, JSONL on both sides with line-number indexes.
  `--as-of-before`/`--as-of-after` judge each side at its own
  date, so SLA ageing (due-soon -> overdue) shows as changed
  even when the score never moved. gone = not in the newer
  batch, not proof of a fix, and it says so
- fixed uniqueCount inflating when a duplicate cluster was
  all failed reports
- demo grows a one-week-later compare at the end
- 114 tests

## 3.5.0

- cli eats JSONL now: one report per line, scanner-export style.
  a bad line fails alone with its line number, good lines still
  queue, indexes point at original lines (dup clusters too)
- `batch --example`: bundled demo reports, zero setup first run
- dropped non-report entries now exit 1 like failed ones, and
  md/csv say how many instead of silently swallowing them
- error hints: wrong path suggests --example, single report fed
  to batch points at `score`, garbage lists accepted shapes
- 101 tests

## 3.4.0

- cli for humans: `batch` / `score`, json/md/csv out, stdin ok,
  exit 1 when a report in the batch fails to score
- SLA status: pass `asOf`, get overdue / due-soon / on-track +
  batch slaSummary. core still never reads the clock
- completeness on every score: which key fields were given,
  which ate defaults
- invalid calendar dates (2026-02-31) rejected instead of rolling over
- fuzz round: 400 garbage payloads through every handler, none throw
- 95 tests

## 3.3.0

- 8th tool `map-cwe`: CWE candidates + MASVS, rationale + confidence
- duplicate clusters (union-find) + uniqueCount
- SLA due date from `reportedAt`

## 3.2.1

- jira create falls back to Task without priority when the project
  has no Bug type / priority field. verified on a real site
- manifest inputs all described, max 10 per action, so Rovo
  actually shows the tools
