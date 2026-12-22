# changelog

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
