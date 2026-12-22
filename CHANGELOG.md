# changelog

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
