# Duplicate-detection eval

`find-duplicates` scores report pairs with two deterministic signals —
token Jaccard over title/summary/component, and a bilingual (Chinese/
English) concept Jaccard from a fixed keyword map — plus same-component
(+0.15) and same-class (+0.05) bonuses. Verdicts: `duplicate` ≥ 0.60,
`likely-duplicate` ≥ 0.40, `possible-duplicate` ≥ 0.25, else `distinct`.

This page publishes measured precision/recall on a labelled pair set so
the thresholds above are numbers, not vibes.

## Dataset

[`eval/dedupe-pairs.json`](../eval/dedupe-pairs.json) — 40 hand-labelled
pairs of synthetic reports (written for this repo, no real submissions),
20 `duplicate` (same underlying bug, reworded) / 20 `distinct`
(different bugs):

| Pair language | Duplicate | Distinct | Total |
|---|---|---|---|
| English–English | 7 | 8 | 15 |
| Chinese–Chinese | 5 | 5 | 10 |
| Chinese–English (cross-language) | 8 | 7 | 15 |

The distinct side is deliberately hard: 13 of 20 are hard negatives that
share a component or bug family with their pair (same provider,
permission leak vs SQL injection; same exported-provider pattern,
contacts vs SMS; WebView bridge vs WebView XSS; zip slip vs symlink in
backup restore; …). A queue of unrelated reports would score higher and
mean less.

Reproduce with:

```bash
npm run eval:dedupe
```

## Results

Two operating points: ≥ 0.40 is the flag-for-human-review threshold
(`likely-duplicate` and up; what `triage-batch` uses), ≥ 0.60 is the
auto-verdict `duplicate`.

| Threshold | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| ≥ 0.40 (flag for review) | 20 | 5 | 0 | 15 | **0.800** | **1.000** |
| ≥ 0.60 (`duplicate` verdict) | 20 | 0 | 0 | 20 | **1.000** | **1.000** |

Per language, at ≥ 0.40 / ≥ 0.60 precision–recall: en–en 0.778/1.000
and 1.000/1.000; zh–zh 0.833/1.000 and 1.000/1.000; zh–en 0.800/1.000
and 1.000/1.000. All 8 cross-language duplicate pairs are judged
`duplicate` (similarity 0.74–1.00).

The 5 false positives at ≥ 0.40 are exactly the hardest negatives —
X01/X15 (same ContactsProvider, permission leak vs SQL injection,
0.586), X02/X09/X14 (contacts vs SMS provider, capped at 0.590 by the
data-type-conflict rule). All five stop at `likely-duplicate`, i.e. they
cost a human a glance in the review queue; none is auto-judged
`duplicate`. That is the intended trade at the 0.40 flagging threshold:
recall first, precision recovered at the 0.60 verdict.

### Before the bilingual concept map

Same dataset, previous token-only similarity: ≥ 0.40 precision 0.769 /
recall 0.500 (TP 10, FP 3, FN 10, TN 17); ≥ 0.60 precision 0.500 /
recall 0.100. Cross-language duplicate pairs scored 0.00–0.29
(`distinct`/`possible-duplicate`) because Chinese and English reports
share almost no tokens beyond the component name — the same bug filed
in Chinese and English was never flagged. The concept map (Chinese and
English keywords → one canonical concept, e.g. 联系人/contacts,
静默安装/silent install, 中间人/MITM) is what closed that gap; no
embeddings or translation model involved, and every verdict lists the
shared concepts behind it.

## Honest limitations

- **This is an authored regression set, not a held-out benchmark.** The
  pairs and the concept vocabulary were written in this repo, so the
  1.000/1.000 at ≥ 0.60 says "the implementation handles the cases it
  was designed for", not "expect perfection on real submissions".
  Treat ≥ 0.40 precision 0.800 / recall 1.000 on a hard-negative-heavy
  set as the more meaningful operating number, and expect both to drop
  on messier real reports.
- **Vocabulary coverage bounds recall.** A bug described without any
  mapped keyword (colloquial phrasing, a component class the table
  doesn't know) falls back to token similarity, which cross-language
  means near zero. The map covers common Android surfaces (provider,
  deeplink/WebView, installer/OTA, Bluetooth, keystore/biometric,
  archive/path, log/token, …); extending it is adding rows to
  `CONCEPTS` in `src/lib/triage.js`.
- **Template-identical distinct bugs stay flagged.** Contacts vs SMS
  provider differ by one word; the data-type-conflict cap keeps them
  out of `duplicate`, but they still land in the review queue at 0.59.
- The test suite pins these confusion counts
  (`test/dedupe-eval.test.js`), so if a future change moves the
  numbers, the test fails until this page and the README are updated
  with the new real ones.
