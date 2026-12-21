// Duplicate-detection eval: runs reportSimilarity over the hand-labelled
// pairs in dedupe-pairs.json and prints precision/recall at the two
// operating points that matter in practice:
//   >= 0.40  flagged for human review (likely-duplicate and up,
//            the threshold triage-batch uses)
//   >= 0.60  auto-verdict "duplicate"
// Numbers published in README/docs come from this script; the test suite
// pins the confusion counts so the docs can't silently go stale.
import { readFileSync } from "node:fs";
import { reportSimilarity } from "../src/lib/triage.js";

const { pairs } = JSON.parse(readFileSync(new URL("./dedupe-pairs.json", import.meta.url), "utf8"));

const scored = pairs.map(p => ({ ...p, ...reportSimilarity(p.a, p.b) }));

function metrics(rows, threshold) {
  let tp = 0, fp = 0, fn = 0, tn = 0;
  for (const r of rows) {
    const pred = r.similarity >= threshold, gold = r.label === "duplicate";
    if (pred && gold) tp++; else if (pred) fp++;
    else if (gold) fn++; else tn++;
  }
  return { tp, fp, fn, tn,
    precision: tp + fp ? tp / (tp + fp) : 0,
    recall: tp + fn ? tp / (tp + fn) : 0 };
}

const fmt = m => `TP ${m.tp}  FP ${m.fp}  FN ${m.fn}  TN ${m.tn}  ` +
  `precision ${m.precision.toFixed(3)}  recall ${m.recall.toFixed(3)}`;

console.log(`dedupe eval: ${pairs.length} pairs ` +
  `(${pairs.filter(p => p.label === "duplicate").length} duplicate / ` +
  `${pairs.filter(p => p.label === "distinct").length} distinct)`);
for (const t of [0.4, 0.6])
  console.log(`threshold >= ${t.toFixed(2)}: ${fmt(metrics(scored, t))}`);
for (const lang of ["en-en", "zh-zh", "zh-en"]) {
  const rows = scored.filter(r => r.lang === lang);
  console.log(`  ${lang} (${rows.length} pairs) @0.40: ${fmt(metrics(rows, 0.4))}`);
  console.log(`  ${lang} (${rows.length} pairs) @0.60: ${fmt(metrics(rows, 0.6))}`);
}
const crossDup = scored.filter(r => r.lang === "zh-en" && r.label === "duplicate");
console.log(`cross-language duplicates judged "duplicate" (>=0.60): ` +
  `${crossDup.filter(r => r.similarity >= 0.6).length}/${crossDup.length}`);
for (const r of scored) {
  const err40 = (r.label === "duplicate") !== (r.similarity >= 0.4);
  const err60 = (r.label === "duplicate") !== (r.similarity >= 0.6);
  console.log(`${r.id} ${r.label.padEnd(9)} ${r.lang} ${r.similarity.toFixed(3)} ${r.verdict}` +
    `${err40 ? "  [err@0.40]" : ""}${err60 ? "  [err@0.60]" : ""}  ${r.note}`);
}
