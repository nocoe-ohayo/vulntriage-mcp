// EPSS + KEV 抓取/合并。核心 triage.js 不碰网络，情报从这儿喂进去。
// 两个源都是公开的，不用 key：
//   EPSS: FIRST 的 api.first.org，30 天被利用概率 + 百分位
//   KEV:  CISA known exploited vulnerabilities 清单 JSON
// 抓不到就原样返回 + note，绝不编数字。解析函数是纯的，
// test 里拿 fixture 喂，不用联网也能测。

export const EPSS_API = "https://api.first.org/data/v1/epss";
export const KEV_CATALOG =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
export const normalizeCveId = (raw) => {
  const id = String(raw ?? "").trim().toUpperCase();
  return CVE_RE.test(id) ? id : null;
};

const num01 = (raw) => {
  const n = typeof raw === "number" || typeof raw === "string" ? Number(raw) : NaN;
  return Number.isFinite(n) && n >= 0 && n <= 1 ? n : undefined;
};

// FIRST 返回 { data: [{ cve, epss: "0.97", percentile: "0.99", date }] }
// 数字是字符串，别直接塞进 report。
export function parseEpssResponse(json) {
  const out = new Map();
  for (const row of Array.isArray(json?.data) ? json.data : []) {
    const id = normalizeCveId(row?.cve);
    const epssScore = num01(row?.epss);
    if (!id || epssScore === undefined) continue;
    const epssPercentile = num01(row?.percentile);
    out.set(id, { epssScore,
      ...(epssPercentile !== undefined ? { epssPercentile } : {}),
      ...(row?.date ? { epssDate: String(row.date) } : {}) });
  }
  return out;
}

// CISA 返回 { vulnerabilities: [{ cveID, dueDate,
//   knownRansomwareCampaignUse: "Known" | "Unknown", ... }] }
export function parseKevCatalog(json) {
  const out = new Map();
  for (const row of Array.isArray(json?.vulnerabilities) ? json.vulnerabilities : []) {
    const id = normalizeCveId(row?.cveID);
    if (!id) continue;
    out.set(id, { inKev: true,
      ...(row?.dueDate ? { kevDueDate: String(row.dueDate) } : {}),
      knownRansomwareUse:
        String(row?.knownRansomwareCampaignUse || "").toLowerCase() === "known" });
  }
  return out;
}

// 纯合并：epss/kev 是上面两个 parse 出来的 Map。
// kevFetched=false 时不写 inKev:false —— 没查到和查了不在册是两回事。
// 抓到的值覆盖 report 里旧的情报字段，别的字段一概不动。
export function mergeThreatIntel(reports, { epss = new Map(), kev = new Map(),
    kevFetched = false } = {}) {
  return (Array.isArray(reports) ? reports : []).map((r) => {
    if (!r || typeof r !== "object" || Array.isArray(r)) return r;
    const id = normalizeCveId(r.cveId);
    if (!id) return r;
    const out = { ...r, cveId: id };
    const e = epss.get(id);
    if (e) { out.epssScore = e.epssScore;
      if (e.epssPercentile !== undefined) out.epssPercentile = e.epssPercentile; }
    const k = kev.get(id);
    if (k) { out.inKev = true;
      if (k.kevDueDate) out.kevDueDate = k.kevDueDate;
      out.knownRansomwareUse = k.knownRansomwareUse; }
    else if (kevFetched) out.inKev = false;
    return out;
  });
}

async function getJson(fetchImpl, url) {
  const res = await fetchImpl(url, { headers: { accept: "application/json" } });
  if (!res?.ok) throw new Error(`HTTP ${res?.status ?? "?"}`);
  return res.json();
}

// 给一批 report 补情报。两个源各抓各的，一个挂了另一个照样用，
// 挂的那个在 notes 里说清，report 对应字段保持原样。
export async function fetchThreatIntel(reports, { fetchImpl = fetch } = {}) {
  const list = Array.isArray(reports) ? reports : [];
  const ids = [...new Set(list.map(r => normalizeCveId(r?.cveId)).filter(Boolean))];
  const notes = [];
  if (!ids.length) {
    notes.push("no CVE ids on reports, nothing to look up");
    return { reports: list, notes };
  }
  let epss = new Map(), kev = new Map(), kevFetched = false;
  try {
    // EPSS 接口支持逗号拼多个 cve，一批一次问完
    epss = parseEpssResponse(
      await getJson(fetchImpl, `${EPSS_API}?cve=${ids.join(",")}`));
    notes.push(`EPSS: ${epss.size}/${ids.length} CVE ids returned by FIRST`);
  } catch (err) {
    notes.push(`EPSS lookup failed (${err.message}), reports keep no EPSS fields`);
  }
  try {
    kev = parseKevCatalog(await getJson(fetchImpl, KEV_CATALOG));
    kevFetched = true;
    const hit = ids.filter(id => kev.has(id)).length;
    notes.push(`KEV: ${hit}/${ids.length} CVE ids in the CISA catalog`);
  } catch (err) {
    notes.push(`KEV lookup failed (${err.message}), inKev left unset`);
  }
  return { reports: mergeThreatIntel(list, { epss, kev, kevFetched }), notes };
}
