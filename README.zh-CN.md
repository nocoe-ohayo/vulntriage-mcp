# VulnTriage MCP for Jira

[English](README.md) | 简体中文

[![test](https://github.com/nocoe-ohayo/vulntriage-mcp/actions/workflows/test.yml/badge.svg)](https://github.com/nocoe-ohayo/vulntriage-mcp/actions/workflows/test.yml)

演示视频先看：https://youtu.be/jKtHPykmuuk

行，bug 报告的问题。

早上，有人用中文报。导出的 ContactsProvider。没权限守着。
任何 app 都能读通讯录。

下午，同一个 bug 又来。这次英文。"unguarded exported provider leaks contacts DB"。

然后扫描器报第三次。措辞又不一样。

bro 这是同一个 bug。三个工单。而且人们还在吵严重程度。
还没人写 jira issue。

我做 android 安全。找 bug 还行。分诊是烦人的部分。
所以我给 Codegeist 2026 做了这个。Apps for Software Teams。
也在冲 Atlassian MCP 奖。

28 个 MCP 工具。Rovo agent 在 Jira 里调它们。给报告打分。
查重。算 CVSS。起草 jira issue。

打分是规则。我写的。不是 LLM。同样的报告，同样的分，
每次都一样。而且它告诉你为什么。哪个因素把分推上去，
哪个往下拉。你不同意？行。至少你看得见为什么。

![npm run demo 输出：五份乱糟糟的收件箱报告按到达顺序打分、队列、中英重复匹配、Jira 草稿头](docs/demo.png)

真 Rovo 跑的，真的那次：静默安装报告。导出的 installer
service。第三方 app 装包，用户什么都不用确认。

96/100 分。Critical。CVSS 3.1 是 9.3。CVSS 4.0 是 9.4。
两个都进 Jira Bug。标签也进，`cvss-9.3` 和 `cvss4-9.4`。666

本地 `npm run demo`，收件箱顺序，不排序。有一份报告连
impact 都没填。没事，默认值顶上，它会明说。

一条命令，一个早上。`examples/` 里有一份编的收件箱 csv。
导入、打分、去重、分派、排期、周报。全跑：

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

换成你自己的 csv + owners。同一条流水线。
日期在脚本里写死。核心不读时钟。

## 工具

Forge `rovo:mcp` 模块。28 个工具。

| 工具 | 它干啥 |
|---|---|
| `score-vuln` | 0–100 分。严重程度封顶在 impact 档。SLA 天数。赏金区间（粗的）。逐因素理由。一致性警告。里面带 CVSS 3.1 + 4.0 |
| `classify-component` | 组件 -> 攻击面类别。provider、deeplink/WebView、installer/OTA、TEE、native，那种 |
| `suggest-remediation` | 那个类别的修复步骤。加验证清单 |
| `generate-jira-issue` | Jira Bug 草稿，能直接报。只有 `create=true` + 项目 key 才真创建。明示的 |
| `triage-batch` | 一批报告进。排好序的队列出。疑似重复标出来 |
| `export-cvss` | CVSS 3.1 或 4.0。从分诊字段推导指标，带理由。任何指标可覆盖。或者给它向量，它打分。版本自动认 |
| `find-duplicates` | 查重。token 相似度 + 中英概念相似度。展示共享词/概念。没 embedding |
| `map-cwe` | 按组件类和报告关键词给 CWE 候选 + OWASP MASVS，带理由和置信度。候选不是定论 |
| `compare-batches` | 两批进，趋势出。新增/消失/分数+严重度+SLA 变化，先聚类去重再匹配，重复报告不许假装进展。同 `id`/`jiraKey` 改了标题也认 |
| `import-sarif` | SARIF 2.1.0 log 进（CodeQL/semgrep/apkhawk），排好序的队列出。suppressed/absent/pass 跳过并计数。每条带 rule id、文件:行、扫描器标的 CWE。impact 从 `security-severity` 或 level 来，exploitability SARIF 里没有，留空，completeness 会标出来 |
| `export-sarif` | 一批报告进，SARIF 2.1.0 log 出，喂 GitHub code scanning / 任何吃 SARIF 的。rule 按扫描器标的 CWE（再导出时），没有就首选 CWE 候选，再没有就组件类。CVSS 3.1 当 `security-severity`，score/SLA/CWE 候选进 result properties。重复默认折叠成一条。位置只写报告里真有的文件/组件，不编 |
| `import-csv` | CSV 表格进（Jira issue 导出、HackerOne/Bugcrowd 导出、自己的 spreadsheet），排好序的队列出。表头别名映射（有 `Description` 时 Jira 的 `Summary` 是标题），分隔符嗅探（逗号/分号/tab），closed/resolved/duplicate 行跳过并计数，不认识的列列出来不猜，队列 index 是表格行号 |
| `export-jira-csv` | 一批报告进，Jira CSV importer 的 CSV 出：一行一张单，`Summary`/`Description`/`Issue Type`/`Priority`/`Labels`/`Component/s`，能直接批量建单。重复默认折叠成代表，公式注入的格子先挡住。只生成文件，导入是你在 Jira 里的显式一步 |
| `route-owners` | 一批报告 + owners 映射进，分派结果出。按组件类给负责人（池子按当前负载分），`default` 兜底，重复只分派一次，类名打错进 warnings 不静默吞 |
| `plan-fix-sprint` | 一批报告 + capacity（effort 点数）进，这周修哪些出。逾期的先、再按分数，默认 Critical 5 / High 3 / Medium 2 / Low 1，可覆盖。装不下的先放一边，后面小点的还能塞进剩余容量。排不进去又逾期/临期的标 SLA at risk |
| `export-report` | 一批报告进，markdown triage 周报出，贴 Confluence / Jira 评论。严重度 + SLA 汇总、唯一队列前 20、重复簇、哪些字段老是没人填。不编日期，给 `asOf` 才盖日期 |
| `exception-register` | 一批报告 + 风险接受登记表进，到期对账出。哪些唯一洞被签了字的接受盖着、哪些在 `warnDays`（默认 30）内到期、哪些已经过期回队列了。提醒里点名批准人。按 `reportId`/`jiraKey`/标题全等匹配，绝不模糊。`asOf` 必传，不读时钟。它不批准任何事，只对账 |
| `trend-report` | 2–12 批带日期的快照进，趋势出。每批的唯一数/严重度/SLA/老化桶（0–7/8–30/31–90/91–180/181+ 天）、每步和首尾的 added/gone/changed、最新一批里最老的单点名。方向判定就四个写明的信号投票，不是预测。先聚类去重再计数，每批按自己的 `asOf` 判 |
| `triage-quality` | 一批报告进，报告质量分出。标题具体不具体、摘要够不够、复现/证据信号、组件点名没、impact/exploitability 写对没、可达性字段、日期、版本范围：0–100，最差排前面。低于 ready 线（`minReadyScore`，默认 70）直接生成打回话术，缺啥问啥。只量完整度，不量洞真不真，不许拿它自动关单 |
| `sla-forecast` | 一批报告 + `asOf` 进，到期预报出。已逾期 / 7 天内到期 / `horizonDays`（默认 30）内到期 / horizon 外 / unknown，临期那批的严重度构成、下一个到期日、啥都不修的话 horizon 那天逾期几单。没 `reportedAt` 就是 unknown，绝不当安全。重复折叠 |

| `component-risk` | 一批报告进，组件风险榜出。每个组件身上的唯一洞（组件名原样分组，两种拼法就是两行）、严重度构成、最高/平均分、最狠那单、最老 `reportedAt`，给了 `asOf` 才判逾期/临期（没给是 null 不是 0）。没写组件的单自己一行，带组件类汇总，`topN` 默认 10 |

| `exposure-summary` | 一批报告进，暴露面形状出。按写明的可达性字段数唯一洞：导出没守卫、不用用户交互、能提权、持久化，还有三样全占的 open-door。没写的字段是 unknown，绝不当 false 或安全；导出但守卫没说的单独数。每字段 true/false/unknown、组合带下标、组件类汇总、按 exposure points 排最危险十单 |
| `notification-payloads` | 一批报告（+ owners 映射）进，能直接发的通知 payload 出，按负责人分组。Slack Block Kit 或纯文本。默认只报 High 以上，滤掉的计数。没给 owners 就一条 unassigned。标题先转义，报告标题不许 ping 全频道。只生成，不发送 |
| `jira-update-diff` | 一批报告 + Jira 现有单子快照进，批量更新 diff 出：要建 / 要改（priority、labels、assignee、reopen）/ 没变 / 不在这批里。只认 id 全等或标题全等，绝不模糊，认错单就是改错单。只出 diff，不真改 |
| `duplicate-merge-plan` | 一批报告进，每个重复簇一份合并计划出。留分最高那份。它缺的字段从同簇其它份补，注明来源。字段打架的列出来，人来拍板，标题换说法不算冲突。`reportedAt` 取最早，版本范围取最大。合并完重新打分。带关单话术草稿。只出计划，不真关 |
| `redaction-check` | 一批报告进，密钥/PII 扫描出，发给厂商或贴周报之前先过一遍。私钥、AWS key、JWT、bearer token、URL 里带的密码、写明名字的 secret、邮箱、长 hex、IP。值一律打码，绝不回显原文，标题里命中的也替换。逐份 verdict：do-not-share / review / shareable。已经打过码的文本不误报。只是模式扫描，扫干净不等于真干净 |
| `sibling-patterns` | 一批报告进，同类扎堆的组出。唯一洞（重复先折叠）按组件类 + top CWE 分组。不同的洞，同一个根因形状。共享概念、严重度构成、涉及几个组件、审计兄弟组件的提示。没 CWE 候选的计数明说，不硬凑组。只是线索，不证明兄弟组件真有洞 |
| `jira-bulk-preview` | 一批报告进，批量建单干跑出：会建的单（summary/priority/labels）和被拦的（带原因）。重复簇成员拦、带疑似密钥的拦（建进去等于把密钥抄进 Jira）、exact 已在 Jira 的 id/标题拦、质量低于 `minQuality` 的拦。什么都不建，建单还是你明确的那一步 |

分数看：impact、exploitability、导出没权限、用户交互、
提权、持久化、版本扩散。

基本就是分诊的人吵的那些。

## CVSS 部分

3.1 严格跟 FIRST 规范。向上取整规则包括。

4.0 用官方 MacroVector 查表。270 条。来自 FIRST 参考实现，
BSD-2-Clause。加插值。

测试查已知向量。3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8。
4.0 `…/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` = 9.3。

想要 4.0？给 `export-cvss` 传 `cvssVersion: "4.0"`。
或者直接给 `CVSS:4.0/…` 向量。它自己认。

## EPSS / KEV 部分

可选。报告可以带 `cveId`、`epssScore`、`epssPercentile`、
`inKev`、`kevDueDate`、`knownRansomwareUse`。一个都不给，
分数跟以前一字不差。

EPSS 是 FIRST 给的未来 30 天被利用概率。分档加分，
最多 +10。概率不是严重度，不让它一个人说了算。

KEV 是 CISA 已知被利用清单。在册 = 已经在野被打了，
分数保底 65（High），SLA 封顶 14 天。已知勒索软件用过：
+10，保底 75，SLA 7 天。CISA 的 due date 比我们算的
还早？按 CISA 的来。

脏值（epss 传 "banana"、inKev 传 "maybe"）忽略 + warning，
不崩。超范围钳制，流水里写明。

抓取 helper 在 `src/lib/threat-intel.js`。真接口，不要 key：
FIRST EPSS + CISA KEV 清单 JSON。没网 = 报告原样 + note。
不编数字。试一下：

```bash
node examples/threat-intel.js CVE-2021-44228
```

核心还是纯函数，打分不碰网络。Forge manifest 没动，
还是 28 个工具，字段跟着报告走。

## 查重部分

token 化 title/summary/component。camelCase 切。包名切。
停用词扔掉。中文用 `Intl.Segmenter` + 字符 bigram。
然后 token Jaccard。

第二个信号：概念表。中英文关键词 -> 同一个概念。
联系人/contacts。静默安装/silent install。中间人/MITM。
所以中文报告和英文报告，几乎没有共享 token，照样匹配。

同组件 +0.15。同类别 +0.05。数据类型冲突（通讯录 vs 短信
provider）把分压到 `duplicate` 以下。不想误合并。

判定：`duplicate` ≥ 0.60。`likely-duplicate` ≥ 0.40。
`possible-duplicate` ≥ 0.25。每个判定展示共享词/概念。
不是黑盒。

demo 里通讯录 bug 先中文来，然后英文又来。
token Jaccard 是 0.128，基本没有。概念匹配把它带到
0.8，duplicate。这正是第二个信号的全部意义。

在 40 对上测的。我标的。20 对重复，20 对不同。
en–en、zh–zh、zh–en。难负例在里面。
[docs/dedupe-eval.md](docs/dedupe-eval.md)。复现：`npm run eval:dedupe`

| 阈值 | TP | FP | FN | TN | precision | recall |
|---|---|---|---|---|---|---|
| ≥ 0.40（标出来人工看） | 20 | 5 | 0 | 15 | 0.800 | 1.000 |
| ≥ 0.60（`duplicate`） | 20 | 0 | 0 | 20 | 1.000 | 1.000 |

8 对跨语言重复。全判 `duplicate`。概念表之前它们是
0.00–0.29。`distinct`。lol。

但老实说：集合是合成的。我写的。回归基准。
不是留出集证据。

## 本地试

不需要 Atlassian 账号。Node.js ≥ 20。

```bash
npm test            # 276 个单元测试。CVSS 向量、handler、MCP 冒烟、查重 eval、CLI、模糊输入
npm run demo        # 5 份示例报告，故意乱的。打分、查重、队列、jira 草稿头、SARIF 导入+导出
npm run mcp:local   # stdio MCP server。把 MCP 客户端指过来
npm run eval:dedupe # 40 对标注的 precision/recall
```

命名那事：Forge/Rovo 工具用连字符。`score-vuln`。
那是 Forge action-key 风格。本地 MCP 用下划线。`score_vuln`。
正常 MCP 惯例。同样的 28 个工具。同样的函数。只是拼写不同。

## 命令行，给人用的

MCP 是给 agent 的。这个是给你的。reports.json 进，队列出。

```bash
node src/cli.js batch --example --format md   # 自带示例报告，先跑这个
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

json 给脚本。md 贴周报。csv 扔表格。
JSONL 也吃。一行一条，扫描器导出来就长这样。
一行坏了？只坏那一行，报错带行号，剩下的照常排队。
批里有一条脏数据？队列照常出，退出码 1，脚本能感知。
数组里混了非报告的垃圾算 dropped，同样退出码 1，md 里写明几条。
`--as-of` 是你判 SLA 逾期用的日期。核心自己从不读时钟。
同样的输入，明天跑还是同样的结果。

`--compare` 是周报那个。这批跟早先一批比。新增、消失、
还有动了的那些：分数差、严重度、SLA 状态、重复簇大小。
匹配在聚类去重之后做，所以上周报了三份、这周一份的洞
不叫"修了两个"，净变化只数唯一洞。两边同 `id`/`jiraKey`
改了标题也认。没 id？靠相似度，`--threshold` 挪线
（默认 0.4）。`--as-of-before` / `--as-of-after` 两边各按
各的日期判 SLA，所以分数没动、但从 due-soon 悄悄老化到
overdue 的洞也会出现在 changed 里。
gone 是"新批里没了"。不是"有人修好了"的证据。bro。

扫描器吐的是 SARIF，不是我的 report 形状。行。`batch` 直接吃
SARIF 2.1.0，CodeQL/semgrep/apkhawk 都行。results 变报告，
队列出来，每行带文件:行和 rule id。suppressed（人已经压掉的）、
absent（这次没出现）、pass 的跳过，表头计数，不静默吞。
`--include-suppressed` 把压掉的捞回来。impact 扫描器给了
`security-severity` 就用它，没给就看 level（error=high、
warning=medium、note=low）。exploitability/exported SARIF 里
没有。我不编。留空，completeness 标出默认值，分数对自己
不知道啥是诚实的。fingerprint 当报告 `id`，所以 `--compare`
上周扫描 vs 这周扫描，行号挪了还认得同一个洞。超过 100 条？
留最严重的 100 条，丢了多少明说。

反方向也有。`--format sarif`（或者 `export-sarif` 工具）：
分诊完的队列吐成 SARIF 2.1.0 log，扔进 GitHub code scanning
或者任何吃 SARIF 的。人工报告没有扫描器 rule，rule 就从首选
CWE 候选来（没候选就组件类；导入的 log 再导出时扫描器标的
CWE 优先，map-cwe 猜的留在 properties 里，分开放）。
`security-severity` 是 CVSS 3.1 分，level 看 severity
（Critical/High=error，Medium=warning，Low=note），
score/SLA/completeness 进 properties。重复折叠到代表那条，
成员列在它身上，`--keep-duplicates` / `uniqueOnly: false`
就全导。fingerprint 给了报告 `id` 就用 id，没给就 hash
rule+组件+标题+文件——行号不进 hash，行挪了 alert 还在；
没 id 还改标题，那就是新 alert，没办法。报告没文件？
组件当 logical location，路径绝不编。打分失败的不导出，
log properties 和 stderr 里计数，退出码 1。

表格党也有份。`batch` 直接吃 CSV。Jira issue 导出、
HackerOne/Bugcrowd 导出、自己的表，都行。表头按别名映射
（有 `Description` 时 `Summary` 是标题，`severity_rating`、
`Issue key`、`Created`、`23/Dec/26` 这种日期都认），分隔符
嗅探（逗号/分号/tab，欧版 Excel 导分号）。closed/resolved/
duplicate 行跳过并计数，`--include-closed` 捞回来。不认识
的列列成 ignored，不猜它该进哪个字段。字段数对不上的行
（格子里逗号没加引号，经典）单独失败带行号，队列照常出。
impact 先看 impact 列，没有看 severity/risk，再没有看 Jira
priority，最后看 CVSS 分数段。priority 其实不是 impact，
我知道，但 Jira 导出里就它带严重度信息，mapping 里写明
来源。超过 100 行留分最高的 100，丢多少明说。`--compare`
两边都能是 CSV，issue key 一样改了标题也认。

反方向：`--format jira-csv`（或者 `export-jira-csv` 工具）。
队列吐成 Jira CSV importer 的行，一行一张单，labels 分号
隔，`--project-key SEC` 加 Project Key 列。重复折叠，折了
多少写进 description。标题 `=cmd|...` 开头的先挡住，表格
公式注入是真事，报告标题是攻击者写的。这只生成文件。
批量建单是你去 Jira 导入那一下，你的决定，不是我的。

## Claude / Cursor，本地 MCP

先 clone。把客户端指到 stdio server。没 Atlassian 账号。
没 API key。全本地。Node.js ≥ 20。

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

Claude Desktop：粘进 `claude_desktop_config.json`。
Settings → Developer → Edit Config。重启。找不到 node？
GUI app 有时候不继承 shell PATH。跑 `which node`。
windows `where node`。把绝对路径当 `command`。
比如 `"/opt/homebrew/bin/node"`。

Cursor：项目里 `.cursor/mcp.json`。或者全局 `~/.cursor/mcp.json`。

Claude Code：`claude mcp add vulntriage -- node /absolute/path/to/vulntriage-mcp/src/mcp-local.js`

本地 server 不能创建 Jira issue。只能草稿。永远。
`create: true` 连本地 schema 里都没有。忽略。创建要
Forge/Rovo 版。那边 `create=true` + 项目 key，
通过 `api.asUser()` 报。项目没有 Bug 类型，或者 priority
不在创建界面上？它会重试一次 Task，没 priority，
结果里明说 `fallback: "task-no-priority"`。
也可以直接传 `issuetype`。

然后问它：*"Score this report: exported ContactsProvider, no permission guard, high impact, functional exploit"*

或者给一批。让它排队列。

## 部署到 Atlassian

需要免费 Atlassian Cloud 开发者站点。Jira。Rovo 开着。
Forge CLI ≥ 13.3.0。

```bash
npm install -g @forge/cli@latest
forge login
forge register          # 把真 app.id 写进 manifest.yml
forge deploy -e production
forge install --site <your-site>.atlassian.net --product Jira -e production
# 安装链接：developer console → app → Distribution →
# Distribution controls → Edit → Sharing → 选 Jira → 复制链接
```

然后 Jira：Ask Rovo → Create agent → Add tools → Connected apps → VulnTriage MCP。

问同样的事：*"Score this report: exported ContactsProvider, no permission guard, high impact, functional exploit."*

版本：`package.json` 现在 3.25.0，本地版 28 个工具（最新 `jira-bulk-preview`）加 CLI。线上 Forge 还是 3.2.1 的 7 工具版，下次 `forge deploy` 才上去。
跟部署的 Forge 版本走，7 工具构建。Forge 每次 `forge deploy`
分配自己的部署版本号。重新部署后 console 可能显示更新的
数字，直到 package.json 升。`manifest.yml` 的工具面是事实来源。

## 限制，直说

查重数字：40 对，我标的。回归检查。不是对你报告的证据。

中英匹配：概念表我手写的。没想到措辞？漏过去。

赏金区间：粗猜。只帮排序。不是真赔付表。别拿去跟研究员报价 bro。

本地 MCP：只能草稿。创建要 Forge。

Forge manifest 输入故意精简。超过 10 个输入，action 被拒。
输入没描述的话 Rovo Studio 悄悄藏工具。血的教训。
commit 历史里有。

## 代码布局

```
manifest.yml        rovo:mcp 模块 + 28 个 action，只写 jira-work scope
src/index.js        Forge 入口。把真 Jira 创建接进 handler
src/handlers.js     handler 逻辑。JSON 字符串回退、草稿 vs 创建闸门
src/lib/triage.js   纯核心。打分/CVSS/查重/修复。没 I/O
src/mcp-local.js    stdio MCP server。同样的工具，本地
demo/               示例收件箱报告 + demo runner
eval/               标注查重对（40）+ precision/recall runner
test/               node:test 测试。核心 + handler + manifest 一致性
```

安全：打分工具只读。`actionType: GET`。唯一写路径需要
明示 `create=true`。跑 `api.asUser()`。所以报不了用户自己
报不了的 issue。本地 MCP 在 `tools/list` annotations 里
写同一件事：26 个 `readOnlyHint: true`，
`generate_jira_issue` 不是只读，因为 Forge 版真建单。
Forge manifest 没 annotations 字段，就不往里塞假的。

隐私：不收集、不存、不发个人数据。[PRIVACY.md](PRIVACY.md)。
条款：[TERMS.md](TERMS.md)。MIT：[LICENSE](LICENSE)。

## 我做的别的

[metaxray](https://github.com/nocoe-ohayo/metaxray) 浏览器里查/清图片元数据，不上传。
[cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) 国产 android SDK 指纹，目前 63 个。
[apkhawk](https://github.com/nocoe-ohayo/apkhawk) APK 扫描 CLI，57 条规则，SARIF。
[android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) 19 个审计 APK 的 agent skill。
vulntriage-mcp 就是这个。
