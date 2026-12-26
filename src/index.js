import api, { route } from "@forge/api";
import * as handlers from "./handlers.js";

// rovo:mcp 的入口就这一层薄封装，逻辑全在 handlers.js / lib/triage.js。
// 只有建 Jira 单这一步碰 Forge API，其余 handler 原样转出。
export const scoreVulnAction = handlers.scoreVulnAction;
export const classifyComponentAction = handlers.classifyComponentAction;
export const suggestRemediationAction = handlers.suggestRemediationAction;
export const triageBatchAction = handlers.triageBatchAction;
export const exportCvssAction = handlers.exportCvssAction;
export const findDuplicatesAction = handlers.findDuplicatesAction;
export const mapCweAction = handlers.mapCweAction;
export const compareBatchesAction = handlers.compareBatchesAction;
export const importSarifAction = handlers.importSarifAction;
export const exportSarifAction = handlers.exportSarifAction;
export const importCsvAction = handlers.importCsvAction;
export const exportJiraCsvAction = handlers.exportJiraCsvAction;
export const routeOwnersAction = handlers.routeOwnersAction;
export const planFixSprintAction = handlers.planFixSprintAction;
export const exportReportAction = handlers.exportReportAction;
export const exceptionRegisterAction = handlers.exceptionRegisterAction;
export const trendReportAction = handlers.trendReportAction;
export const triageQualityAction = handlers.triageQualityAction;
export const slaForecastAction = handlers.slaForecastAction;
export const componentRiskAction = handlers.componentRiskAction;
export const exposureSummaryAction = handlers.exposureSummaryAction;
export const notificationPayloadsAction = handlers.notificationPayloadsAction;
export const jiraUpdateDiffAction = handlers.jiraUpdateDiffAction;
export const duplicateMergePlanAction = handlers.duplicateMergePlanAction;
export const redactionCheckAction = handlers.redactionCheckAction;
export const siblingPatternsAction = handlers.siblingPatternsAction;
export const jiraBulkPreviewAction = handlers.jiraBulkPreviewAction;

export async function generateJiraIssueAction(payload) {
  return handlers.generateJiraIssueAction(payload, (body) =>
    api.asUser().requestJira(route`/rest/api/3/issue`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }));
}
