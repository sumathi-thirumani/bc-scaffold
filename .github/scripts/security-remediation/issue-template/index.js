// Assembles the tracking issue body from its independent sections.

const { buildAcceptanceCriteriaSection } = require('./acceptance-criteria');
const { footerSection, mergeOrderSection, truncateForGitHub } = require('./footer');
const { buildCategoryDetailSections } = require('./package-details');
const { buildPackageSummarySection } = require('./package-summary');
const { buildReconciliationNotesSection } = require('./reconciliation-notes');
const { buildRemediationPRsSection } = require('./remediation-prs');
const { getCategory, getImpact, isTransitivePlan } = require('./plan-helpers');
const { buildUpgradeOptionsSection } = require('./upgrade-options');

// run: { id, url } of the workflow run; remediationPlan: parsed orchestrator output.
function buildIssueBody({
  ecosystem, upgradeGroup, group, categoryMap, groupPRs, baseBranch, run, remediationPlan, compact = false,
}) {
  const groupPlansSet = new Set(group.plans);
  const sourceBundle = (remediationPlan.remediation_plan_bundles || []).find(bundle =>
    bundle.ecosystem === ecosystem && bundle.groupName === upgradeGroup);

  let body = `# [${ecosystem}] [${upgradeGroup}]\n\n`;
  body += `**Base Branch**: \`${baseBranch}\`\n`;
  body += `**Workflow Run**: [#${run.id}](${run.url})\n\n`;
  body += compact ? 'Vulnerability findings, dependency graph, and package summary are available in the issue artifacts.\n\n'
    : buildPackageSummarySection(ecosystem, group.plans);
  body += buildUpgradeOptionsSection(group.plans, sourceBundle?.upgrade_targets);
  body += buildAcceptanceCriteriaSection(group.plans, sourceBundle?.upgrade_targets);
  if (sourceBundle?.ai_suggestion) {
    const suggestion = String(sourceBundle.ai_suggestion).replace(/\r?\n/g, '\n> ');
    body += `\n## AI suggestion (informational)\n\n> ${suggestion}\n\nThis suggestion has not been verified.\n\n`;
  }
  body += buildRemediationPRsSection(ecosystem, categoryMap, groupPlansSet, groupPRs);
  body += buildReconciliationNotesSection(ecosystem, remediationPlan.reconciliation_info);
  if (!compact) body += buildCategoryDetailSections(ecosystem, categoryMap, groupPlansSet, groupPRs);
  body += mergeOrderSection();
  body += footerSection(run.url);

  return compact ? truncateForGitHub(body, run.url) : body;
}

function buildFindingsAttachments({ ecosystem, group, categoryMap, groupPRs }) {
  return {
    'package-vulnerability-summary': buildPackageSummarySection(ecosystem, group.plans),
    'vulnerability-findings': buildCategoryDetailSections(ecosystem, categoryMap, new Set(group.plans), groupPRs)
      || '## Vulnerability Findings & Dependency Graph\n\nNo findings in this group.\n',
  };
}

module.exports = { buildIssueBody, buildFindingsAttachments, getCategory, getImpact, isTransitivePlan };
