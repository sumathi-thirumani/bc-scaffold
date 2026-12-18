const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildIssueBody } = require('../issue-template');

test('AI suggestion is shown as unverified information', () => {
  const body = buildIssueBody({ ecosystem: 'npm', upgradeGroup: 'ui', group: { plans: [] },
    categoryMap: {}, groupPRs: () => [], baseBranch: 'main', run: { id: 1, url: 'https://example.test/run' },
    remediationPlan: { remediation_plan_bundles: [{ ecosystem: 'npm', groupName: 'ui',
      ai_suggestion: 'Review peer dependencies.' }] } });
  assert.match(body, /## AI suggestion \(informational\)/);
  assert.match(body, /> Review peer dependencies\./);
  assert.match(body, /This suggestion has not been verified/);
});
