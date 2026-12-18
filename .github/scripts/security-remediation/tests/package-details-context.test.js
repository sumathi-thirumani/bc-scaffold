const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildPlanDetailSection } = require('../issue-template/package-details');

test('identifies the manifest context of otherwise identical findings', () => {
  const plan = path => ({ package: { name: 'pytest', current_version_range: '7.4.4',
    minimum_fixed_version: '9.0.3', manifest_path: path, vulnerabilities: [] },
  action: { action_type: 'open_issue' }, state: {} });
  const first = buildPlanDetailSection(plan('extensions/sql/poetry.lock'));
  const second = buildPlanDetailSection(plan('extensions/openai/poetry.lock'));
  assert.match(first, /<summary>.*extensions\/sql\/poetry\.lock.*<\/summary>/);
  assert.match(second, /<summary>.*extensions\/openai\/poetry\.lock.*<\/summary>/);
  assert.match(first, /\*\*Dependency context\*\*: <code>extensions\/sql\/poetry\.lock<\/code>/);
});
