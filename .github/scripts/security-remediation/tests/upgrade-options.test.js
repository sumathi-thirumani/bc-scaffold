const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildUpgradeOptionsSection } = require('../issue-template/upgrade-options');

test('shows each vulnerable package with its parent upgrade', () => {
  const plans = ['child-a', 'child-b'].map(name => ({ package: { name } }));
  const targets = [{ package: 'parent', manifest_path: 'web/package-lock.json',
    current_version: '1.0.0', minimum_fixed_version: '2.0.0',
    affected_packages: ['child-a', 'child-b', 'outside'] }];
  const section = buildUpgradeOptionsSection(plans, targets);
  assert.match(section, /\| `child-a` \| — \| — \| `parent` \| `web\/package-lock.json` \| `1.0.0` \| `2.0.0`/);
  assert.match(section, /\| `child-b` \|/);
  assert.doesNotMatch(section, /outside/);
});
