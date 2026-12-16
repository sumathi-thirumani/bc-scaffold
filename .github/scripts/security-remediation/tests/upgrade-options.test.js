const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildUpgradeOptionsSection } = require('../issue-template/upgrade-options');

test('shows each vulnerable package with its parent upgrade', () => {
  const plans = ['child-a', 'child-b'].map(name => ({ package: { name } }));
  const targets = [{ package: 'parent', manifest_path: 'web/package-lock.json',
    current_version: '1.0.0', minimum_fixed_version: '2.0.0',
    affected_packages: ['child-a', 'child-b', 'outside'] }];
  const section = buildUpgradeOptionsSection(plans, targets);
  assert.match(section, /\| `child-a` \| — \| N\/A \| `parent` \| `web\/package-lock.json` \| `1.0.0` \| `2.0.0`/);
  assert.match(section, /\| `child-b` \|/);
  assert.doesNotMatch(section, /outside/);
});

test('shows only versions introduced by the row parent and manifest', () => {
  const plans = [{ package: { name: 'form-data', manifest_path: 'web/package-lock.json',
    dependency_occurrences: [
      { version: '2.3.3', manifest_path: 'web/package-lock.json', introducers: [{ package: 'node-sass' }] },
      { version: '4.0.0', manifest_path: 'web/package-lock.json', introducers: [{ package: 'axios' }] },
      { version: '5.0.0', manifest_path: 'other/package-lock.json', introducers: [{ package: 'axios' }] },
    ] } }];
  const targets = [{ package: 'axios', manifest_path: 'web/package-lock.json', affected_packages: ['form-data'] }];
  const section = buildUpgradeOptionsSection(plans, targets);
  assert.match(section, /\| `form-data` \| `4\.0\.0` \|/);
  assert.doesNotMatch(section, /2\.3\.3|5\.0\.0/);
});

test('orders rows by vulnerable package before upgrade package', () => {
  const plans = ['z-child', 'a-child'].map(name => ({ package: { name } }));
  const targets = [
    { package: 'a-parent', affected_packages: ['z-child'] },
    { package: 'z-parent', affected_packages: ['a-child'] },
  ];
  const section = buildUpgradeOptionsSection(plans, targets);
  assert.ok(section.indexOf('| `a-child` |') < section.indexOf('| `z-child` |'));
});
