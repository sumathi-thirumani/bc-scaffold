const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildUpgradeOptionsSection } = require('../issue-template/upgrade-options');
const { buildAcceptanceCriteriaSection } = require('../issue-template/acceptance-criteria');

test('optional updates show declared constraint and suggestion without a security fix', () => {
  const plans = [{ package: { name: 'certifi' } }];
  const targets = [{ package: 'certifi', affected_packages: ['certifi'], is_update: true,
    declared_constraint: '>=2021.5.30', suggested_constraint: '>=2021.10.8',
    minimum_fixed_version: '2021.10.8', verification_status: 'NOT VERIFIED' }];
  const section = buildUpgradeOptionsSection(plans, targets);
  assert.match(section, /`>=2021\.5\.30` \(declared\) \| N\/A \| `>=2021\.10\.8`/);
  assert.match(buildAcceptanceCriteriaSection(plans, targets), /from `>=2021\.5\.30` to `>=2021\.10\.8`/);
});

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

test('shows same-major and highest reported fixes for direct Django without claiming full coverage', () => {
  const plans = [{ package: { name: 'Django', current_version: '4.1.13', vulnerabilities: [
    { first_patched: '4.2.16' }, { first_patched: '4.2.26' }, { first_patched: '5.2.17' },
  ] } }];
  const targets = [{ package: 'Django', current_version: '4.1.13', minimum_fixed_version: '5.2.17', affected_packages: ['Django'] }];
  const section = buildUpgradeOptionsSection(plans, targets);
  assert.match(section, /Fix Candidates/);
  assert.match(section, /\| `4\.2\.26`, `5\.2\.17` \|/);
  assert.match(section, /may leave other findings open/);
});

test('does not display child advisory fixes as parent versions', () => {
  const plans = [{ package: { name: 'child', vulnerabilities: [{ first_patched: '5.2.17' }] } }];
  const section = buildUpgradeOptionsSection(plans, [{ package: 'parent', minimum_fixed_version: '2.0.0', highest_fixed_version: '3.0.0', affected_packages: ['child'] }]);
  assert.match(section, /\| `3\.0\.0` \|/);
  assert.doesNotMatch(section, /\| `2\.0\.0`, `3\.0\.0` \|/);
});

test('displays prerelease advisory fixes and orders stable releases above prereleases', () => {
  const plans = [{ package: { name: 'vue', current_version: '2.7.8', vulnerabilities: [
    { first_patched: '3.0.0-alpha.0' }, { first_patched: '3.0.0' },
  ] } }];
  const target = { package: 'vue', current_version: '2.7.8', minimum_fixed_version: '3.0.0', affected_packages: ['vue'] };
  assert.match(buildUpgradeOptionsSection(plans, [target]), /\| `3\.0\.0` \|/);
  plans[0].package.vulnerabilities.pop();
  assert.match(buildUpgradeOptionsSection(plans, [target]), /\| `3\.0\.0-alpha\.0` \|/);
});

test('only displays a single version for successful verification', () => {
  const plans = [{ package: { name: 'child' } }];
  const target = { package: 'parent', affected_packages: ['child'], verified_version: '2.1.0' };
  assert.match(buildUpgradeOptionsSection(plans, [{ ...target, verification_status: 'SUCCESS' }]), /\| `2\.1\.0` \|/);
  assert.doesNotMatch(buildUpgradeOptionsSection(plans, [{ ...target, verification_status: 'FAILED' }]), /`2\.1\.0`/);
  assert.doesNotMatch(buildUpgradeOptionsSection(plans, [{ ...target, verification_status: 'SUCCESS', verified_version: '2.1.0, 3.0.0' }]), /`2\.1\.0, 3\.0\.0`/);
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
