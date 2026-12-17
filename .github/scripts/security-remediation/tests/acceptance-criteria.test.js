const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildAcceptanceCriteriaSection } = require('../issue-template/acceptance-criteria');

test('labels non-security updates without claiming they fix an advisory', () => {
  const text = buildAcceptanceCriteriaSection([{ package: { name: 'other' } }], [{
    package: 'other', current_version: '1.0.0', minimum_fixed_version: '1.2.0',
    is_update: true, affected_packages: ['other'],
  }]);
  assert.match(text, /Optional update: `other` from `1\.0\.0` to `1\.2\.0`/);
  assert.doesNotMatch(text, /highest fixed|Addresses:/);
});

test('shows latest available independently of highest qualifying fix when known', () => {
  const plans = [{ package: { name: 'child' } }];
  const targets = [{ package: 'parent', minimum_fixed_version: '2.0.0', highest_fixed_version: '2.5.0',
    latest_available: '3.0.0', affected_packages: ['child'] }];
  const text = buildAcceptanceCriteriaSection(plans, targets);
  assert.match(text, /highest fixed: `2\.5\.0`, latest available: `3\.0\.0`/);
  assert.doesNotMatch(text, /compatible: `unknown`/);
});

test('deduplicates targets per manifest using the highest required fix', () => {
  const plans = [{ package: { name: 'child' } }];
  const targets = [
    { package: 'parent', manifest_path: 'web/package.json', minimum_fixed_version: '2.9.0', affected_packages: ['child'] },
    { package: 'parent', manifest_path: 'web/package.json', minimum_fixed_version: '2.10.0', affected_packages: ['child'] },
    { package: 'parent', manifest_path: 'tools/package.json', minimum_fixed_version: '3.0.0', affected_packages: ['child'] },
  ];
  const text = buildAcceptanceCriteriaSection(plans, targets);
  assert.equal((text.match(/(?:Upgrade|upgrade for) `parent`/g) || []).length, 2);
  assert.match(text, /common upgrade for `parent` in `web\/package.json`/);
  assert.match(text, /`2\.9\.0`, `2\.10\.0`/);
  assert.match(text, /`tools\/package.json` from `unknown` to `3.0.0`/);
});

test('recommends one override per vulnerable package and manifest using the highest advisory fix', () => {
  const plans = [{ package: { name: 'child', manifest_path: 'web/package-lock.json', vulnerabilities: [
    { first_patched: '1.2.0' }, { first_patched: '1.10.0' },
  ] } }];
  const targets = ['parent-a', 'parent-b'].map(pkg => ({ package: pkg,
    manifest_path: 'web/package-lock.json', affected_packages: ['child'] }));
  const text = buildAcceptanceCriteriaSection(plans, targets);
  assert.equal((text.match(/Investigate an advisory-backed override for `child`/g) || []).length, 1);
  assert.match(text, /reported advisory fixes: `1\.2\.0`, `1\.10\.0`/);
  assert.match(text, /`parent-a`, `parent-b`/);
});
