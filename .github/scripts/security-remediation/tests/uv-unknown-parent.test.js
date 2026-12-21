const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildUpgradeOptionsSection } = require('../issue-template/upgrade-options');

test('shows known affected versions even if the parent is not identified', () => {
  const plan = { package: { name: 'soupsieve', manifest_path: 'uv.lock', vulnerabilities: [],
    dependency_occurrences: [{ version: '2.10', manifest_path: 'uv.lock', introducers: [] }] } };
  const result = buildUpgradeOptionsSection([plan], []);
  assert.match(result, /\| `soupsieve` \| `2\.10` \| N\/A \| `Not identified`/);
});
