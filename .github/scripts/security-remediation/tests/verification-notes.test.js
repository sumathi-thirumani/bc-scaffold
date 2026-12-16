const { test } = require('node:test');
const assert = require('node:assert/strict');
const { verificationNotes } = require('../verification-notes');

test('collects shared manifest diagnostics across bundles and relevant target notes', () => {
  const group = { ecosystem: 'npm', upgradeGroup: 'major',
    plans: [{ package: { name: 'child', manifest_path: 'web/package-lock.json' } }] };
  const plan = { remediation_plan_bundles: [
    { ecosystem: 'npm', groupName: 'other', packages: [
      { manifest_path: 'web/package-lock.json', notes: 'Baseline resolution failed: ERESOLVE' },
      { manifest_path: 'tools/package-lock.json', notes: 'Baseline resolution failed: other' },
    ] },
    { ecosystem: 'npm', groupName: 'major', upgrade_targets: [
      { package: 'parent', affected_packages: ['child'], verification_notes: 'Verification skipped' },
      { package: 'unrelated', affected_packages: ['other'], verification_notes: 'unrelated note' },
    ] },
  ] };
  const notes = verificationNotes(plan, group);
  assert.match(notes, /Baseline resolution failed: ERESOLVE/);
  assert.match(notes, /parent: Verification skipped/);
  assert.doesNotMatch(notes, /other|unrelated/);
});
