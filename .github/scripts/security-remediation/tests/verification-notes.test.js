const { test } = require('node:test');
const assert = require('node:assert/strict');
const { verificationNotes } = require('../verification-notes');

test('collects shared manifest diagnostics across bundles and relevant target notes', () => {
  const group = { ecosystem: 'npm', upgradeGroup: 'major',
    plans: [{ package: { name: 'child', manifest_path: 'web/package-lock.json' } }] };
  const plan = { remediation_plan_bundles: [
    { ecosystem: 'npm', groupName: 'other', packages: [
      { manifest_path: 'web/package-lock.json', notes: 'Baseline resolution failed for web/package.json: ERESOLVE' },
      { manifest_path: 'tools/package-lock.json', notes: 'Baseline resolution failed for tools/package.json: other' },
    ] },
    { ecosystem: 'npm', groupName: 'major', upgrade_targets: [
      { package: 'parent', affected_packages: ['child'], verification_notes: 'Verification skipped' },
      { package: 'unrelated', affected_packages: ['other'], verification_notes: 'unrelated note' },
    ] },
  ] };
  const notes = verificationNotes(plan, group);
  assert.match(notes, /Baseline resolution failed for web\/package.json: ERESOLVE/);
  assert.match(notes, /`parent`/);
  assert.match(notes, /Verification skipped/);
  assert.doesNotMatch(notes, /other|unrelated/);
});

test('groups identical binary-only resolution failures and explains the limit', () => {
  const group = { ecosystem: 'pip', upgradeGroup: 'major', plans: [
    { package: { name: 'a', manifest_path: 'api/requirements.txt' } },
    { package: { name: 'b', manifest_path: 'api/requirements.txt' } },
  ] };
  const plan = { remediation_plan_bundles: [{ ecosystem: 'pip', groupName: 'major',
    packages: [{ manifest_path: 'api/requirements.txt', notes: 'Unrelated parent note\nVerification failed for a:\nBuilding source distributions is disabled' }],
    upgrade_targets: ['a', 'b'].map((name, i) => ({ package: name, manifest_path: 'api/requirements.txt',
      affected_packages: [name], verification_notes: `${i + 1}.0.0: uv resolution failed (exit 1):\nerror: Building source distributions is disabled` })) }] };
  const notes = verificationNotes(plan, group);
  assert.match(notes, /`a` — 1\.0\.0/);
  assert.match(notes, /`b` — 2\.0\.0/);
  assert.equal((notes.match(/error: Building source distributions is disabled/g) || []).length, 1);
  assert.match(notes, /does not establish that the proposed upgrades are incompatible/);
  assert.doesNotMatch(notes, /Unrelated parent note/);
});
