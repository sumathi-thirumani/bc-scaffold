// Collect manifest diagnostics even when verification spans multiple bundles.
function verificationNotes(plan, group) {
  const paths = new Set(group.plans.map(p => p.package.manifest_path).filter(Boolean));
  const notes = new Set();
  for (const bundle of plan.remediation_plan_bundles || []) {
    for (const pkg of bundle.packages || []) {
      if (paths.has(pkg.manifest_path) && pkg.notes && /verification|baseline resolution/i.test(pkg.notes)) {
        notes.add(pkg.notes);
      }
    }
    if (bundle.ecosystem === group.ecosystem && bundle.groupName === group.upgradeGroup) {
      const selected = new Set(group.plans.map(p => p.package.name.toLowerCase()));
      for (const target of bundle.upgrade_targets || []) {
        if ((target.affected_packages || []).some(name => selected.has(name.toLowerCase())) && target.verification_notes) {
          notes.add(`${target.package}: ${target.verification_notes}`);
        }
      }
    }
  }
  return [...notes].join('\n\n');
}

module.exports = { verificationNotes };
