// Summarize shared manifest diagnostics and group identical verification outcomes.
function verificationNotes(plan, group) {
  const paths = new Set(group.plans.map(p => p.package.manifest_path).filter(Boolean));
  const selected = new Set(group.plans.map(p => p.package.name.toLowerCase()));
  const baselines = new Map();
  const outcomes = new Map();
  for (const bundle of plan.remediation_plan_bundles || []) {
    for (const pkg of bundle.packages || []) {
      if (!paths.has(pkg.manifest_path) || !pkg.notes) continue;
      const index = pkg.notes.indexOf('Baseline resolution failed for ');
      if (index >= 0) baselines.set(pkg.manifest_path, pkg.notes.slice(index).trim());
    }
    if (bundle.ecosystem !== group.ecosystem || bundle.groupName !== group.upgradeGroup) continue;
    for (const target of bundle.upgrade_targets || []) {
      if (!(target.affected_packages || []).some(name => selected.has(name.toLowerCase())) || !target.verification_notes) continue;
      const text = target.verification_notes.trim();
      const match = text.match(/^([^\n:]+):\s*([\s\S]*)$/);
      const version = match && /\d/.test(match[1]) ? match[1] : '';
      const message = version ? match[2].trim() : text;
      const key = JSON.stringify([target.manifest_path || '', message]);
      if (!outcomes.has(key)) outcomes.set(key, { manifest: target.manifest_path, message, packages: [] });
      outcomes.get(key).packages.push({ name: target.package, version });
    }
  }
  const sections = [];
  for (const [manifest, note] of baselines) {
    sections.push(`## Baseline failure: ${manifest}\n\nThe existing dependency set could not be resolved; upgrade verification was skipped.\n\n${note}`);
  }
  for (const { manifest, message, packages } of outcomes.values()) {
    const packagesText = packages.map(item => `- \`${item.name}\`${item.version ? ` — ${item.version}` : ''}`).join('\n');
    const explanation = /Building source distributions is disabled/i.test(message)
      ? '\n\nThe verification command allows binary distributions only. The output does not identify which dependency required a source build; inspect the manifest and run logs to determine that. This result does not establish that the proposed upgrades are incompatible.' : '';
    sections.push(`## Verification outcome${manifest ? `: ${manifest}` : ''}\n\nAffected upgrade packages and candidate versions:\n\n${packagesText}\n\n**Diagnostic**\n\n${message}${explanation}`);
  }
  return sections.join('\n\n');
}

module.exports = { verificationNotes };
