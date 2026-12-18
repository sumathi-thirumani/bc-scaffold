// Acceptance criteria: one checkbox per upgrade target in the bundle.

const { buildAlerts } = require('./alerts');
const { compareVersions } = require('./versions');

function versionDetails(compatible, highest, latest) {
  const available = typeof compatible === 'string' && compatible.trim() && compatible.trim().toLowerCase() !== 'unknown';
  const latestAvailable = typeof latest === 'string' && latest.trim() && latest.trim().toLowerCase() !== 'unknown';
  return `[${available ? `compatible: \`${compatible}\`, ` : ''}highest fixed: \`${highest || 'unknown'}\`${latestAvailable ? `, latest available: \`${latest}\`` : ''}]`;
}

// Preferred path: the bundle's consolidated upgrade_targets.
function targetCriteria(plans, bundleTargets) {
  const selectedPackages = new Set(plans.map(plan => plan.package.name.toLowerCase()));
  const targets = bundleTargets.filter(target => target.minimum_fixed_version && (target.affected_packages || [])
    .some(name => selectedPackages.has(name.toLowerCase())));
  const grouped = new Map();
  for (const target of targets) {
    const key = JSON.stringify([target.package.toLowerCase(), target.manifest_path || '']);
    const previous = grouped.get(key);
    if (!previous) grouped.set(key, { ...target, findings: new Set(target.affected_packages.filter(name => selectedPackages.has(name.toLowerCase()))), required: new Set([target.minimum_fixed_version]) });
    else {
      target.affected_packages.filter(name => selectedPackages.has(name.toLowerCase())).forEach(name => previous.findings.add(name));
      previous.required.add(target.minimum_fixed_version);
      if (compareVersions(target.minimum_fixed_version, previous.minimum_fixed_version) > 0) Object.assign(previous, target);
    }
  }
  const names = new Map();
  for (const target of grouped.values()) {
    const name = target.package.toLowerCase();
    names.set(name, (names.get(name) || 0) + 1);
  }
  let section = '';
  for (const target of grouped.values()) {
    const context = names.get(target.package.toLowerCase()) > 1 && target.manifest_path
      ? ` in \`${target.manifest_path}\`` : '';
    const findings = [...target.findings].map(name => `\`${name}\``).join(', ');
    if (target.required.size > 1) {
      section += `- [ ] Investigate a common upgrade for \`${target.package}\`${context} addressing ${findings}; proposed minimums are ${[...target.required].map(v => `\`${v}\``).join(', ')}. Verify a shared version before upgrading.\n`;
    } else {
      const details = target.is_update ? '' : ` ${versionDetails(target.compatible_version, target.highest_fixed_version, target.latest_available)}`;
      const current = target.is_update && target.declared_constraint ? target.declared_constraint : target.current_version || 'unknown';
      const destination = target.is_update && target.suggested_constraint ? target.suggested_constraint : target.minimum_fixed_version;
      section += `- [ ] ${target.is_update ? 'Optional update:' : 'Upgrade'} \`${target.package}\`${context} from \`${current}\` to \`${destination}\`${details}.\n`;
      if (findings && !target.is_update) section += `\n  > ℹ️ **Addresses:** ${findings}.\n\n`;
    }
  }
  const overrides = new Map();
  for (const target of bundleTargets) {
    if (target.minimum_fixed_version) continue;
    for (const name of target.affected_packages || []) {
      if (!selectedPackages.has(name.toLowerCase()) || name.toLowerCase() === target.package.toLowerCase()) continue;
      const key = JSON.stringify([name.toLowerCase(), target.manifest_path || '']);
      const entry = overrides.get(key) || { name, manifest: target.manifest_path, parents: new Set(), fixes: [] };
      entry.parents.add(target.package);
      for (const plan of plans) {
        if (plan.package.name.toLowerCase() !== name.toLowerCase()
            || (target.manifest_path && plan.package.manifest_path !== target.manifest_path)) continue;
        for (const alert of buildAlerts(plan)) {
          if (/^\d+(?:\.\d+){1,3}$/.test(alert.first_patched || '')) entry.fixes.push(alert.first_patched);
        }
      }
      overrides.set(key, entry);
    }
  }
  for (const entry of overrides.values()) {
    const parents = [...entry.parents].map(name => `\`${name}\``).join(', ');
    const context = entry.manifest ? ` in \`${entry.manifest}\`` : '';
    const fixes = [...new Set(entry.fixes)].sort(compareVersions);
    section += fixes.length
      ? `- [ ] Investigate an advisory-backed override for \`${entry.name}\`${context}; reported advisory fixes: ${fixes.map(v => `\`${v}\``).join(', ')}. No parent fix was identified for ${parents}. Check affected ranges, verify dependency resolution, and test the application.\n`
      : `- [ ] Investigate manual remediation for \`${entry.name}\`${context}; no parent fix was identified for ${parents} and no fixed version was identified for an override.\n`;
  }
  return section + (grouped.size || overrides.size ? '\n' : '_No upgrade targets identified in this bundle._\n\n');
}

// Fallback for plans without upgrade_targets (older orchestrator output).
function planCriteria(vulnerablePlans) {
  let section = '';
  for (const plan of vulnerablePlans) {
    const recommendations = plan.package.package_upgrade_recommendations || [];
    if (recommendations.length > 0) {
      for (const recommendation of recommendations) {
        const minimumFixedVersion = recommendation.minimum_patched_version
          || (recommendation.package === plan.package.name ? plan.package.minimum_fixed_version : '');
        if (!minimumFixedVersion) continue;
        section += `- [ ] Upgrade \`${recommendation.package}\` from \`${recommendation.from_version || plan.package.current_version || 'unknown'}\` to \`${minimumFixedVersion}\` ${versionDetails((plan.package.compatible_versions || {})[recommendation.package], recommendation.highest_stable_version)}.\n`;
      }
      continue;
    }
    if (plan.package.minimum_fixed_version) {
      section += `- [ ] Upgrade \`${plan.package.name}\` from \`${plan.package.current_version || 'unknown'}\` to \`${plan.package.minimum_fixed_version}\` ${versionDetails(null, null)}.\n`;
      continue;
    }
    if (plan.fix.fix_class === 'NO_FIX_AVAILABLE') continue;
    const currentVersion = plan.package.current_version || 'unknown';
    const remediationVersion = plan.fix.upgrade_version || '—';
    const minimumVersion = plan.package.minimum_upgradable_version;
    const versionNoteLabel = minimumVersion
      && remediationVersion !== '—'
      && compareVersions(minimumVersion, remediationVersion) > 0
      ? 'upgrade candidate'
      : 'minimum version';
    const minimumVersionNote = minimumVersion && minimumVersion !== remediationVersion
      ? ` [${versionNoteLabel}: ${minimumVersion}]`
      : '';
    section += `- [ ] Upgrade \`${plan.package.name}\` from \`${currentVersion}\` to \`${remediationVersion}\`${minimumVersionNote}\n`;
  }
  return section + '\n';
}

function buildAcceptanceCriteriaSection(plans, bundleTargets) {
  const heading = '## Acceptance Criteria\n\n';
  const fallback = '**Fallback remediation:** If parent upgrades cannot resolve a finding, investigate an advisory-backed dependency override using the ecosystem’s supported mechanism.\n\n';
  if (Array.isArray(bundleTargets)) return heading + targetCriteria(plans, bundleTargets) + fallback;

  const vulnerablePlans = plans.filter(plan => buildAlerts(plan).length > 0);
  if (vulnerablePlans.length === 0) return `${heading}_No vulnerable packages in this group_\n\n`;
  return heading + planCriteria(vulnerablePlans) + fallback;
}

module.exports = { buildAcceptanceCriteriaSection };
