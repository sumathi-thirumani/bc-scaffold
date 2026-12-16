// Upgrade options table for packages needing an upgrade, with collapsed column definitions.


const COLUMN_DETAILS = [
  ['Vulnerable Package', 'Package identified by the vulnerability finding'],
  ['Vulnerable Version', 'Resolved versions introduced by this upgrade package in the indicated context'],
  ['Advisory Fixes', 'Reported patched versions from the advisories; different ranges may require different fixes'],
  ['Parent / Upgrade Package', 'Direct dependency to upgrade; the vulnerable package itself for a direct upgrade'],
  ['Context', 'Dependency manifest or project file to which this upgrade recommendation applies'],
  ['Parent Current', 'Currently declared or resolved version of the upgrade package'],
  ['Parent Minimum Fix', 'Lowest candidate for the upgrade package expected to address the vulnerability'],
  ['Parent Update Suggestion', 'Suggested parent version; it may be a major upgrade and is not necessarily a security fix or verified'],
  ['Parent Verified Version', 'Version that passed dependency resolution during verification; blank when not verified'],
  ['Parent Latest Available', 'Newest published stable version when independently available'],
  ['Is Optional Update', 'Yes when this is an optional non-vulnerable update rather than a vulnerability fix; blank otherwise'],
  ['Verification Status', 'SUCCESS, FAILED, or NOT VERIFIED; see the verification notes artifact for details'],
];

const cell = value => (value ? `\`${value}\`` : '—');

function row(target, plan) {
  const pkg = plan.package;
  const fixes = [...new Set((pkg.vulnerabilities || []).map(v => v.first_patched).filter(Boolean))];
  const parent = (target.package || '').toLowerCase();
  const versions = [...new Set((pkg.dependency_occurrences || []).filter(occurrence =>
    (!target.manifest_path || !occurrence.manifest_path || occurrence.manifest_path === target.manifest_path)
    && (occurrence.introducers || []).some(introducer => (introducer.package || '').toLowerCase() === parent))
    .map(occurrence => occurrence.version).filter(Boolean))];
  if (parent === pkg.name.toLowerCase() && pkg.current_version && !versions.includes(pkg.current_version)) versions.unshift(pkg.current_version);
  return `| ${cell(pkg.name)} | ${versions.length ? versions.map(cell).join(', ') : '—'} | ${fixes.length ? fixes.map(cell).join(', ') : 'N/A'} | \`${target.package}\`${target.prerelease_fallback ? ' (prerelease fallback)' : ''} | ${cell(target.manifest_path)} | ${cell(target.current_version)} | ${cell(target.minimum_fixed_version)} ` +
    `| ${cell(target.compatible_version)} | ${cell(target.verified_version)} | ${cell(target.latest_available)} ` +
    `| ${target.is_update ? 'Yes' : ''} | ${target.verification_status || '—'} |`;
}

function buildUpgradeOptionsSection(plans, bundleTargets) {
  if (!Array.isArray(bundleTargets)) return '';
  const selectedPackages = new Set(plans.map(plan => plan.package.name.toLowerCase()));
  // Same selection as the acceptance criteria, so parent upgrades for transitive findings are included.
  const targets = bundleTargets.filter(target => (target.affected_packages || [])
    .some(name => selectedPackages.has(name.toLowerCase())))
    .sort((a, b) => a.package.localeCompare(b.package, undefined, { sensitivity: 'base' }));
  const rows = targets.flatMap(target => plans.filter(plan => (target.affected_packages || []).some(name => name.toLowerCase() === plan.package.name.toLowerCase()) && (!target.manifest_path || !plan.package.manifest_path || target.manifest_path === plan.package.manifest_path)).map(plan => ({ target, plan })));
  for (const plan of plans) {
    if (!rows.some(item => item.plan === plan)) rows.push({ plan, target: { package: 'Not identified', manifest_path: plan.package.manifest_path, verification_status: 'NOT VERIFIED' } });
  }
  if (!rows.length) return '';
  rows.sort((a, b) => a.plan.package.name.localeCompare(b.plan.package.name, undefined, { sensitivity: 'base' })
    || a.target.package.localeCompare(b.target.package, undefined, { sensitivity: 'base' })
    || (a.target.manifest_path || '').localeCompare(b.target.manifest_path || '', undefined, { sensitivity: 'base' }));

  return '## Dependency Compatibility Analysis\n\n' +
    'Each row links a vulnerable package to a proposed direct upgrade. Parent version and verification columns describe the upgrade package. ' +
    'Recommendations prioritize the minimum version that resolves the identified vulnerabilities and passes dependency compatibility validation.\n\n' +
    '| Vulnerable Package | Vulnerable Version | Advisory Fixes | Parent / Upgrade Package | Context | Parent Current | Parent Minimum Fix | Parent Update Suggestion | Parent Verified Version | Parent Latest Available | Is Optional Update | Verification Status |\n' +
    '|---|---|---|---|---|---|---|---|---|---|---|---|\n' +
    `${rows.map(({ target, plan }) => row(target, plan)).join('\n')}\n\n` +
    '<details>\n<summary>Column reference</summary>\n\n' +
    '| Column | Meaning |\n|---|---|\n' +
    `${COLUMN_DETAILS.map(([name, meaning]) => `| ${name} | ${meaning} |`).join('\n')}\n\n</details>\n\n`;
}

module.exports = { buildUpgradeOptionsSection };
