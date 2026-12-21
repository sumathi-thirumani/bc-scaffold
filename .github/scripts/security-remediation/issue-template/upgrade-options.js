// Upgrade options table for packages needing an upgrade, with collapsed column definitions.


const { compareVersions } = require('./versions');

const COLUMN_DETAILS = [
  ['Vulnerable Package', 'Package identified by the vulnerability finding'],
  ['Vulnerable Version', 'Resolved versions introduced by this upgrade package in the indicated context'],
  ['Advisory Fixes', 'Reported patched versions from the advisories; different ranges may require different fixes'],
  ['Parent / Upgrade Package', 'Direct dependency to upgrade; the vulnerable package itself for a direct upgrade'],
  ['Context', 'Dependency manifest or project file to which this upgrade recommendation applies'],
  ['Parent Current', 'Currently resolved version, or explicitly labelled declared constraint for an optional update'],
  ['Fix Candidates', 'Up to two identified fixes for the upgrade package: the highest in its current major and the highest overall. Candidates may not fix every finding and are not necessarily verified.'],
  ['Parent Update Suggestion', 'Suggested parent version; it may be a major upgrade and is not necessarily a security fix or verified'],
  ['Parent Verified Version', 'Version that passed dependency resolution during verification; blank when not verified'],
  ['Parent Latest Available', 'Newest published stable version when independently available'],
  ['Is Optional Update', 'Yes when this is an optional non-vulnerable update rather than a vulnerability fix; blank otherwise'],
  ['Verification Status', 'SUCCESS, FAILED, or NOT VERIFIED; see the verification notes artifact for details'],
];

const cell = value => (value ? `\`${value}\`` : '—');

function fixCandidates(target, pkg, fixes) {
  const candidates = new Map();
  const add = (version, label) => {
    if (!version) return;
    if (!candidates.has(version)) candidates.set(version, []);
    candidates.get(version).push(label);
  };
  const current = String(target.current_version || pkg.current_version || '').match(/^\s*(\d+)\./);
  let versions = [target.minimum_fixed_version, target.highest_fixed_version];
  // Advisory versions describe the vulnerable package, so they are meaningful
  // as upgrade versions only when the upgrade target is that same package.
  const isVersion = value => typeof value === 'string' && /^\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?$/.test(value);
  if ((target.package || '').toLowerCase() === (pkg.name || '').toLowerCase()) {
    const advisoryVersions = fixes.filter(isVersion);
    if (advisoryVersions.length) versions = advisoryVersions;
  }
  versions = versions.filter(isVersion).sort((a, b) => {
    const [baseA, prereleaseA] = a.split('-');
    const [baseB, prereleaseB] = b.split('-');
    const baseOrder = compareVersions(baseA.split('+')[0], baseB.split('+')[0]);
    if (baseOrder) return baseOrder;
    if (Boolean(prereleaseA) !== Boolean(prereleaseB)) return prereleaseA ? -1 : 1;
    return compareVersions(a, b);
  });
  const sameMajor = current ? versions.filter(value => Number(value.split('.')[0]) === Number(current[1])) : [];
  add(sameMajor.at(-1), 'current-major fix');
  add(versions.at(-1), 'highest fix');
  return candidates.size ? [...candidates.keys()].map(cell).join(', ') : '—';
}

function row(target, plan) {
  const pkg = plan.package;
  const fixes = [...new Set((pkg.vulnerabilities || []).map(v => v.first_patched).filter(Boolean))];
  const parent = (target.package || '').toLowerCase();
  const versions = [...new Set((pkg.dependency_occurrences || []).filter(occurrence =>
    (!target.manifest_path || !occurrence.manifest_path || occurrence.manifest_path === target.manifest_path)
    && (occurrence.introducers || []).some(introducer => (introducer.package || '').toLowerCase() === parent))
    .map(occurrence => occurrence.version).filter(Boolean))];
  if (parent === pkg.name.toLowerCase() && pkg.current_version && !versions.includes(pkg.current_version)) versions.unshift(pkg.current_version);
  if (parent === 'not identified') {
    for (const occurrence of pkg.dependency_occurrences || []) {
      if ((!target.manifest_path || !occurrence.manifest_path || occurrence.manifest_path === target.manifest_path)
          && occurrence.version && !versions.includes(occurrence.version)) versions.push(occurrence.version);
    }
  }
  const current = target.is_update && target.declared_constraint ? `${cell(target.declared_constraint)} (declared)` : cell(target.current_version);
  return `| ${cell(pkg.name)} | ${versions.length ? versions.map(cell).join(', ') : '—'} | ${fixes.length ? fixes.map(cell).join(', ') : 'N/A'} | \`${target.package}\`${target.prerelease_fallback ? ' (prerelease fallback)' : ''} | ${cell(target.manifest_path)} | ${current} | ${target.is_update ? 'N/A' : fixCandidates(target, pkg, fixes)} ` +
    `| ${cell(target.is_update ? target.suggested_constraint || target.compatible_version : target.compatible_version)} | ${cell(target.verification_status === 'SUCCESS' && typeof target.verified_version === 'string' && /^\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.-]+)?$/.test(target.verified_version) ? target.verified_version : null)} | ${cell(target.latest_available)} ` +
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
    'Fix candidates are suggestions; individual advisory fixes may leave other findings open. Verification status describes dependency resolution.\n\n' +
    '| Vulnerable Package | Vulnerable Version | Advisory Fixes | Parent / Upgrade Package | Context | Parent Current | Fix Candidates | Parent Update Suggestion | Parent Verified Version | Parent Latest Available | Is Optional Update | Verification Status |\n' +
    '|---|---|---|---|---|---|---|---|---|---|---|---|\n' +
    `${rows.map(({ target, plan }) => row(target, plan)).join('\n')}\n\n` +
    '<details>\n<summary>Column reference</summary>\n\n' +
    '| Column | Meaning |\n|---|---|\n' +
    `${COLUMN_DETAILS.map(([name, meaning]) => `| ${name} | ${meaning} |`).join('\n')}\n\n</details>\n\n`;
}

module.exports = { buildUpgradeOptionsSection };
