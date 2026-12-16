// Upgrade options table for packages needing an upgrade, with collapsed column definitions.


const COLUMN_DETAILS = [
  ['Vulnerable Package', 'Package identified by the vulnerability finding'],
  ['Vulnerable Version', 'Resolved vulnerable package version, if uniquely identified'],
  ['Advisory Fixes', 'Reported patched versions from the advisories; different ranges may require different fixes'],
  ['Parent / Upgrade Package', 'Direct dependency to upgrade; the vulnerable package itself for a direct upgrade'],
  ['Context', 'Dependency manifest or project file to which this upgrade recommendation applies'],
  ['Parent Current', 'Currently declared or resolved version of the upgrade package'],
  ['Parent Minimum Fix', 'Lowest candidate for the upgrade package expected to address the vulnerability'],
  ['Parent Compatible Version', 'Qualifying upgrade version satisfying the compatibility policy'],
  ['Parent Verified Version', 'Version that passed dependency resolution during verification; blank when not verified'],
  ['Parent Latest Available', 'Newest published stable version when independently available'],
  ['Is Optional Update', 'Yes when this is an optional non-vulnerable update rather than a vulnerability fix; blank otherwise'],
  ['Verification Status', 'SUCCESS, FAILED (candidates conflicted) or NOT VERIFIED (no candidate or the runner could not verify, e.g. missing tool or timeout); details are listed under the table'],
];

const cell = value => (value ? `\`${value}\`` : '—');

// Tool output can run to thousands of lines; keep a few error lines, each capped, so issues stay under GitHub's body limit.
function condenseNotes(notes, maxLines = 8, maxLength = 200) {
  return String(notes || '').split('\n')
    .map(line => line.replace(/^npm error ?/, '').trim())
    .filter(line => line && !/^npm warn/.test(line) && !/^at /.test(line))
    .slice(0, maxLines)
    .map(line => (line.length > maxLength ? `${line.slice(0, maxLength - 1)}…` : line));
}

function row(target, plan) {
  const pkg = plan.package;
  const fixes = [...new Set((pkg.vulnerabilities || []).map(v => v.first_patched).filter(Boolean))];
  return `| ${cell(pkg.name)} | ${cell(pkg.current_version)} | ${fixes.length ? fixes.map(cell).join(', ') : '—'} | \`${target.package}\`${target.prerelease_fallback ? ' (prerelease fallback)' : ''} | ${cell(target.manifest_path)} | ${cell(target.current_version)} | ${cell(target.minimum_fixed_version)} ` +
    `| ${cell(target.compatible_version)} | ${cell(target.verified_version)} | ${cell(target.latest_available)} ` +
    `| ${target.is_update ? 'Yes' : ''} | ${target.verification_status || '—'} |`;
}

function failureNotes(targets) {
  const failed = targets.filter(target => ['FAILED', 'NOT VERIFIED'].includes(target.verification_status));
  if (failed.length === 0) return '';
  const lines = failed.map(target => {
    const notes = condenseNotes(target.verification_notes);
    return [`- \`${target.package}\` (${target.verification_status}): ${notes.length === 1 ? notes[0] : (notes.length ? '' : 'no details were captured.')}`.trimEnd(),
      ...(notes.length > 1 ? notes.map(note => `  - ${note}`) : [])].join('\n');
  });
  return `**Verification notes**\n\n${lines.join('\n')}\n\n`;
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

  return '## Dependency Compatibility Analysis\n\n' +
    'Each row links a vulnerable package to a proposed direct upgrade. Parent version and verification columns describe the upgrade package. ' +
    'Recommendations prioritize the minimum version that resolves the identified vulnerabilities and passes dependency compatibility validation.\n\n' +
    '| Vulnerable Package | Vulnerable Version | Advisory Fixes | Parent / Upgrade Package | Context | Parent Current | Parent Minimum Fix | Parent Compatible Version | Parent Verified Version | Parent Latest Available | Is Optional Update | Verification Status |\n' +
    '|---|---|---|---|---|---|---|---|---|---|---|---|\n' +
    `${rows.map(({ target, plan }) => row(target, plan)).join('\n')}\n\n` +
    failureNotes(targets) +
    '<details>\n<summary>Column reference</summary>\n\n' +
    '| Column | Meaning |\n|---|---|\n' +
    `${COLUMN_DETAILS.map(([name, meaning]) => `| ${name} | ${meaning} |`).join('\n')}\n\n</details>\n\n`;
}

module.exports = { buildUpgradeOptionsSection };
