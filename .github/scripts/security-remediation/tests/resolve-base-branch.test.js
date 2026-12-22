const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function resolveBranch(input, ref) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'resolve-base-'));
  try {
    const output = path.join(dir, 'output');
    const gh = path.join(dir, 'gh');
    fs.writeFileSync(gh, '#!/usr/bin/env bash\nprintf "%s\\n" default-branch\n', { mode: 0o755 });
    const scriptDir = path.join(__dirname, '..');
    execFileSync('bash', ['-c', 'PATH="$STUB_DIR:$PATH" exec bash ./resolve-base-branch.sh'], {
      cwd: scriptDir,
      env: {
        ...process.env,
        STUB_DIR: dir,
        INPUT_BASE_BRANCH: input,
        GITHUB_REF: ref,
        GITHUB_REPOSITORY: 'owner/repo',
        GITHUB_OUTPUT: output,
        // Lets WSL bash receive these variables and translate paths; ignored elsewhere.
        WSLENV: [process.env.WSLENV, 'STUB_DIR/p', 'GITHUB_OUTPUT/p', 'INPUT_BASE_BRANCH', 'GITHUB_REF',
          'GITHUB_REPOSITORY'].filter(Boolean).join(':'),
      },
    });
    return fs.readFileSync(output, 'utf8').trim();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('uses the branch running the workflow when no base branch is specified', () => {
  assert.equal(resolveBranch('', 'refs/heads/feature/security'), 'base_branch=feature/security');
});

test('explicit base branch overrides the workflow branch', () => {
  assert.equal(resolveBranch('release/1', 'refs/heads/feature/security'), 'base_branch=release/1');
});

test('uses the repository default when the workflow ref is not a branch', () => {
  assert.equal(resolveBranch('', 'refs/tags/v1'), 'base_branch=default-branch');
});
