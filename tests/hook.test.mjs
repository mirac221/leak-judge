// The live hook and the git hooks, end to end, in throwaway repos.   node --test tests/
import { after, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { fakeKeys } from '../evals/fakekeys.mjs';
import { resolveCli } from '../scripts/lib.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const K = fakeKeys();
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'lj-hook-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const git = (cwd, ...a) => spawnSync('git', a, { cwd, encoding: 'utf8' });
const put = (d, f, text) => { fs.mkdirSync(path.dirname(path.join(d, f)), { recursive: true }); fs.writeFileSync(path.join(d, f), text); };
let n = 0;
function repo({ on = true } = {}) {
  const d = path.join(tmp, `r${n++}`);
  fs.mkdirSync(d);
  git(d, 'init', '-q', '-b', 'main');
  for (const [k, v] of [['user.email', 't@example.com'], ['user.name', 't'], ['core.autocrlf', 'false'], ['commit.gpgsign', 'false']]) git(d, 'config', k, v);
  put(d, '.gitignore', '.env\n.leak-judge/\n');
  if (on) put(d, '.leak-judge/config.json', '{"enabled":true}');
  put(d, 'README.md', 'hi\n');
  git(d, 'add', '-A'); git(d, 'commit', '-qm', 'init');
  return d;
}
const fwd = (p) => p.replace(/\\/g, '/');
const blocked = (d, tool_name, command) => new Promise((resolve) => {
  const p = spawn(process.execPath, [path.join(ROOT, 'scripts/hook.mjs'), 'pre', d], { stdio: ['pipe', 'pipe', 'ignore'] });
  let out = '';
  p.stdout.on('data', (c) => { out += c; });
  p.on('close', () => resolve(/"permissionDecision":"deny"/.test(out)));
  p.stdin.end(JSON.stringify({ tool_name, tool_input: { command }, cwd: d }));
});
// All at once: every call is its own process.
async function expect(d, tool, want, commands) {
  const got = await Promise.all(commands.map((c) => blocked(d, tool, c)));
  commands.forEach((c, i) => assert.equal(got[i], want, `${tool} should ${want ? 'block' : 'allow'}: ${c}`));
}

describe('live hook', { concurrency: 3 }, () => {
  test('commits are checked in every shell and spelling', async () => {
    const d = repo();
    put(d, 'a.js', `const k = "${K.ANTHROPIC}";\n`); git(d, 'add', 'a.js');
    await expect(d, 'Bash', true, ['git commit -m x', 'git -c user.name=x commit -m x', 'git --no-pager commit -m x', 'git.exe commit -m x', 'bash -c "git commit -m x"']);
    await expect(d, 'PowerShell', true, ['git commit -m x', '& git commit -m "x"', 'if ($true) { git commit -m x }']);
    await expect(d, 'Bash', false, ['git status', 'echo "git commit"', 'git log --grep commit']);
  });

  test('commits in another repo are checked there', async () => {
    const here = repo(), other = repo({ on: false });
    put(other, 'b.js', `const k = "${K.STRIPE_LIVE}";\n`); git(other, 'add', 'b.js');
    await expect(here, 'Bash', true, [`cd "${fwd(other)}" && git commit -m x`, `git -C "${fwd(other)}" commit -m x`]);
    await expect(here, 'PowerShell', true, [`Set-Location "${other}"; git commit -m x`]);
    await expect(here, 'Bash', false, [`(cd "${fwd(other)}" && git status) && git commit -m x`]); // a subshell's cd doesn't leak out
  });

  test('add + commit in one go, and forced .env files', async () => {
    const d = repo();
    put(d, 'c.js', `const k = "${K.OPENAI}";\n`);
    await expect(d, 'Bash', false, ['git commit -m x']); // nothing staged yet
    await expect(d, 'Bash', true, ['git add . && git commit -m x']);
    fs.rmSync(path.join(d, 'c.js')); put(d, '.env', `OPENAI_API_KEY=${K.OPENAI}\n`);
    await expect(d, 'Bash', false, ['git add . && git commit -m x']); // an ignored .env is fine
    await expect(d, 'Bash', true, ['git add -f .env']);
    await expect(d, 'PowerShell', true, ['git add -Af .']);
  });

  test('a shell cannot write what the Write tool may not', async () => {
    const d = repo();
    const code = `export const key = "${K.OPENAI}"`, env = `echo 'OPENAI_API_KEY=${K.OPENAI}' >> .env`;
    await expect(d, 'Bash', true, [`echo '${code}' > config.js`, `cat > config.js <<'EOF'\n${code}\nEOF`]);
    await expect(d, 'PowerShell', true, [`@'\n${code}\n'@ | Set-Content -Path config.js`]);
    await expect(d, 'Bash', false, [env, `${env} && echo 'const k = process.env.OPENAI_API_KEY' > config.js`,
      `curl -H "Authorization: Bearer ${K.OPENAI}" https://api.openai.com/v1/models > models.json`]); // the reply is written, not the key
  });

  test('PowerShell UTF-16 files are text, not binaries', async () => {
    const d = repo();
    put(d, 'keys.txt', Buffer.from(`\ufeffKEY=${K.ANTHROPIC}\r\n`, 'utf16le')); git(d, 'add', '-A');
    await expect(d, 'Bash', true, ['git commit -m x']);
    git(d, 'commit', '-qm', 'x');
    await expect(d, 'Bash', true, ['git push']);
  });
});

test('git hooks: real commits and pushes', () => {
  const d = repo({ on: false }), origin = path.join(tmp, 'origin.git'), mirror = path.join(tmp, 'mirror.git');
  for (const b of [origin, mirror]) git(tmp, 'init', '-q', '--bare', b);
  git(d, 'remote', 'add', 'origin', origin); git(d, 'remote', 'add', 'public', mirror);
  const lj = (...a) => spawnSync(process.execPath, [path.join(ROOT, 'scripts/lj.mjs'), ...a], { cwd: d, encoding: 'utf8' });
  assert.match(lj('git-hooks').stdout, /pre-push/);
  assert.equal(git(d, 'push', '-q', 'origin', 'main').status, 0, 'a clean push goes through');
  put(d, 'k.js', `const k = "${K.GITHUB}";\n`); git(d, 'add', '-A');
  assert.notEqual(git(d, 'commit', '-qm', 'k').status, 0, 'pre-commit blocks');
  git(d, 'switch', '-qc', 'feature'); git(d, 'commit', '-qm', 'k', '--no-verify'); git(d, 'switch', '-q', 'main');
  assert.equal(git(d, 'push', '-q', 'origin', 'main').status, 0, 'main is still clean');
  assert.notEqual(git(d, 'push', '-q', 'origin', 'feature').status, 0, 'pushing a branch that is not checked out');
  assert.equal(git(d, 'push', '-q', '--no-verify', 'origin', 'feature').status, 0);
  assert.equal(git(d, 'push', '-q', 'origin', 'feature').status, 0, 'origin already has it');
  const pub = git(d, 'push', '-q', 'public', 'feature');
  assert.notEqual(pub.status, 0, 'a public mirror does not have it yet');
  assert.ok(!(pub.stdout + pub.stderr).includes(K.GITHUB), 'the key is never printed');
  // a key that exists only in the merge commit itself
  git(d, 'switch', '-qc', 'clean', 'main'); put(d, 'x.md', 'x\n'); git(d, 'add', '-A'); git(d, 'commit', '-qm', 'x');
  git(d, 'switch', '-q', 'main'); put(d, 'y.md', 'y\n'); git(d, 'add', '-A'); git(d, 'commit', '-qm', 'y');
  git(d, 'merge', '-q', '--no-ff', '--no-commit', 'clean'); put(d, 'm.js', `const s = "${K.STRIPE_LIVE}";\n`); git(d, 'add', '-A'); git(d, 'commit', '-qm', 'merge', '--no-verify');
  assert.match(git(d, 'push', 'origin', 'main').stdout + git(d, 'push', 'origin', 'main').stderr, /Stripe LIVE/);
  assert.equal(git(d, 'push', '-q', 'origin', '--delete', 'feature').status, 0, 'deleting a branch publishes nothing');
});

test('a history it cannot read is an error, never "clean"', () => {
  const d = path.join(tmp, 'empty'); fs.mkdirSync(d); git(d, 'init', '-q', '-b', 'main');
  const r = spawnSync(process.execPath, [path.join(ROOT, 'scripts/lj.mjs'), 'scan', '--push'], { cwd: d, encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /nothing was checked/);
});

test('the eval fixtures are complete and every planted bug is caught', () => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'evals/run.mjs')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout);
});

test('Windows: an npm-installed CLI is a .cmd shim, and gets started through what it points to', { skip: process.platform !== 'win32' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shim-'));
  const js = path.join(dir, 'node_modules', '@anthropic-ai', 'claude-code', 'cli.js');
  fs.mkdirSync(path.dirname(js), { recursive: true });
  fs.writeFileSync(js, 'console.log("2.0.0 (Claude Code)")');
  fs.writeFileSync(path.join(dir, 'claude.cmd'), '@ECHO off\r\nIF EXIST "%dp0%\\node.exe" (\r\n  SET "_prog=%dp0%\\node.exe"\r\n)\r\n"%_prog%"  "%dp0%\\node_modules\\@anthropic-ai\\claude-code\\cli.js" %*\r\n');
  for (const [file, pre] of [resolveCli('claude', [dir]), resolveCli(path.join(dir, 'claude.cmd'))]) {
    assert.deepEqual([file, pre], [process.execPath, [js]]);
    assert.match(spawnSync(file, [...pre, '--version'], { encoding: 'utf8' }).stdout, /Claude Code/);
  }
  assert.deepEqual(resolveCli('nope', [dir]), ['nope', []]);
  fs.rmSync(dir, { recursive: true, force: true });
});
