// Scores leak-judge on two fixture shops: one full of planted leaks and payment bugs, one clean.
//   node evals/run.mjs                     scanner only: free, instant, deterministic
//   node evals/run.mjs --judge --model sonnet   also run the LLM judge (needs the claude CLI; costs one run per shop)
// Fake keys are generated at run time (see fakekeys.mjs), so the repo never holds token-shaped strings.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { materialize } from './fakekeys.mjs';
import { scanProject, rank } from '../scripts/scan.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (k, d) => { const i = argv.indexOf(`--${k}`); return i > -1 && argv[i + 1] ? argv[i + 1] : d; };
const expected = JSON.parse(fs.readFileSync(path.join(HERE, 'expected.json'), 'utf8'));
let bad = 0;

for (const [fx, exp] of Object.entries(expected)) {
  const dir = materialize(path.join(HERE, 'fixtures', fx));
  const res = scanProject(dir);
  const shown = res.findings.filter((f) => rank(f.severity) >= rank('medium'));
  const hit = exp.scanner.filter((e) => shown.some((f) => f.rule === e.rule && f.file === e.file && f.severity === e.severity));
  const missed = exp.scanner.filter((e) => !hit.includes(e));
  const extra = shown.filter((f) => !exp.scanner.some((e) => e.rule === f.rule && e.file === f.file));
  console.log(`${fx}: scanner caught ${hit.length}/${exp.scanner.length} planted · ${extra.length} false alarm(s) at medium+ · ${res.scanned} files`);
  for (const m of missed) console.log(`  MISS   ${m.rule} in ${m.file} (${m.severity})`);
  for (const f of extra) console.log(`  EXTRA  ${f.rule} in ${f.file}:${f.line} (${f.severity}) ${f.snippet}`);
  bad += missed.length + extra.length;

  if (argv.includes('--judge')) {
    const lj = path.join(HERE, '..', 'scripts', 'lj.mjs');
    const r = spawnSync(process.execPath, [lj, 'check', '--all', '--model', opt('model', 'sonnet'), '--json'], { cwd: dir, encoding: 'utf8', env: { ...process.env, CLAUDECODE: '' }, maxBuffer: 1 << 26 });
    let out = null;
    try { out = JSON.parse(r.stdout); } catch {}
    if (!out || out.judge?.decision === 'JUDGE_ERROR') { console.log(`  judge: ERROR ${(out?.error || r.stderr || r.stdout).trim().split('\n').pop()}`); bad++; continue; }
    const flagged = out.judge?.counted?.map((f) => f.file) || [];
    const got = flagged.length ? 'LEAK' : 'PASS';
    const missing = exp.judge.must_flag.filter((f) => !flagged.includes(f));
    const ok = got === exp.judge.expect && !missing.length;
    console.log(`  judge: ${got} (expected ${exp.judge.expect}) flagged [${[...new Set(flagged)].join(', ')}] ${ok ? 'ok' : `MISS ${missing.join(', ')}`} · ${Math.round((out.judge?.ms || 0) / 1000)}s`);
    if (!ok) bad++;
  }
  fs.rmSync(dir, { recursive: true, force: true });
}
process.exitCode = bad ? 1 : 0;
