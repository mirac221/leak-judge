// Claude Code hook handler. SKILL.md registers it; it does nothing until "lj.mjs on" enables it.
//   prompt  UserPromptSubmit  remembers when the user's message arrived
//   pre     PreToolUse        refuses to write a live secret into a file that is not git-ignored (with the file
//                             tools or from a shell), and git commit / push / add -f that would carry one
//   stop    Stop (sync)       scans the files changed this turn; exits 2 (the agent keeps working) on a leak
//   judge   Stop (async)      the model judge reviews risky changes in the background; wakes the agent only on a LEAK
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  appendLog, buildPacket, changedSince, clip, gate, interruptMessage, isJudgeCommand, loadConfig, readJSON,
  readStdin, riskyFiles, runJudge, sessionFile, writeJSON,
} from './lib.mjs';
import { classify, formatReport, git, gitRoot, isIgnored, isTracked, rank, scanProject, scanText } from './scan.mjs';
import { gitCalls, pushTarget, resolvePath, textWrites } from './shell.mjs';

const deny = (reason) => {
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } }));
};

function applyEdit(before, input) {
  let t = before;
  const edits = Array.isArray(input.edits) ? input.edits : [{ old_string: input.old_string, new_string: input.new_string, replace_all: input.replace_all }];
  for (const e of edits) {
    if (typeof e.new_string !== 'string') continue;
    if (e.old_string && t.includes(e.old_string)) t = e.replace_all ? t.split(e.old_string).join(e.new_string) : t.replace(e.old_string, () => e.new_string);
    else t += `\n${e.new_string}`;
  }
  return t;
}

// Denies the tool call if this file would end up holding a leak it doesn't hold yet. True when it denied.
function checkWrite(proj, abs, makeAfter, cfg) {
  const rel = path.relative(proj, abs).replace(/\\/g, '/');
  if (rel.startsWith('..')) return false; // outside the project: not ours to judge
  let before = '';
  try { before = fs.readFileSync(abs, 'utf8'); } catch {}
  const after = makeAfter(before);
  const cls = classify(rel, after);
  const envIgnored = cls.env && !isTracked(proj, rel) && isIgnored(proj, rel);
  const opts = { cls, kinds: ['secret', 'exposure'], envIgnored };
  const old = new Set(scanText(before, rel, opts).map((f) => f.fp));
  const fresh = scanText(after, rel, opts).filter((f) => !old.has(f.fp) && rank(f.severity) >= rank(cfg.fail_on));
  if (!fresh.length) return false;
  const list = fresh.map((f) => `- ${f.severity.toUpperCase()} ${rel}:${f.line} ${f.title}${f.secret ? ` (${f.secret})` : ''}\n  fix: ${f.fix}`).join('\n');
  appendLog(proj, { event: 'blocked_write', file: rel, findings: fresh.map(({ fix, ...f }) => f) });
  deny(`[leak-judge] Blocked: this write would put a secret where it leaks.\n${list}\nPut the value in a git-ignored .env file (or the host's secret store) and read it from an environment variable in server code. If the user pasted this key into the chat, tell them to rotate it. If it is a deliberate fake, add "leak-judge: allow" on that line.`);
  return true;
}

function preWrite(proj, input, cfg) {
  const ti = input.tool_input || {};
  const file = ti.file_path || ti.notebook_path;
  if (!file) return;
  checkWrite(proj, path.resolve(proj, file), (before) => (input.tool_name === 'Write' ? String(ti.content ?? '')
    : input.tool_name === 'NotebookEdit' ? `${before}\n${ti.new_source ?? ''}` : applyEdit(before, ti)), cfg);
}

const ENV_FILE = /(?:^|[\\/])\.env(?:\.[\w.-]+)?$/, ENV_SAMPLE = /\.env\.(?:example|sample|template)$/;
const changedFiles = (root) => [...(git(root, ['diff', '--name-only', 'HEAD']) || git(root, ['diff', '--name-only']) || '').split('\n'), ...(git(root, ['ls-files', '-o', '--exclude-standard']) || '').split('\n')].filter(Boolean);

function preShell(proj, input, cfg) {
  const cmd = String(input.tool_input?.command || '');
  const ps = input.tool_name === 'PowerShell';
  const cwd = input.cwd && fs.existsSync(input.cwd) ? input.cwd : proj;
  if (cfg.block_writes) {
    // echo KEY > config.js, cat <<EOF, Set-Content ... write a file just like the Write tool does
    for (const w of textWrites(cmd, ps)) if (checkWrite(proj, resolvePath(cwd, w.file), (before) => `${before}\n${w.text}`, cfg)) return;
  }
  if (!cfg.block_git || !/\bgit\b/i.test(cmd)) return;
  const kinds = ['secret', 'exposure'];
  const added = new Set(); // repos where this command also runs "git add"
  let blocking = [], push = false;
  for (const call of gitCalls(cmd, cwd, ps)) {
    const root = gitRoot(call.dir);
    if (!root) continue;
    if (call.sub === 'add' || call.sub === 'stage') {
      added.add(root);
      // git add -f .env, or git add -f . with an ignored .env in the folder: forces the secrets into the repo
      const files = call.args.filter((a) => !a.startsWith('-'));
      const forced = call.args.some((a) => /^(?:-[a-zA-Z]*f[a-zA-Z]*|--force)$/.test(a));
      const everything = !files.length || files.some((f) => /^(?:\.|\*|:\/)$/.test(f));
      if (forced && (files.some((f) => ENV_FILE.test(f) && !ENV_SAMPLE.test(f)) || (everything && fs.existsSync(path.join(call.dir, '.env'))))) {
        return deny('[leak-judge] Blocked: "git add -f" on a .env file forces your secrets into the repo. Commit a .env.example with placeholder values instead.');
      }
    } else if (call.sub === 'commit') {
      blocking.push(...scanProject(root, { scope: 'staged', failOn: cfg.fail_on, kinds }).blocking);
      // "git add . && git commit" and "git commit -a" stage after this hook runs: also check what is about to be staged.
      if (added.has(root) || call.args.some((a) => /^(?:-[a-zA-Z]*[aio][a-zA-Z]*|--all|--include|--only|--)$/.test(a))) {
        const files = changedFiles(root);
        if (files.length) blocking.push(...scanProject(root, { scope: 'files', files, failOn: cfg.fail_on, kinds }).blocking);
      }
    } else if (call.sub === 'push') {
      const target = pushTarget(call.args);
      if (!target) continue;
      push = true;
      blocking.push(...scanProject(root, { scope: 'push', failOn: cfg.fail_on, ...target }).blocking);
    }
  }
  const seen = new Set();
  blocking = blocking.filter((f) => !seen.has(f.fp) && seen.add(f.fp));
  if (!blocking.length) return;
  appendLog(proj, { event: push ? 'blocked_push' : 'blocked_commit', findings: blocking.map(({ fix, ...f }) => f) });
  deny(`[leak-judge] Blocked ${push ? 'push' : 'commit'}: it would publish a secret.\n${formatReport({ findings: blocking, blocking, scanned: 0, scope: push ? 'push' : 'staged', failOn: cfg.fail_on })}\n${push ? 'The secret is already in a local commit: remove it from the code, then rewrite that commit (git commit --amend, or an interactive rebase run by the user) before pushing, and rotate the key.' : 'Remove the secret from these files (read it from an env var), then commit again.'}`);
}

export async function main(mode, projArg) {
  if (process.env.LEAK_JUDGE_CHILD) return;
  let input = {};
  try { input = JSON.parse((await readStdin()) || '{}'); } catch {}
  const proj = projArg && !projArg.includes('${') && fs.existsSync(projArg) ? projArg : (input.cwd || process.cwd());
  const cfg = loadConfig(proj);
  if (!cfg.enabled) return;
  const sf = sessionFile(proj, input.session_id);
  const st = readJSON(sf, {});

  if (mode === 'prompt') {
    writeJSON(sf, { ...st, prompt_at: Date.now(), interrupts: 0, reported: [], skip_turn: isJudgeCommand(input.prompt || '') });
    return;
  }
  if (mode === 'pre') {
    try {
      if (/^(?:Write|Edit|MultiEdit|NotebookEdit)$/.test(input.tool_name) && cfg.block_writes) preWrite(proj, input, cfg);
      else if (/^(?:Bash|PowerShell|Monitor)$/.test(input.tool_name)) preShell(proj, input, cfg);
    } catch (e) { appendLog(proj, { event: 'hook_error', mode, error: String(e?.stack || e) }); }
    return;
  }
  if (mode !== 'stop' && mode !== 'judge') return;
  if (!st.prompt_at || st.skip_turn) return; // the activation turn, or a leak-judge command: nothing to check
  if ((st.interrupts || 0) >= cfg.max_interrupts) return appendLog(proj, { event: mode, decision: 'SKIPPED', why: `interrupt cap ${cfg.max_interrupts}` });
  const files = changedSince(proj, st.prompt_at);
  if (!files.length) return;

  if (mode === 'stop') {
    const res = scanProject(proj, { scope: 'files', files, failOn: cfg.fail_on });
    const reported = new Set(st.reported || []);
    const fresh = res.blocking.filter((f) => !reported.has(f.fp));
    appendLog(proj, { event: 'stop_scan', files: files.length, decision: fresh.length ? 'LEAK' : 'PASS', findings: res.findings.map(({ fix, ...f }) => f) });
    if (!fresh.length) return;
    const cur = readJSON(sf, {});
    writeJSON(sf, { ...cur, interrupts: (cur.interrupts || 0) + 1, reported: [...(cur.reported || []), ...fresh.map((f) => f.fp)] });
    process.stderr.write(interruptMessage({ scanner: fresh }));
    process.exitCode = 2;
    return;
  }

  // mode === 'judge' (async)
  if (!cfg.judge) return;
  const targets = riskyFiles(proj, files).slice(0, 40);
  if (!targets.length) return appendLog(proj, { event: 'judge', decision: 'SKIPPED', why: 'no money, AI, auth or secret code changed' });
  const scan = scanProject(proj, { scope: 'files', files, failOn: cfg.fail_on });
  if (scan.blocking.length) return appendLog(proj, { event: 'judge', decision: 'SKIPPED', why: 'scanner already blocking; judge runs after the fix' });
  const res = runJudge({ packet: buildPacket({ root: proj, files: targets, findings: scan.findings }), model: cfg.model, cwd: proj, maxTurns: cfg.max_turns, timeoutS: cfg.timeout_s });
  if (!res.ok) {
    appendLog(proj, { event: 'judge', decision: 'JUDGE_ERROR', error: res.error, ms: res.ms });
    const cur = readJSON(sf, {});
    if (!cur.error_reported) {
      writeJSON(sf, { ...cur, error_reported: true });
      process.stderr.write(`[leak-judge] The judge could not run, so money/AI logic in this turn was NOT reviewed (the scanner still ran): ${clip(res.error, 400)}\nTell the user once, briefly.\n`);
      process.exitCode = 2;
    }
    return;
  }
  const g = gate(res.verdict, { root: proj, scanner: scan.findings });
  const cur = readJSON(sf, {});
  const reported = new Set(cur.reported || []);
  const fresh = g.counted.filter((f) => !reported.has(`j:${f.file}:${f.category}:${f.line}`));
  appendLog(proj, { event: 'judge', decision: fresh.length ? 'LEAK' : 'PASS', judge_said: g.judge_said, ms: res.ms, cost_usd: res.cost_usd, files: targets, counted: g.counted, dropped: g.dropped, summary: g.summary });
  if (!fresh.length) return;
  writeJSON(sf, { ...cur, interrupts: (cur.interrupts || 0) + 1, reported: [...reported, ...fresh.map((f) => `j:${f.file}:${f.category}:${f.line}`)] });
  process.stderr.write(interruptMessage({ judge: fresh, model: cfg.model }));
  process.exitCode = 2;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) main(process.argv[2], process.argv[3]);
