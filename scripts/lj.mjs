#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  DEFAULTS, MODELS, SKILL_DIR, VERSION, appendLog, buildPacket, claudeBin, ensureStateDir, fullCheck, gate,
  interruptMessage, loadConfig, parseVerdict, readJSON, readLog, resolveCli, riskyFiles, saveConfig, stateDir, writeJSON,
} from './lib.mjs';
import { allowFile, formatReport, git, gitRoot, isGitRepo, listFiles, scanProject } from './scan.mjs';

const HELP = `leak-judge ${VERSION}: catches leaked AI tokens and secrets, keys shipped to the browser,
AI endpoints that burn credits, and payment flows that trust the client.

  lj.mjs scan [--all|--changed|--staged|--push|--history|--build] [--fail-on high] [--json] [--verbose]
        Deterministic scanner. No model, no network, free. Exit 1 when something blocks.
        default --all: every file git would commit, plus build output (dist/, .next/static ...) and .env files
        --staged   what "git commit" would record        --push     lines added by commits the remote lacks (--remote name)
        --history  every line ever committed (finds keys you deleted but never rotated)
  lj.mjs check [--all] [--model sonnet] [--json]
        Scanner plus the model judge on money, AI and auth code (needs the claude CLI). Default: files
        changed vs HEAD; --all: the whole project.
  lj.mjs on [--platform claude-code|other] [--model sonnet] [--no-judge] [--git-hooks]
        Turn live mode on for this project. Claude Code: the skill's hooks do the rest.
        --git-hooks also installs pre-commit and pre-push hooks (works with every app, and with humans).
  lj.mjs off                      Turn live mode off (git hooks stay until: lj.mjs git-hooks --remove)
  lj.mjs status                   Settings and the last results.
  lj.mjs set <key> <value>        model | judge on|off | fail-on critical|high|medium | max-interrupts | block-writes on|off | block-git on|off
  lj.mjs git-hooks [--remove]     Install (or remove) the pre-commit + pre-push hooks.
  lj.mjs allow <fingerprint>|path:<prefix>   Accept a finding (written to .leak-judge-allow; commit that file).
  lj.mjs packet [--all] [--files a,b]         Check mode without the claude CLI: write the judge packet, print the spawn message.
  lj.mjs gate --verdict <file>    Gate the verdict a judge subagent returned.
  lj.mjs doctor                   What's installed and which mode will run.`;

const argv = process.argv.slice(2);
const cmd = argv[0];
const opt = (k, d) => { const i = argv.indexOf(`--${k}`); return i > -1 && argv[i + 1] !== undefined && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const flag = (k) => argv.includes(`--${k}`);
const die = (m) => { console.error(`leak-judge: ${m}`); process.exit(1); };
const cwd = path.resolve(opt('dir', process.cwd()));
const proj = gitRoot(cwd) || cwd;
const say = (s = '') => console.log(s);

const onoff = (v) => { if (/^(on|true|1|yes)$/i.test(v)) return true; if (/^(off|false|0|no)$/i.test(v)) return false; die(`expected on|off, got "${v}"`); };
const checkModel = (m) => { if (m && !MODELS.includes(m) && !/^claude-[\w.-]+$/.test(m)) die(`unknown model "${m}". Use ${MODELS.join(' | ')} or a full claude-* id.`); };
const claudeOk = () => { const [bin, pre] = resolveCli(claudeBin()); const r = spawnSync(bin, [...pre, '--version'], { encoding: 'utf8', timeout: 15000, windowsHide: true }); return r.status === 0 ? r.stdout.trim() : null; };
const detectApp = () => (process.env.CLAUDECODE || process.env.CLAUDE_CODE_ENTRYPOINT ? 'claude-code'
  : process.env.CURSOR_TRACE_ID || process.env.CURSOR_AGENT ? 'cursor'
  : process.env.CODEX_SANDBOX || process.env.CODEX_HOME ? 'codex'
  : process.env.ANTIGRAVITY_CONVERSATION_ID ? 'antigravity' : null);

// ---------- git hooks ----------
const MARK = '# leak-judge hook';
function hooksDir() {
  const d = (git(proj, ['rev-parse', '--git-path', 'hooks']) || '').trim();
  return d ? path.resolve(proj, d) : null;
}
function gitHooks(remove) {
  if (!isGitRepo(proj)) return 'not a git repo: no git hooks';
  const dir = hooksDir();
  const script = path.join(SKILL_DIR, 'scripts', 'lj.mjs').replace(/\\/g, '/');
  const out = [];
  for (const [name, scope] of [['pre-commit', '--staged'], ['pre-push', '--push --hook "$1"']]) {
    const f = path.join(dir, name);
    const exists = fs.existsSync(f);
    const ours = exists && fs.readFileSync(f, 'utf8').includes(MARK);
    if (remove) { if (ours) { fs.rmSync(f); out.push(`removed ${name}`); } continue; }
    if (exists && !ours) { out.push(`skipped ${name}: you already have one. Add this line to it: node "${script}" scan ${scope} --quiet || exit 1`); continue; }
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(f, `#!/bin/sh\n${MARK} (remove with: node "${script}" git-hooks --remove)\nif command -v node >/dev/null 2>&1 && [ -f "${script}" ]; then\n  node "${script}" scan ${scope} --quiet || { echo "leak-judge blocked this ${name === 'pre-commit' ? 'commit' : 'push'}. Bypass only if you are sure: git ${name === 'pre-commit' ? 'commit' : 'push'} --no-verify"; exit 1; }\nfi\n`);
    fs.chmodSync(f, 0o755);
    out.push(`installed ${path.relative(proj, f) || f}`);
  }
  return out.join('\n');
}

// ---------- commands ----------
switch (cmd) {
  case 'scan': {
    const scope = ['staged', 'push', 'history', 'build', 'changed'].find(flag) || 'all';
    const failOn = opt('fail-on', loadConfig(proj).fail_on);
    let res;
    try {
      if (scope === 'changed') {
        const files = [...(git(proj, ['diff', '--name-only', 'HEAD']) || '').split('\n'), ...(git(proj, ['ls-files', '-o', '--exclude-standard']) || '').split('\n')].filter(Boolean);
        res = scanProject(proj, { scope: 'files', files, failOn });
      } else {
        // In the pre-push hook git says exactly what is being pushed: "<local ref> <sha> <remote ref> <sha>" on stdin, the remote in $1.
        const refs = argv.includes('--hook') ? fs.readFileSync(0, 'utf8').split('\n').map((l) => l.split(' ')[1]).filter((sha) => sha && !/^0+$/.test(sha)) : [];
        res = argv.includes('--hook') && !refs.length ? { root: proj, scope, scanned: 0, findings: [], blocking: [], failOn } // only deletes branches
          : scanProject(proj, { scope, failOn, refs, remote: opt('hook') || opt('remote') || null });
      }
    } catch (e) { die(e.message); }
    if (flag('json')) say(JSON.stringify(res, null, 2));
    else if (!(flag('quiet') && !res.blocking.length)) say(formatReport(res, { all: flag('verbose'), color: process.stdout.isTTY }));
    process.exitCode = res.blocking.length ? 1 : 0;
    break;
  }
  case 'check': {
    const model = opt('model'); checkModel(model);
    let files = null;
    if (!flag('all')) {
      files = [...(git(proj, ['diff', '--name-only', 'HEAD']) || '').split('\n'), ...(git(proj, ['ls-files', '-o', '--exclude-standard']) || '').split('\n')].filter(Boolean);
      if (!isGitRepo(proj) || !files.length) files = null; // nothing changed (or no git): check everything
    }
    const r = fullCheck(proj, { files, all: !files, model });
    appendLog(proj, { event: 'check', decision: r.decision, judged: r.judged_files.length, judge: r.judge && { decision: r.judge.decision, counted: r.judge.counted, dropped: r.judge.dropped, error: r.judge.error, ms: r.judge.ms } });
    if (flag('json')) { say(JSON.stringify({ decision: r.decision, scanner: r.scan.findings, judge: r.judge, judged_files: r.judged_files, error: r.judge?.error })); process.exitCode = r.decision === 'PASS' ? 0 : 1; break; }
    say(formatReport(r.scan));
    if (!r.judge) say(r.judged_files.length ? 'judge: off (lj.mjs set judge on)' : 'judge: nothing to review (no money, AI, auth or secret code in scope)');
    else if (r.judge.decision === 'JUDGE_ERROR') say(`judge: could not run: ${r.judge.error}`);
    else {
      say(`judge: ${r.judge.decision} after reviewing ${r.judged_files.length} file(s) in ${Math.round(r.judge.ms / 1000)}s${r.judge.cost_usd ? ` ($${r.judge.cost_usd.toFixed(3)})` : ''}${r.judge.dropped.length ? ` · ${r.judge.dropped.length} unproven finding(s) thrown out by the gate` : ''}`);
      if (r.judge.counted.length) say(interruptMessage({ judge: r.judge.counted }));
    }
    say(`\n[leak-judge] ${r.decision}`);
    process.exitCode = r.decision === 'PASS' ? 0 : 1;
    break;
  }
  case 'on': {
    const cfg = loadConfig(proj);
    const model = opt('model', cfg.model); checkModel(model);
    const platform = opt('platform', detectApp() || 'claude-code');
    saveConfig(proj, { ...cfg, enabled: true, platform, model, judge: flag('no-judge') ? false : cfg.judge, skill_dir: SKILL_DIR, version: VERSION });
    say(`leak-judge on for ${proj} (${platform}) · judge: ${flag('no-judge') || !cfg.judge ? 'off (scanner only)' : model}`);
    if (platform !== 'claude-code' || flag('git-hooks')) say(gitHooks(false));
    if (platform !== 'claude-code') say('No live hooks for this app yet: the git hooks block leaking commits and pushes, and "lj.mjs check" (or check mode in SKILL.md) reviews the code.');
    if (cfg.judge && !flag('no-judge') && !claudeOk()) say('WARNING: the claude CLI was not found, so the model judge cannot run. The scanner and all blocking still work. Fix: install Claude Code, or set LEAK_JUDGE_CLAUDE to its path. Or: lj.mjs set judge off');
    break;
  }
  case 'off': {
    const cfg = loadConfig(proj);
    saveConfig(proj, { ...cfg, enabled: false });
    say('leak-judge off. Git hooks (if installed) stay: lj.mjs git-hooks --remove');
    break;
  }
  case 'git-hooks': say(gitHooks(flag('remove'))); break;
  case 'set': {
    const [k, v] = argv.slice(1);
    const cfg = loadConfig(proj);
    const map = { model: () => { checkModel(v); cfg.model = v; }, judge: () => { cfg.judge = onoff(v); }, 'fail-on': () => { if (!['critical', 'high', 'medium', 'low'].includes(v)) die('fail-on: critical|high|medium|low'); cfg.fail_on = v; },
      'max-interrupts': () => { cfg.max_interrupts = Math.max(0, Number(v) || 0); }, 'block-writes': () => { cfg.block_writes = onoff(v); }, 'block-git': () => { cfg.block_git = onoff(v); },
      'max-turns': () => { cfg.max_turns = Number(v) || DEFAULTS.max_turns; }, 'timeout-s': () => { cfg.timeout_s = Number(v) || DEFAULTS.timeout_s; } };
    if (!map[k]) die(`unknown key "${k}". Keys: ${Object.keys(map).join(', ')}`);
    map[k](); saveConfig(proj, cfg); say(`${k} = ${v}`);
    break;
  }
  case 'allow': {
    const v = argv[1];
    if (!v || !(/^[a-f0-9]{10}$/.test(v) || v.startsWith('path:'))) die('give a 10-char fingerprint from the report, or path:<prefix>');
    fs.appendFileSync(allowFile(proj), `${fs.existsSync(allowFile(proj)) ? '' : '# leak-judge allowlist: fingerprints or path: prefixes. Commit this file.\n'}${v}${opt('why') ? `  # ${opt('why')}` : ''}\n`);
    say(`allowed ${v} in .leak-judge-allow`);
    break;
  }
  case 'status': {
    const cfg = loadConfig(proj);
    const log = readLog(proj);
    const n = (e, d) => log.filter((r) => r.event === e && (!d || r.decision === d)).length;
    say(`leak-judge ${VERSION} · ${cfg.enabled ? 'ON' : 'off'} · ${cfg.platform || 'no platform'} · judge ${cfg.judge ? cfg.model : 'off'} · blocks at ${cfg.fail_on}+`);
    say(`blocked writes ${n('blocked_write')} · blocked commits ${n('blocked_commit')} · blocked pushes ${n('blocked_push')} · turn scans ${n('stop_scan')} (${n('stop_scan', 'LEAK')} leak) · judge runs ${n('judge', 'PASS') + n('judge', 'LEAK')} (${n('judge', 'LEAK')} leak, ${n('judge', 'JUDGE_ERROR')} errors)`);
    const cost = log.reduce((s, r) => s + (r.cost_usd || 0), 0);
    if (cost) say(`judge cost so far: $${cost.toFixed(3)}`);
    for (const r of log.slice(-5)) say(`  ${r.at} ${r.event} ${r.decision || ''} ${r.file || ''}${r.why ? ` (${r.why})` : ''}${r.error ? ` ${r.error}` : ''}`);
    const hd = isGitRepo(proj) && hooksDir();
    say(`git hooks: ${hd && fs.existsSync(path.join(hd, 'pre-commit')) && fs.readFileSync(path.join(hd, 'pre-commit'), 'utf8').includes(MARK) ? 'installed' : 'not installed'}`);
    break;
  }
  case 'packet': {
    const files = opt('files') ? opt('files').split(',') : flag('all') || !isGitRepo(proj) ? listFiles(proj)
      : [...(git(proj, ['diff', '--name-only', 'HEAD']) || '').split('\n'), ...(git(proj, ['ls-files', '-o', '--exclude-standard']) || '').split('\n')].filter(Boolean);
    const targets = riskyFiles(proj, files).slice(0, 60);
    const scan = scanProject(proj, { scope: 'files', files });
    ensureStateDir(proj);
    const p = path.join(stateDir(proj), 'packet.md');
    fs.writeFileSync(p, buildPacket({ root: proj, files: targets, findings: scan.findings }));
    say(formatReport(scan));
    say(`\nSpawn a FRESH subagent (never a fork) with read-only tools and exactly this message:\n\n---\nYou are the leak judge. Read ${p} and follow it exactly. Only read and search; never edit or run anything. Your final message is the verdict JSON and nothing else.\n---\n\nSave its reply to a file, then: node "${path.join(SKILL_DIR, 'scripts', 'lj.mjs')}" gate --verdict <file>`);
    break;
  }
  case 'gate': {
    const f = opt('verdict') || die('--verdict <file>');
    const g = gate(parseVerdict(fs.readFileSync(f, 'utf8')), { root: proj, scanner: scanProject(proj, { scope: 'all' }).findings });
    appendLog(proj, { event: 'judge', mode: 'check', decision: g.decision, counted: g.counted, dropped: g.dropped, summary: g.summary });
    if (g.decision === 'JUDGE_ERROR') die('the verdict is not valid JSON in the schema (references/verdict.schema.json). Ask the judge to output only the JSON.');
    say(g.counted.length ? interruptMessage({ judge: g.counted }) : '[leak-judge] PASS');
    if (g.dropped.length) say(`(${g.dropped.length} finding(s) thrown out: ${g.dropped.map((d) => `${d.file}:${d.line} ${d.dropped_because.join(', ')}`).join('; ')})`);
    process.exitCode = g.counted.length ? 1 : 0;
    break;
  }
  case 'doctor': {
    const c = claudeOk();
    const app = detectApp();
    const cfg = loadConfig(proj);
    say(`leak-judge ${VERSION} · node ${process.versions.node}${Number(process.versions.node.split('.')[0]) < 18 ? ' (TOO OLD: need 18+)' : ''}`);
    say(`project: ${proj}${isGitRepo(proj) ? ' (git)' : ' (no git: commit/push blocking unavailable)'}`);
    say(`app: ${app || 'not detected'} · claude CLI (model judge): ${c || 'not found'}`);
    say(`state: ${cfg.enabled ? 'ON' : 'off'}`);
    say(app === 'claude-code' || !app ? 'next: lj.mjs on --platform claude-code [--model sonnet] [--git-hooks]' : `next: lj.mjs on --platform ${app} (installs git hooks; use check mode for the judge)`);
    break;
  }
  case undefined: case 'help': case '--help': case '-h': say(HELP); break;
  default: die(`unknown command "${cmd}"\n\n${HELP}`);
}
