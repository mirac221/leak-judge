// Shared plumbing: config and state, the judge's packet, the judge runner, and the gate.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { git, isGitRepo, listFiles, maskSecrets, rank, scanProject } from './scan.mjs';

export const SKILL_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const VERSION = '0.2.1';
export const MODELS = ['sonnet', 'opus', 'haiku', 'fable', 'inherit'];
export const DEFAULTS = {
  enabled: false,
  platform: null,
  judge: true,          // false: scanner only (free, instant, no model)
  runner: 'claude',
  model: 'sonnet',
  fail_on: 'high',      // scanner findings at or above this block
  max_interrupts: 2,    // per user message
  max_turns: 30,
  timeout_s: 540,
  block_writes: true,   // PreToolUse: refuse to write a live secret into a non-ignored file
  block_git: true,      // PreToolUse: refuse git commit / push that carries a secret
};

// ---------- state ----------

export const stateDir = (proj) => path.join(proj, '.leak-judge');
export function readJSON(file, fallback) { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } }
export function writeJSON(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2));
  fs.renameSync(tmp, file);
}
export function ensureStateDir(proj) {
  const d = stateDir(proj);
  fs.mkdirSync(d, { recursive: true });
  const gi = path.join(d, '.gitignore');
  if (!fs.existsSync(gi)) fs.writeFileSync(gi, '*\n'); // the state folder ignores itself
  return d;
}
export const loadConfig = (proj) => ({ ...DEFAULTS, ...readJSON(path.join(stateDir(proj), 'config.json'), {}) });
export function saveConfig(proj, cfg) { ensureStateDir(proj); writeJSON(path.join(stateDir(proj), 'config.json'), cfg); }
export const sessionFile = (proj, id) => path.join(stateDir(proj), 'sessions', `${String(id || 'default').replace(/[^\w.-]/g, '_')}.json`);
export function appendLog(proj, rec) {
  ensureStateDir(proj);
  fs.appendFileSync(path.join(stateDir(proj), 'log.jsonl'), `${JSON.stringify({ at: new Date().toISOString(), ...rec })}\n`);
}
export function readLog(proj) {
  try { return fs.readFileSync(path.join(stateDir(proj), 'log.jsonl'), 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)); } catch { return []; }
}
export const clip = (s, n) => { s = String(s ?? ''); return s.length > n ? `${s.slice(0, n)}… [${s.length - n} more chars]` : s; };
export const readStdin = () => new Promise((resolve) => {
  let s = '';
  if (process.stdin.isTTY) return resolve('');
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => { s += d; }).on('end', () => resolve(s)).on('error', () => resolve(s));
});
export const isJudgeCommand = (t) => /(^|[\s>])[/$@]?leak-judge(:leak-judge)?\b/.test(String(t).slice(0, 300));

// Files changed since a moment (mtime), tracked or not, never ignored ones (except root .env files).
export function changedSince(root, sinceMs) {
  const out = [];
  const envs = ['.env', '.env.local', '.env.production', '.env.development', '.env.prod'].filter((n) => fs.existsSync(path.join(root, n)));
  for (const rel of [...listFiles(root), ...envs]) {
    try { if (fs.statSync(path.join(root, rel)).mtimeMs >= sinceMs - 1000) out.push(rel); } catch {}
  }
  return [...new Set(out)];
}

// Does this change touch money, AI, auth or secrets? Only then is the model judge worth its cost.
const RISKY = /stripe|paypal|iyzi|paddle|lemonsqueezy|razorpay|mollie|checkout|payment|refund|invoice|subscription|webhook|coupon|credits?\b|price|amount|openai|anthropic|gemini|groq|mistral|openrouter|replicate|huggingface|ollama|llm|completion|messages\.create|generateText|streamText|api[_-]?key|secret|token|password|auth|session|jwt|supabase|firebase/i;
export function riskyFiles(root, files) {
  return files.filter((rel) => {
    if (!/\.(?:[cm]?[jt]sx?|py|rb|go|php|java|kt|cs|rs|vue|svelte|astro)$/.test(rel)) return false;
    try { return RISKY.test(fs.readFileSync(path.join(root, rel), 'utf8').slice(0, 200000)); } catch { return false; }
  });
}

// ---------- packet ----------

export function projectMap(root, max = 160) {
  const files = listFiles(root).filter((f) => !/(?:^|\/)(?:node_modules|\.git)\//.test(f));
  const dirs = new Map();
  for (const f of files) { const d = f.split('/').slice(0, 2).join('/'); dirs.set(d, (dirs.get(d) || 0) + 1); }
  return [...dirs.entries()].slice(0, max).map(([d, n]) => (n > 1 ? `${d}/ (${n})` : d)).join('\n');
}

export const defang = (s) => String(s ?? '').replace(/(<<<|>>>)\s*(FILES|SCANNER|DIFF|MAP)\b/g, '$1 $2').replace(/\b(FILES|SCANNER|DIFF|MAP)\s*(>>>)/g, '$1 $2');
const fence = (tag, body) => `<<<${tag}\n${defang(body)}\n${tag}>>>`;

export function diffFor(root, files, budget = 60000) {
  let out = '';
  const tracked = isGitRepo(root) ? new Set((git(root, ['ls-files']) || '').split('\n').filter(Boolean)) : new Set();
  for (const rel of files) {
    if (out.length > budget) { out += `\n… (more files not shown; open them yourself)\n`; break; }
    let body = null;
    if (tracked.has(rel) && git(root, ['rev-parse', '--verify', 'HEAD']) !== null) body = git(root, ['diff', '--no-color', 'HEAD', '--', rel]);
    if (!body) {
      try { body = `+++ ${rel} (new or untracked, full contents)\n${fs.readFileSync(path.join(root, rel), 'utf8').split('\n').map((l, i) => `${String(i + 1).padStart(4)}  ${l}`).join('\n')}`; } catch { continue; }
    }
    out += `${maskSecrets(clip(body, 20000))}\n`;
  }
  return out;
}

export function buildPacket({ root, files, findings }) {
  const brief = fs.readFileSync(path.join(SKILL_DIR, 'references', 'judge-brief.md'), 'utf8');
  const scanner = findings.length
    ? findings.map((f) => `${f.severity.toUpperCase()} ${f.file}:${f.line} ${f.title} [${f.rule}]`).join('\n')
    : '(nothing)';
  return [
    brief,
    '',
    '# Your case',
    `Project root: ${root}`,
    '',
    fence('FILES', files.join('\n') || '(none)'),
    '',
    fence('SCANNER', scanner),
    '',
    fence('DIFF', diffFor(root, files) || '(empty)'),
    '',
    fence('MAP', projectMap(root)),
    '',
    'Now review. Read the files, follow the helpers, and answer with the verdict JSON only.',
  ].join('\n');
}

// ---------- judge ----------

/**
 * What to start for a CLI name or path: [program, leading args]. On Windows an npm-installed CLI is a .cmd shim, and
 * Node can't start one without a shell (ENOENT by name, EINVAL by path), while a shell would mangle the packet.
 * So this runs what the shim points to. A path to a .js file works too, on every system.
 */
export function resolveCli(bin, dirs = (process.env.PATH || '').split(path.delimiter)) {
  if (/\.[cm]?js$/i.test(bin)) return [process.execPath, [bin]];
  if (process.platform !== 'win32') return [bin, []];
  let shim = /\.(?:cmd|bat)$/i.test(bin) ? bin : null;
  if (!shim && !/[\\/]/.test(bin)) {
    for (const d of dirs.filter(Boolean)) {
      if (fs.existsSync(path.join(d, `${bin}.exe`))) break; // a real program: Node finds it by itself
      if (fs.existsSync(path.join(d, `${bin}.cmd`))) { shim = path.join(d, `${bin}.cmd`); break; }
    }
  }
  if (!shim) return [bin, []];
  let text = '';
  try { text = fs.readFileSync(shim, 'utf8'); } catch {}
  const target = [...text.matchAll(/"%(?:~dp0|dp0%)\\?([^"]+\.(?:[cm]?js|exe))"/gi)].map((m) => m[1]).filter((t) => !/^node\.exe$/i.test(t)).at(-1);
  if (!target) return [bin, []];
  const file = path.join(path.dirname(shim), target);
  return /\.exe$/i.test(file) ? [file, []] : [process.execPath, [file]];
}

export function claudeBin() {
  const c = [process.env.LEAK_JUDGE_CLAUDE, process.env.CLAUDE_CODE_EXECPATH].filter(Boolean).find((p) => fs.existsSync(p));
  return c || 'claude';
}

export function parseVerdict(text) {
  if (text && typeof text === 'object') return text;
  const s = String(text ?? '').trim().replace(/^```(?:json)?\s*/i, '').replace(/```\s*$/, '');
  try { return JSON.parse(s); } catch {}
  const a = s.indexOf('{'), b = s.lastIndexOf('}');
  if (a > -1 && b > a) { try { return JSON.parse(s.slice(a, b + 1)); } catch {} }
  return null;
}

export function runJudge({ packet, model, cwd, maxTurns = 30, timeoutS = 540 }) {
  const tools = 'Read,Grep,Glob'; // no web: the judge looks at code that may hold secrets
  const schema = JSON.stringify(readJSON(path.join(SKILL_DIR, 'references', 'verdict.schema.json')));
  const args = ['-p', ...(model && model !== 'inherit' ? ['--model', model] : []),
    '--tools', tools, '--allowedTools', tools, '--disallowedTools', 'mcp__*', '--strict-mcp-config',
    '--no-session-persistence', '--max-turns', String(maxTurns), '--output-format', 'json', '--json-schema', schema];
  const t0 = Date.now();
  const [bin, pre] = resolveCli(claudeBin());
  const run = spawnSync(bin, [...pre, ...args], {
    cwd, input: packet, encoding: 'utf8', maxBuffer: 1 << 28, timeout: timeoutS * 1000, windowsHide: true,
    env: { ...process.env, LEAK_JUDGE_CHILD: '1' },
  });
  const ms = Date.now() - t0;
  if (run.error) return { ok: false, ms, error: run.error.code === 'ENOENT' ? 'claude CLI not found (install Claude Code, or set LEAK_JUDGE_CLAUDE to its path). The scanner still runs.' : run.error.message };
  let out = null;
  try { out = JSON.parse(run.stdout); } catch {}
  if (Array.isArray(out)) out = out.findLast((e) => e.type === 'result') ?? out.at(-1);
  if (!out) return { ok: false, ms, error: `no JSON from the judge (exit ${run.status}): ${clip((run.stderr || run.stdout || '').trim(), 300)}` };
  const verdict = parseVerdict(out.structured_output ?? out.result);
  const meta = { ms, cost_usd: out.total_cost_usd, turns: out.num_turns };
  if (/authenticat|oauth|log ?in|api key/i.test(String(out.result || '')) && (out.is_error || !verdict)) {
    return { ok: false, ...meta, error: `the claude CLI isn't logged in (${clip(out.result, 120)}). Run "claude auth login", or use the scanner alone: lj.mjs set judge off` };
  }
  if (out.is_error || !verdict) return { ok: false, ...meta, error: `judge failed: ${clip(out.result || out.subtype || 'unparseable verdict', 300)}` };
  return { ok: true, verdict, ...meta };
}

// ---------- gate ----------
// The gate decides, not the judge. A finding interrupts only when its quote really is in the
// file near the line it names, the file is inside the project, it is critical or high, the judge
// is confident, and it comes with a concrete exploit.

const CATS = ['secret_exposure', 'client_exposure', 'payment_trust', 'payment_webhook', 'payment_authz', 'payment_error_handling', 'money_math', 'ai_cost_abuse', 'ai_prompt_injection', 'ai_data_leak', 'auth', 'other'];
// Subagents in check mode have no schema enforcement, so names drift ("ai-credit-burn", "payments-idor").
export function normCategory(c) {
  const k = String(c || '').toLowerCase().replace(/[^a-z]+/g, '_').replace(/^_|_$/g, '');
  if (CATS.includes(k)) return k;
  const map = [[/secret|key|token|credential/, 'secret_exposure'], [/client|browser|bundle|exposure/, 'client_exposure'], [/webhook/, 'payment_webhook'],
    [/idor|authz|owner|access/, 'payment_authz'], [/price|amount|trust/, 'payment_trust'], [/error|swallow/, 'payment_error_handling'], [/math|float|round|cent/, 'money_math'],
    [/cost|credit|burn|rate|abuse/, 'ai_cost_abuse'], [/inject/, 'ai_prompt_injection'], [/ai|llm|model|prompt/, 'ai_data_leak'], [/auth/, 'auth']];
  return (map.find(([re]) => re.test(k)) || [null, 'other'])[1];
}

const norm = (s) => String(s ?? '').normalize('NFKC').replace(/[`'"“”‘’]/g, '').replace(/\s+/g, ' ').trim();

export function gate(verdict, { root, scanner = [] }) {
  if (!verdict || typeof verdict !== 'object' || !Array.isArray(verdict.findings)) {
    return { decision: 'JUDGE_ERROR', counted: [], dropped: [], summary: 'no valid verdict JSON' };
  }
  const counted = [], dropped = [];
  for (const raw of verdict.findings) {
    const f = { ...raw, category: normCategory(raw.category), line: Number(raw.line) || 1, quote: maskSecrets(raw.quote), problem: maskSecrets(raw.problem || raw.title || ''), exploit: maskSecrets(raw.exploit), fix: maskSecrets(raw.fix) };
    const why = [];
    if (!['critical', 'high'].includes(f.severity)) why.push(`severity ${f.severity}`);
    if (!(Number(f.confidence) >= 0.7)) why.push(`confidence ${f.confidence} < 0.7`);
    if (String(f.exploit || '').trim().length < 20) why.push('no concrete exploit');
    const q = norm(raw.quote);
    if (q.length < 6) why.push('quote too short to check');
    const abs = path.resolve(root, String(f.file || ''));
    if (!abs.startsWith(path.resolve(root) + path.sep)) why.push('file outside the project');
    else {
      let text = null;
      try { text = fs.readFileSync(abs, 'utf8'); } catch { why.push('file not found'); }
      if (text !== null && q.length >= 6) {
        const lines = text.split('\n');
        // Prefer a quote that sits on one line; fall back to quotes that span up to 4 lines.
        let best = -1;
        for (const span of [1, 4]) {
          for (let i = 0; i < lines.length; i++) {
            if (!norm(lines.slice(i, i + span).join(' ')).includes(q)) continue;
            if (span > 1 && norm(lines.slice(i + 1, i + span).join(' ')).includes(q)) continue; // starts later
            if (best < 0 || Math.abs(i + 1 - f.line) < Math.abs(best + 1 - f.line)) best = i;
          }
          if (best >= 0) break;
        }
        if (best < 0) why.push('quote not found in the file');
        else if (Math.abs(best + 1 - f.line) > 15) why.push(`quote is at line ${best + 1}, not near ${f.line}`);
        else f.line = best + 1;
      }
    }
    f.file = path.relative(root, abs).replace(/\\/g, '/');
    const dup = scanner.find((s) => s.file === f.file && Math.abs(s.line - f.line) <= 2 && rank(s.severity) >= rank(f.severity));
    if (!why.length && dup) why.push(`already reported by the scanner (${dup.rule})`);
    if (why.length) dropped.push({ ...f, dropped_because: why }); else counted.push(f);
  }
  return {
    decision: counted.length ? 'LEAK' : 'PASS',
    judge_said: verdict.verdict,
    reviewed: Array.isArray(verdict.reviewed) ? verdict.reviewed : [],
    summary: maskSecrets(verdict.summary || ''),
    counted, dropped,
  };
}

// ---------- messages ----------

export function interruptMessage({ scanner = [], judge = [], model = '' }) {
  const lines = ['[leak-judge] LEAK'];
  if (scanner.length) {
    lines.push('', 'Scanner (deterministic, certain matches):');
    for (const f of scanner) lines.push(`- ${f.severity.toUpperCase()} ${f.file}:${f.line} ${f.title}${f.secret ? ` (${f.secret})` : ''}\n  fix: ${f.fix}`);
  }
  if (judge.length) {
    lines.push('', `Judge${model ? ` (${model})` : ''}, every quote checked against the file:`);
    for (const f of judge) lines.push(`- ${f.severity.toUpperCase()} ${f.file}:${f.line} [${f.category}] ${f.problem}\n  exploit: ${f.exploit}\n  fix: ${f.fix}`);
  }
  lines.push('', 'Now: 1) tell the user plainly what leaks and how it could be abused, 2) fix it, 3) if a real key was ever saved, committed, pushed or deployed, tell the user to ROTATE it: deleting it from the code does not un-leak it. If you have hard evidence a finding is wrong, show the user that evidence; never ignore a finding silently. A deliberate exception goes in .leak-judge-allow with the user\'s OK.');
  return `${lines.join('\n')}\n`;
}

export function fullCheck(root, { files = null, all = false, cfg = loadConfig(root), model = null, judge = true } = {}) {
  const scan = all || !files ? scanProject(root, { scope: 'all', failOn: cfg.fail_on }) : scanProject(root, { scope: 'files', files, failOn: cfg.fail_on });
  const scope = files || listFiles(root);
  const targets = riskyFiles(root, scope).slice(0, 60);
  let j = null;
  if (judge && cfg.judge && targets.length) {
    const res = runJudge({ packet: buildPacket({ root, files: targets, findings: scan.findings }), model: model || cfg.model, cwd: root, maxTurns: cfg.max_turns, timeoutS: cfg.timeout_s });
    j = res.ok ? { ...gate(res.verdict, { root, scanner: scan.findings }), ms: res.ms, cost_usd: res.cost_usd } : { decision: 'JUDGE_ERROR', error: res.error, ms: res.ms, counted: [], dropped: [] };
  }
  const decision = scan.blocking.length || j?.counted?.length ? 'LEAK' : j?.decision === 'JUDGE_ERROR' ? 'JUDGE_ERROR' : 'PASS';
  return { decision, scan, judge: j, judged_files: targets };
}

export { rank };
