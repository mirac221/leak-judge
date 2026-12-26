// Fake keys, generated at run time. Nothing in this repo contains a string shaped like a real
// token, so secret scanners (GitHub push protection, provider partner programs) never fire on it.
// Fixtures carry placeholders like @@OPENAI@@; materialize() copies a fixture to a temp folder
// with real-shaped, random, worthless keys in their place.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

let seed = 0x5eed1e;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
const AL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const r = (n, set = AL) => Array.from({ length: n }, () => set[Math.floor(rnd() * set.length)]).join('');
const j = (...p) => p.join('');
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (payload) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}.${r(43, `${AL}_-`)}`;

export function fakeKeys() {
  seed = 0x5eed1e;
  return {
    ANTHROPIC: j('sk', '-ant-', 'api03-', r(93, `${AL}_-`), 'AA'),
    OPENAI: j('sk', '-proj-', r(156, `${AL}_-`)),
    STRIPE_LIVE: j('sk', '_live_', r(99)),
    STRIPE_TEST: j('sk', '_test_', r(99)),
    STRIPE_PK_LIVE: j('pk', '_live_', r(99)),
    WHSEC: j('wh', 'sec_', r(32)),
    GITHUB: j('gh', 'p_', r(36)),
    GROQ: j('gs', 'k_', r(52)),
    HF: j('h', 'f_', r(34)),
    GOOGLE: j('AI', 'za', r(35, `${AL}_-`)),
    DBPASS: r(22),
    SUPA_SERVICE: jwt({ iss: 'supabase', ref: 'abc', role: j('service', '_role'), iat: 1700000000, exp: 2000000000 }),
    SUPA_ANON: jwt({ iss: 'supabase', ref: 'abc', role: 'anon', iat: 1700000000, exp: 2000000000 }),
    GITLAB: j('gl', 'pat-', r(20, `${AL}_-`)),
    DIGITALOCEAN: j('do', 'p_v1_', r(64, '0123456789abcdef')),
    SHOPIFY: j('sh', 'pat_', r(32, '0123456789abcdef')),
    CLAUDE_LOGIN: j('sk', '-ant-', 'oat01-', r(93, `${AL}_-`), 'AA'),
    GEMINI: j('A', 'Q.', 'Ab8RN6', r(44, `${AL}_-`)),
    SUPA_SECRET: j('sb', '_secret_', r(22, `${AL}_-`), '_', r(8)),
    VERCEL: j('vc', 'p_', r(56)),
    CLOUDFLARE: j('cf', 'ut_', r(40), r(8, '0123456789abcdef')),
    PYPI: j('py', 'pi-', 'AgEIcHlwaS5vcmc', r(140, `${AL}_-`)),
    ROBLOX: j('_|WARN', 'ING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you.|_', r(300, '0123456789ABCDEF')),
    RANDOM: r(40),
  };
}

export const fill = (text, keys = fakeKeys()) => text.replace(/@@([A-Z_]+)@@/g, (m, k) => keys[k] ?? m);

export function materialize(src, { git = true } = {}) {
  const keys = fakeKeys();
  const dest = fs.mkdtempSync(path.join(os.tmpdir(), `lj-${path.basename(src)}-`));
  const copy = (a, b) => {
    fs.mkdirSync(b, { recursive: true });
    for (const e of fs.readdirSync(a, { withFileTypes: true })) {
      const pa = path.join(a, e.name), pb = path.join(b, e.name);
      if (e.isDirectory()) copy(pa, pb); else fs.writeFileSync(pb, fill(fs.readFileSync(pa, 'utf8'), keys));
    }
  };
  copy(src, dest);
  if (git) spawnSync('git', ['init', '-q'], { cwd: dest });
  return dest;
}
