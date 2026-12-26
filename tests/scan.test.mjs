// The scanner and the gate, with no model in the loop.   node --test tests/
// Keys are generated at run time (evals/fakekeys.mjs): this file holds nothing token-shaped.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FILE_RULES, LINE_RULES, PROJECT_RULES, classify, mask, maskSecrets, scanText, scanProject } from '../scripts/scan.mjs';
import { gate, normCategory } from '../scripts/lib.mjs';
import { fakeKeys, materialize } from '../evals/fakekeys.mjs';
import { fileURLToPath } from 'node:url';

const K = fakeKeys();
const rules = (text, rel = 'src/server/x.ts') => scanText(text, rel).map((f) => `${f.rule}:${f.severity}`);

test('AI provider keys are caught, and never printed whole', () => {
  for (const [k, rule] of [['ANTHROPIC', 'anthropic-key'], ['OPENAI', 'openai-key'], ['GROQ', 'groq-key'], ['HF', 'huggingface-token'], ['GOOGLE', 'google-ai-key'],
    ['GEMINI', 'gemini-auth-key'], ['CLAUDE_LOGIN', 'anthropic-key']]) {
    const f = scanText(`const key = "${K[k]}";`, 'src/server/ai.ts');
    assert.ok(f.some((x) => x.rule === rule), `${k} not caught`);
    for (const x of f) assert.ok(!JSON.stringify(x).includes(K[k]), `${k} leaked in the report`);
  }
});

test('platform tokens are caught, and never printed whole', () => {
  for (const [k, rule] of [['GITHUB', 'github-token'], ['GITLAB', 'gitlab-token'], ['DIGITALOCEAN', 'digitalocean-token'], ['SHOPIFY', 'shopify-token'], ['SUPA_SECRET', 'supabase-secret-key'],
    ['VERCEL', 'vercel-token'], ['CLOUDFLARE', 'cloudflare-token'], ['PYPI', 'pypi-token'], ['ROBLOX', 'roblox-cookie']]) {
    const f = scanText(`const token = "${K[k]}";`, 'src/server/deploy.ts');
    assert.ok(f.some((x) => x.rule === rule), `${k} not caught`);
    for (const x of f) assert.ok(!JSON.stringify(x).includes(K[k]), `${k} leaked in the report`);
  }
});

test('placeholders and fakes are not secrets', () => {
  for (const v of ['sk-ant-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'your-api-key-here', 'sk_test_' + 'x'.repeat(24), '<OPENAI_KEY>', '${OPENAI_API_KEY}', 'changeme']) {
    assert.deepEqual(rules(`const apiKey = "${v}";`), [], v);
  }
  assert.deepEqual(rules('const apiKey = process.env.OPENAI_API_KEY;'), []);
});

test('hardcoded secrets are caught whatever the naming style', () => {
  for (const name of ['apiKey', 'dbPassword', 'jwtSecret', 'openai_api_key', 'AWS_SECRET_ACCESS_KEY', 'secretAccessKey', 'client-secret', 'token']) {
    assert.match(rules(`{ "${name}": "${K.RANDOM}" }`).join(), /generic-secret:high/, name);
  }
});

test('names, labels and code next to the word "password" are not secrets', () => {
  for (const line of ['passwordField: "currentPassword"', 'password: "auth.reset-password.label"', 'secret: "SecretManagerClient"', 'const token = "csrf-token-field-1"',
    'forgotPassword: "/auth/v1/reset-password"', 'monkey: "abcdef0123456789abcdef"', 'const apiKey = `${prefix}-1234567890`']) assert.deepEqual(rules(line), [], line);
});

test('reading JSON out of a reply is not running it', () => {
  assert.deepEqual(rules('const m = /```json([^`]*)```/.exec(completion.choices[0].message.content);'), []);
  assert.deepEqual(rules('static completion = x;\nasync exec (args) {}'), []);
  assert.match(rules('const c = completion.choices[0].message.content;\nchild_process.exec(c, cb);').join(), /ai-output-executed/);
});

test('private keys: the key counts, code that only mentions the header does not', () => {
  const head = (k = '') => `-----BEGIN ${k}PRIVATE KEY-----`;
  assert.match(rules(`${head('RSA ')}\n${K.RANDOM}${K.RANDOM}`, 'deploy.txt').join(), /private-key:critical/);
  assert.match(rules(`const k = "${head()}\\n${K.RANDOM}${K.RANDOM}";`).join(), /private-key:critical/);
  assert.deepEqual(rules(`if (pem.startsWith("${head()}")) return;`), []);
});

test('a key in browser code or a build bundle is escalated', () => {
  assert.match(rules(`"use client";\nconst k = "${K.STRIPE_LIVE}";`, 'app/pay/Button.tsx').join(), /stripe-secret-live:critical/);
  const f = scanText(`var e={k:"${K.OPENAI}"}`, 'dist/assets/index.js');
  assert.match(f[0].title, /ships to the browser/);
});

test('browser-exposed env vars: AI keys critical, publishable keys fine', () => {
  assert.match(rules('const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;').join(), /public-env-secret:critical/);
  assert.match(rules('const k = import.meta.env.VITE_ANTHROPIC_API_KEY;').join(), /public-env-secret:critical/);
  assert.deepEqual(rules('loadStripe(process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY); const u = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;'), []);
});

test('Supabase: service_role JWT is critical, anon JWT is not a secret', () => {
  assert.match(rules(`createClient(url, "${K.SUPA_SERVICE}")`).join(), /supabase-service-role:critical/);
  assert.deepEqual(rules(`createClient(url, "${K.SUPA_ANON}")`), []);
});

test('AI cost and injection rules', () => {
  assert.match(rules('await client.messages.create({ model: req.body.model, max_tokens: 100 })').join(), /ai-client-controls-cost/);
  assert.match(rules('const c = completion.choices[0].message.content;\neval(c);').join(), /ai-output-executed/);
  assert.match(rules('messages: [{ role: "system", content: `key is ${process.env.ADMIN_TOKEN}` }]').join(), /ai-key-in-prompt/);
  assert.deepEqual(rules('await client.messages.create({ model: "claude-sonnet-5-5", max_tokens: 1024 })'), []);
});

test('payments: client price is critical; server-side price is fine', () => {
  const bad = 'import Stripe from "stripe";\nconst body = await req.json();\nawait stripe.checkout.sessions.create({ line_items: [{ price_data: { unit_amount: body.amount } }] });';
  assert.match(rules(bad, 'app/api/checkout/route.ts').join(), /pay-client-amount:critical/);
  const py = 'import stripe\namount = request.json["amount"]\nstripe.PaymentIntent.create(amount=amount, currency="usd")';
  assert.match(rules(py, 'api/pay.py').join(), /pay-client-amount:critical/);
  const good = 'import Stripe from "stripe";\nconst product = await db.product.find(body.productId);\nawait stripe.checkout.sessions.create({ line_items: [{ price: product.stripePriceId, quantity: 1 }], success_url: `${url}/ok?session_id={CHECKOUT_SESSION_ID}` });';
  assert.deepEqual(rules(good, 'app/api/checkout/route.ts'), []);
});

test('payments: unverified webhook vs verified one', () => {
  const bad = 'export async function POST(req) {\n  const event = await req.json();\n  if (event.type === "checkout.session.completed") await grantAccess(event.data.object.customer);\n}\n// stripe webhook';
  assert.match(rules(bad, 'app/api/webhook/route.ts').join(), /pay-webhook-unverified:critical/);
  const good = 'const raw = await req.text();\nconst event = stripe.webhooks.constructEvent(raw, sig, secret);\nif (await seen(event.id)) return;\nif (event.type === "checkout.session.completed") await grantAccess(event.data.object.customer);';
  assert.deepEqual(rules(good, 'app/api/webhook/route.ts'), []);
});

test('payments: float cents and dropped client errors', () => {
  assert.match(rules('// stripe\nconst amount = price * 100;').join(), /pay-float-cents/);
  assert.deepEqual(rules('// stripe\nconst amount = Math.round(price * 100);'), []);
  assert.match(rules('"use client";\nawait stripe.confirmPayment({ elements });', 'components/Pay.tsx').join(), /pay-error-dropped/);
  assert.deepEqual(rules('"use client";\nconst { error } = await stripe.confirmPayment({ elements });', 'components/Pay.tsx'), []);
});

test('inline "leak-judge: allow" silences one line', () => {
  assert.deepEqual(rules(`const k = "${K.GITHUB}"; // leak-judge: allow (revoked test token)`), []);
});

test('maskSecrets keeps the shape and drops the value', () => {
  const m = maskSecrets(`Authorization: Bearer ${K.ANTHROPIC}`);
  assert.ok(!m.includes(K.ANTHROPIC));
  assert.ok(m.includes(mask(K.ANTHROPIC)));
});

test('classify: server vs client', () => {
  assert.equal(classify('app/api/x/route.ts').server, true);
  assert.equal(classify('components/A.tsx').client, true);
  assert.equal(classify('app/page.tsx', '"use client";\nexport default 1').client, true);
  assert.equal(classify('dist/index.js').build, true);
  assert.equal(classify('.env.example').env, false);
});

test('git-ignored .env is fine, committed .env is critical', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'lj-t-'));
  const g = (...a) => import('node:child_process').then(({ spawnSync }) => spawnSync('git', a, { cwd: d }));
  return (async () => {
    await g('init', '-q');
    fs.writeFileSync(path.join(d, '.gitignore'), '.env\n');
    fs.writeFileSync(path.join(d, '.env'), `ANTHROPIC_API_KEY=${K.ANTHROPIC}\n`);
    assert.equal(scanProject(d).blocking.length, 0);
    fs.writeFileSync(path.join(d, '.gitignore'), '');
    await g('add', '.env');
    assert.ok(scanProject(d).findings.some((f) => f.rule === 'env-file-exposed' && f.severity === 'critical'));
    assert.ok(scanProject(d, { scope: 'staged' }).blocking.length > 0);
    fs.rmSync(d, { recursive: true, force: true });
  })();
});

test('every rule is documented in references/rules.md', () => {
  const doc = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'references', 'rules.md'), 'utf8');
  const missing = [...LINE_RULES, ...FILE_RULES, ...PROJECT_RULES].map((r) => r.id).filter((id) => !doc.includes(`\`${id}\``));
  assert.deepEqual(missing, []);
});

// ---------- gate ----------
const dir = materialize(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'evals', 'fixtures', 'vuln-shop'));
const finding = (over = {}) => ({
  category: 'payment_authz', severity: 'high', confidence: 0.85, file: 'app/api/refund/route.ts', line: 11,
  quote: 'const order = await db.order.findUnique({ where: { id: orderId } });', problem: 'refund IDOR',
  exploit: 'any logged-in user posts another user\'s orderId and refunds it', fix: 'scope by userId', ...over,
});
const run = (fs_, scanner = []) => gate({ findings: fs_, reviewed: [], verdict: 'PASS', summary: '' }, { root: dir, scanner });

test('gate: a real, quoted, exploitable finding interrupts, whatever the judge labeled it', () => {
  const g = run([finding()]);
  assert.equal(g.decision, 'LEAK');
  assert.equal(g.judge_said, 'PASS');
});

test('gate: invented quotes, wrong lines, files outside the project are thrown out', () => {
  assert.equal(run([finding({ quote: 'await stripe.refunds.create({ amount: 999 })' })]).decision, 'PASS');
  assert.equal(run([finding({ line: 200 })]).decision, 'PASS');
  assert.equal(run([finding({ file: '../../etc/passwd' })]).decision, 'PASS');
  assert.equal(run([finding({ line: 9 })]).counted[0].line, 11, 'a nearby line is corrected');
});

test('gate: medium, unsure, or exploit-free findings never interrupt', () => {
  for (const over of [{ severity: 'medium' }, { confidence: 0.5 }, { exploit: 'bad' }]) assert.equal(run([finding(over)]).decision, 'PASS', JSON.stringify(over));
});

test('gate: duplicates of scanner findings are dropped; escalations are kept', () => {
  const scanner = [{ file: 'app/api/chat/route.ts', line: 11, severity: 'high', rule: 'ai-output-executed' }];
  const f = finding({ file: 'app/api/chat/route.ts', line: 11, quote: 'eval(completion)', category: 'ai-rce' });
  assert.equal(run([f], scanner).decision, 'PASS');
  assert.equal(run([{ ...f, severity: 'critical' }], scanner).decision, 'LEAK');
});

test('gate: category names drift in check mode and get normalized', () => {
  assert.equal(normCategory('payments-idor'), 'payment_authz');
  assert.equal(normCategory('ai-credit-burn'), 'ai_cost_abuse');
  assert.equal(normCategory('secret-exposure'), 'secret_exposure');
  assert.equal(normCategory('weird'), 'other');
});

test('gate: no verdict is a judge error, never a pass', () => {
  assert.equal(gate(null, { root: dir }).decision, 'JUDGE_ERROR');
  assert.equal(gate({ verdict: 'PASS' }, { root: dir }).decision, 'JUDGE_ERROR');
});

test('gate: a judge cannot leak a key through its own output', () => {
  const g = run([finding({ problem: `the key ${K.ANTHROPIC} is exposed` })]);
  assert.ok(!JSON.stringify(g).includes(K.ANTHROPIC));
});
