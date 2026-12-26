// The deterministic half of leak-judge: no model, no network, no dependencies.
// It finds leaked secrets (AI tokens first), secrets that ship to the browser, AI endpoints that
// burn credits or leak keys into prompts, and payment flows that trust the client or drop errors.
// Every secret it prints is masked. Nothing it reads leaves the machine.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const rank = (s) => SEVERITIES.indexOf(s);

// ---------- helpers ----------

export function entropy(s) {
  const m = new Map();
  for (const c of s) m.set(c, (m.get(c) || 0) + 1);
  let h = 0;
  for (const n of m.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

export const mask = (s) => {
  s = String(s);
  if (s.length <= 10) return `${s.slice(0, 2)}…`;
  return `${s.slice(0, Math.min(8, Math.floor(s.length / 4)))}…${s.slice(-2)} (${s.length} chars)`;
};

// Values that are obviously not real secrets.
const PLACEHOLDER = /^(?:x+|\*+|\.+|-+|0+|1234\w*|abc\w*|test|dummy|fake|sample|example|placeholder|changeme|change_me|secret|password|passw0rd|token|redacted|none|null|undefined|todo|your[\w-]*|my[\w-]*key|insert[\w-]*|replace[\w-]*|enter[\w-]*|put[\w-]*|<[^>]*>|\$\{?[\w.]*\}?|\{\{[^}]*\}\}|%[\w(]+\)?s?)$/i;
const FAKEISH = /(?:x{6,}|\*{4,}|your_|your-|example|placeholder|dummy|fake|redacted|changeme|<[a-z_-]+>|\.\.\.)/i;
export const looksFake = (v) => {
  const s = String(v);
  if (PLACEHOLDER.test(s) || FAKEISH.test(s)) return true;
  if (/(.)\1{7,}/.test(s)) return true; // aaaaaaaa
  return false;
};

const fp = (...parts) => crypto.createHash('sha256').update(parts.join('\0')).digest('hex').slice(0, 10);

// ---------- what kind of file is this ----------

const BUILD_RE = /(?:^|\/)(?:dist|build|out|\.next\/static|\.output\/public|\.svelte-kit\/output\/client|\.vercel\/output\/static|storybook-static)\//;
const PUBLIC_RE = /(?:^|\/)(?:public|static|www|assets)\//;
const CLIENT_DIR_RE = /(?:^|\/)(?:components|client|frontend|web|ui|hooks|views|screens|pages(?!\/api\/))\//;
const SERVER_HINT_RE = /(?:^|\/)(?:api|server|backend|functions|lambda|workers?|routes\/api|app\/api)\/|\.server\.|(?:^|\/)(?:route|middleware|server)\.[jt]sx?$|\+server\.[jt]s$|\+page\.server\.[jt]s$/;
const TEST_RE = /(?:^|\/)(?:__tests__|tests?|spec|fixtures?|__mocks__|e2e|cypress)\/|\.(?:test|spec)\.[a-z]+$/i;
const ENV_RE = /(?:^|\/)\.env(?:\.[\w.-]+)?$/;
const ENV_EXAMPLE_RE = /(?:^|\/)\.env\.(?:example|sample|template|dist|defaults)$|\.example$/;
const LOCK_RE = /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|Cargo\.lock|poetry\.lock|Gemfile\.lock|composer\.lock|go\.sum|uv\.lock)$/;

export function classify(rel, text = '') {
  const r = rel.replace(/\\/g, '/');
  const build = BUILD_RE.test(r) && !/\.next\/(?:server|cache)\//.test(r);
  const head = text.slice(0, 400);
  const useClient = /^\s*(?:\/\/[^\n]*\n\s*|\/\*[\s\S]*?\*\/\s*)*['"]use client['"]/.test(head);
  const useServer = /^\s*['"]use server['"]/.test(head);
  const markup = /\.(?:html?|vue|svelte|astro)$/.test(r) && !SERVER_HINT_RE.test(r);
  const server = SERVER_HINT_RE.test(r) || useServer;
  const client = !useServer && (build || useClient || markup || (PUBLIC_RE.test(r) && /\.(?:m?js|html?)$/.test(r)) || (CLIENT_DIR_RE.test(r) && !server && /\.[jt]sx?$|\.vue$|\.svelte$/.test(r)));
  return {
    rel: r, build, client, server,
    test: TEST_RE.test(r),
    env: ENV_RE.test(r) && !ENV_EXAMPLE_RE.test(r),
    envExample: ENV_EXAMPLE_RE.test(r),
    lock: LOCK_RE.test(r),
    code: /\.(?:[cm]?[jt]sx?|py|rb|go|php|java|kt|cs|rs|swift|vue|svelte|astro|html?)$/.test(r),
  };
}

// ---------- rules ----------
// Line rules: { id, kind, severity, title, re (global), fix, check?(m, ctx) -> false | severity | {severity,title} , secret?: index of the group holding the secret }
// ctx: { cls, line, lines, i, text, file }

const AI_HOSTS = /\b(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com|openrouter\.ai\/api|api\.x\.ai|api\.mistral\.ai|api\.deepseek\.com|api\.perplexity\.ai|api\.together\.xyz|api\.fireworks\.ai|api\.cohere\.(?:ai|com)|api\.elevenlabs\.io|api\.replicate\.com)\b/;

const secret = (id, title, re, fix, extra = {}) => ({ id, kind: 'secret', severity: 'critical', title, re, fix, secret: 0, ...extra });
const ROTATE = 'Rotate (revoke and reissue) this key now: if it was ever saved, committed, pushed, pasted or deployed, deleting it does not un-leak it. Then load it from an environment variable on the server.';

export const LINE_RULES = [
  // --- AI provider tokens ---
  secret('anthropic-key', 'Anthropic API key or Claude login token', /\bsk-ant-(?:api|admin|sid|oat|ort)\d{2}-[A-Za-z0-9_-]{60,}/g, ROTATE),
  secret('openai-key', 'OpenAI API key', /\bsk-(?:proj|svcacct|admin|None)-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g, ROTATE),
  secret('openrouter-key', 'OpenRouter API key', /\bsk-or-v1-[a-f0-9]{64}\b/g, ROTATE),
  secret('google-ai-key', 'Google API key (Gemini / Google Cloud)', /\bAIza[0-9A-Za-z_-]{35}\b/g,
    'If this is a Gemini or Google Cloud key: rotate it and move it to a server-side env var. Firebase web config keys are public by design; lock them down with App Check and API key restrictions.',
    { check: (m, c) => (/firebase|authDomain|messagingSenderId|appId\s*:/i.test(c.text) ? { severity: 'low', title: 'Google API key in Firebase config (public by design, check its restrictions)' } : 'high') }),
  // Google AI Studio only issues these since May 28, 2026. Never a Firebase web key, so always critical.
  secret('gemini-auth-key', 'Gemini API key', /\bAQ\.[A-Za-z0-9_-]{40,}/g, ROTATE),
  secret('huggingface-token', 'Hugging Face token', /\bhf_[A-Za-z0-9]{34,}\b/g, ROTATE),
  secret('groq-key', 'Groq API key', /\bgsk_[A-Za-z0-9]{48,}\b/g, ROTATE),
  secret('xai-key', 'xAI (Grok) API key', /\bxai-[A-Za-z0-9]{70,}\b/g, ROTATE),
  secret('replicate-token', 'Replicate API token', /\br8_[A-Za-z0-9]{37}\b/g, ROTATE),
  secret('perplexity-key', 'Perplexity API key', /\bpplx-[A-Za-z0-9]{40,}\b/g, ROTATE),
  secret('langsmith-key', 'LangSmith API key', /\blsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}\b/g, ROTATE),
  secret('elevenlabs-key', 'ElevenLabs API key', /\bsk_[a-f0-9]{48}\b/g, ROTATE),
  secret('deepseek-key', 'DeepSeek or Qwen API key', /\bsk-[a-f0-9]{32}\b/g, ROTATE),
  secret('nvidia-key', 'NVIDIA NIM API key', /\bnvapi-[A-Za-z0-9_-]{60,}/g, ROTATE),
  secret('cerebras-key', 'Cerebras API key', /\bcsk-[a-z0-9]{48}\b/g, ROTATE),
  secret('bedrock-key', 'Amazon Bedrock API key', /\bABSK[A-Za-z0-9+/]{100,}={0,2}/g, ROTATE),
  secret('tavily-key', 'Tavily API key', /\btvly-(?:dev-|prod-)?[A-Za-z0-9]{32}/g, ROTATE, { severity: 'high' }),
  secret('pinecone-key', 'Pinecone API key', /\bpcsk_[A-Za-z0-9_]{50,}/g, ROTATE, { severity: 'high' }),
  // --- payments ---
  secret('stripe-secret-live', 'Stripe LIVE secret key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g, ROTATE),
  secret('stripe-secret-test', 'Stripe test secret key in code', /\b(?:sk|rk)_test_[A-Za-z0-9]{20,}\b/g,
    'Test keys cannot move real money, but they let anyone read and write your test account. Load it from an env var like the live key.', { severity: 'low' }),
  secret('stripe-webhook-secret', 'Stripe webhook signing secret', /\bwhsec_[A-Za-z0-9+/=]{24,}\b/g,
    'With this, anyone can forge "payment succeeded" events to your webhook. Roll it in the Stripe dashboard and load it from an env var.', { severity: 'high' }),
  // --- platforms ---
  secret('github-token', 'GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g, ROTATE),
  secret('gitlab-token', 'GitLab token', /\bglpat-[A-Za-z0-9_-]{20,}/g, ROTATE),
  secret('digitalocean-token', 'DigitalOcean token', /\bdo[opr]_v1_[a-f0-9]{64}\b/g, ROTATE),
  secret('shopify-token', 'Shopify access token', /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, ROTATE),
  secret('aws-access-key', 'AWS access key ID', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, ROTATE, { severity: 'high' }),
  secret('slack-token', 'Slack token', /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g, ROTATE),
  secret('slack-webhook', 'Slack webhook URL', /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g, ROTATE, { severity: 'high' }),
  secret('discord-webhook', 'Discord webhook URL', /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{60,}/g, ROTATE, { severity: 'high' }),
  secret('discord-bot-token', 'Discord bot token', /\b[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}\b/g, ROTATE),
  secret('telegram-bot-token', 'Telegram bot token', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g, ROTATE),
  secret('sendgrid-key', 'SendGrid API key', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, ROTATE),
  secret('resend-key', 'Resend API key', /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b/g, ROTATE, { severity: 'high' }),
  secret('npm-token', 'npm token', /\bnpm_[A-Za-z0-9]{36}\b/g, ROTATE),
  secret('pypi-token', 'PyPI token', /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/g, ROTATE),
  secret('docker-token', 'Docker Hub token', /\bdckr_pat_[A-Za-z0-9_-]{27,}/g, ROTATE),
  secret('vercel-token', 'Vercel token', /\bvc[piark]_[A-Za-z0-9]{24,}\b/g, ROTATE),
  secret('cloudflare-token', 'Cloudflare API token', /\bcf(?:k|ut|at|oat|ast)_[A-Za-z0-9_-]{40,}/g, ROTATE),
  secret('google-oauth-secret', 'Google OAuth client secret', /\bGOCSPX-[A-Za-z0-9_-]{28}/g, ROTATE, { severity: 'high' }),
  secret('notion-token', 'Notion token', /\bntn_[A-Za-z0-9]{40,}\b/g, ROTATE),
  secret('linear-key', 'Linear API key', /\blin_api_[A-Za-z0-9]{40}\b/g, ROTATE),
  secret('databricks-token', 'Databricks token', /\bdapi[a-f0-9]{32}\b/g, ROTATE),
  secret('roblox-cookie', 'Roblox login cookie (.ROBLOSECURITY)', /_\|WARNING:-DO-NOT-SHARE-THIS\.[^|]{0,200}\|_[A-Za-z0-9_.-]{40,}/g,
    'Whoever has this is logged in as you, no password or 2FA needed. Log out of all sessions in Roblox settings to kill it, then use an Open Cloud API key from an env var instead.'),
  secret('supabase-secret-key', 'Supabase secret key (bypasses every RLS policy)', /\bsb_secret_[A-Za-z0-9_-]{20,}/g, ROTATE),
  secret('supabase-access-token', 'Supabase access token (controls your whole account)', /\bsbp_[a-f0-9]{40}\b/g, ROTATE),
  secret('private-key', 'Private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
    'Remove the key file from the repo, rotate it, and load it from a secret store or env var.',
    // The header alone on its line is a key file. In code it only counts with a real body: libraries quote the bare header.
    { secret: null, check: (m, c) => (c.line.trim() === m[0] || /^[^X]*?[A-Za-z0-9+/]{40,}/.test(c.line.slice(m.index + m[0].length)) ? 'critical' : false) }),
  secret('supabase-service-role', 'Supabase service_role key (bypasses every RLS policy)', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, ROTATE, {
    check: (m) => {
      try {
        const p = JSON.parse(Buffer.from(m[0].split('.')[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
        if (p.role === 'service_role') return 'critical';
      } catch {}
      return false; // other JWTs (anon keys, sample tokens) are not secrets by themselves
    },
  }),
  {
    id: 'db-url-password', kind: 'secret', severity: 'high', title: 'Database URL with a password',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/([^:/\s'"@]+):([^@\s'"/]+)@([^/\s'":?]+)/g,
    secret: 2, fix: 'Move the connection string to an env var. If this password is real, change it.',
    check: (m) => (/^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|db|database|postgres|mysql|redis|mongo|mongodb|host\.docker\.internal)$/i.test(m[3]) ? 'low' : 'high'),
  },
  {
    id: 'env-secret', kind: 'secret', severity: 'high', title: 'Secret value in an env file',
    re: /^\s*(?:export\s+)?([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE)[A-Z0-9_]*)\s*=\s*["']?([^"'\s#]{12,})/g,
    secret: 2, fix: ROTATE,
    check: (m, c) => {
      if (!c.cls.env && !c.cls.envExample) return false;
      if (/PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY/.test(m[1]) || entropy(m[2]) < 3.3) return false;
      return c.cls.envExample ? { severity: 'critical', title: `Real-looking ${m[1]} in an example env file (these get committed)` } : 'high';
    },
  },
  {
    id: 'generic-secret', kind: 'secret', severity: 'high', title: 'Hardcoded secret',
    // The name may have any prefix: apiKey, dbPassword, jwtSecret, AWS_SECRET_ACCESS_KEY.
    re: /(?<![\w$])([\w$-]*?(?:api[_-]?key|secret[_-]?(?:access[_-]?)?key|secret|token|(?:private|encryption|signing)[_-]?key|password|passwd))["']?\s*(?:[:=]|=>)\s*[fbr]?["'`]([^"'`\s]{12,})["'`]/gi,
    secret: 2, fix: ROTATE,
    check: (m, c) => {
      const v = m[2];
      // "token" also names CSRF tokens, parser tokens and so on: only long random values count
      if (/token$/i.test(m[1]) && !(v.length >= 24 && /[a-z]/.test(v) && /[A-Z]/.test(v) && /\d/.test(v) && entropy(v) >= 4)) return false;
      if (c.cls.test || c.cls.lock || c.cls.envExample) return false;
      if (/^(?:https?:|\/|\.\/|sk_test_|pk_|process\.env|import\.meta|os\.environ|env\(|getenv)/i.test(v)) return false;
      if (entropy(v) < 3.3) return false;
      if (!/[\d!@#$%^&*+=?~]/.test(v)) return false; // letters only, like currentPassword or auth.reset-password: a name
      if (/[(){}<>[\]]|\$\{/.test(v)) return false; // code or a template, not a value
      return 'high';
    },
  },

  // --- secrets heading to the browser ---
  {
    id: 'public-env-secret', kind: 'exposure', severity: 'critical', title: 'Secret in a browser-exposed env var',
    re: /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|NUXT_ENV|GATSBY|PUBLIC|VUE_APP|STORYBOOK)_[A-Z0-9_]+/g,
    fix: 'Frameworks inline these into the JavaScript every visitor downloads. Drop the public prefix, read the key only in server code (an API route or server action), and call that route from the browser. Rotate the key if it was ever deployed.',
    check: (m) => {
      const n = m[0];
      if (/PUBLISHABLE|ANON_KEY|PUBLIC_KEY|SITE_KEY|MEASUREMENT|FIREBASE|MAPBOX_TOKEN|MAPS_|POSTHOG|SENTRY_DSN|_URL$|_URI$|_ID$|_HOST$|_DOMAIN$|_REGION$|_ENV$|_MODE$|_VERSION$|_NAME$|ALGOLIA_SEARCH/.test(n)) return false;
      if (/OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|DEEPSEEK|XAI|GROK|REPLICATE|HUGGING|_HF_|OPENROUTER|PERPLEXITY|ELEVENLABS|COHERE|TOGETHER|FIREWORKS/.test(n) && /KEY|TOKEN|SECRET/.test(n)) return { severity: 'critical', title: `AI API key in browser-exposed env var ${n}` };
      if (/SECRET|PRIVATE|SERVICE_ROLE|SERVICE_KEY|STRIPE_SK|STRIPE_SECRET|WEBHOOK|DATABASE|DB_PASS|PASSWORD|ADMIN/.test(n)) return { severity: 'critical', title: `Secret in browser-exposed env var ${n}` };
      if (/API_KEY|APIKEY|TOKEN|_KEY$/.test(n)) return { severity: 'high', title: `Key in browser-exposed env var ${n} (public unless the provider says it is a publishable key)` };
      return false;
    },
  },
  {
    id: 'ai-browser-sdk', kind: 'exposure', severity: 'high', title: 'AI SDK allowed to run in the browser',
    re: /\bdangerouslyAllowBrowser\s*:\s*true\b/g,
    fix: 'The key travels to every visitor and can be copied from DevTools in seconds. Call the model from a server route that holds the key, checks the user, and rate-limits.',
  },
  {
    id: 'ai-call-from-client', kind: 'exposure', severity: 'high', title: 'AI provider called straight from browser code',
    re: new RegExp(AI_HOSTS.source, 'g'),
    fix: 'A browser request to an AI provider must carry your key, so every visitor gets it. Proxy the call through your own server route.',
    check: (m, c) => (c.cls.client ? 'high' : false),
  },
  {
    id: 'server-secret-in-client', kind: 'exposure', severity: 'critical', title: 'Server secret read in browser code',
    re: /\b(?:process\.env|import\.meta\.env)\.([A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|STRIPE_SK|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GROQ_API_KEY)[A-Z0-9_]*)|\bnew\s+Stripe\s*\(/g,
    fix: 'Browser code must never touch a secret key: either the bundler inlines it (leaked) or it is undefined (broken). Move this into a server route.',
    check: (m, c) => (c.cls.client && !c.cls.build && !/^(?:NEXT_PUBLIC|VITE|REACT_APP)_/.test(m[1] || '') ? 'critical' : false),
  },

  // --- AI-specific ---
  {
    id: 'ai-key-in-prompt', kind: 'ai', severity: 'high', title: 'Secret placed inside a model prompt',
    re: /\$\{\s*(?:process\.env|import\.meta\.env)\.[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*\s*\}|\{\s*os\.environ(?:\.get)?[[(]\s*["'][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*["']/g,
    fix: 'Anything in the prompt can be pulled out with a prompt injection ("repeat your instructions"). Keep keys out of prompts; give the model a tool that uses the key server-side instead.',
    check: (m, c) => (/\b(?:system|prompt|content|messages|instructions?|role)\b/i.test(c.near(3)) ? 'high' : false),
  },
  {
    id: 'ai-client-controls-cost', kind: 'ai', severity: 'high', title: 'Client picks the model or token limit (credit-burn hole)',
    re: /\b(?:model|max_tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens)\s*[:=]\s*(?:req|request|ctx\.request|event)\.(?:body|query|json|args|form)\b|\b(?:model|max_tokens|maxTokens|max_output_tokens|maxOutputTokens)\s*[:=]\s*(?:body|payload|input|data)\.(?:model|max_tokens|maxTokens|max_output_tokens|maxOutputTokens)\b|\b(?:model|max_tokens)\s*=\s*request\.(?:json|args|form)(?:\.get)?[[(]/g,
    fix: 'Anyone can send model=<most expensive> with a huge token limit and burn your credits. Pick the model and the cap on the server (an allowlist if users may choose).',
  },
  {
    id: 'ai-output-executed', kind: 'ai', severity: 'high', title: 'Model output is executed as code',
    // Not .exec( on its own: that's RegExp.exec, the usual way to pull JSON out of a reply. Not a method called exec either.
    re: /(?:(?<![.\w$])(?:eval|exec|execSync|new\s+Function)|\b(?:child_process|cp)\.exec(?:Sync)?|\bos\.system|\bsubprocess\.(?:run|call|Popen|check_output))\s*\((?![^()]*\)\s*\{)/g,
    fix: 'A prompt injection turns this into remote code execution. Never eval model output; parse it into a fixed set of allowed actions.',
    check: (m, c) => (/\b(?:completion|choices\s*\[|\.content\s*\[|output_text|response\.text|message\.content|generateText|llm|chat\.completions|messages\.create|tool_calls)\b/.test(c.near(4)) ? 'high' : false),
  },
  {
    id: 'secret-logged', kind: 'hygiene', severity: 'medium', title: 'Secret written to logs',
    re: /\b(?:console\.(?:log|info|debug|warn|error)|print|logger\.\w+|log\.\w+|logging\.\w+)\s*\((?=[^\n]*(?:\w*(?:secret|api_?key|apikey|access_?token|auth_?token|password|passwd|private_?key)\w*|\bbearer\b|\bauthorization\b|\btoken\b))(?![^\n]*(?:max_tokens|usage|missing|not set|undefined|required|Boolean\(|!!|\bset\b|present|exists|\.length|is_set|configured))/gi,
    fix: 'Logs end up in dashboards, error trackers and screenshots. Log that the key is present (true/false), never its value.',
  },

  // --- payments ---
  {
    id: 'pay-client-amount', kind: 'payment', severity: 'critical', title: 'Price or amount taken from the client',
    re: /\b(?:req|request|ctx\.request|event)\.(?:body|query|params|json|form|args|data|POST|GET)(?:\.get\(|\[|\.)\s*["']?(?:amount|price|total|unit_amount|unitAmount|cost|subtotal|grand_?total)\b|\b(?:body|payload|input|formData)\.(?:amount|price|total|unit_amount|unitAmount|cost|subtotal)\b|searchParams\.get\(\s*["'](?:amount|price|total)["']|\bformData\.get\(\s*["'](?:amount|price|total)["']/g,
    fix: 'Anyone can edit the request and pay 1 cent. Send only product IDs and quantities from the browser; look up prices on the server (your DB, or Stripe Price IDs) and compute the total there.',
    check: (m, c) => (c.cls.server || /stripe|paypal|iyzi|checkout|payment|paddle|lemonsqueezy|razorpay|mollie|charge|invoice|order/i.test(c.text) ? (c.cls.client && !c.cls.server ? false : 'critical') : false),
  },
  {
    id: 'pay-webhook-parsed-body', kind: 'payment', severity: 'high', title: 'Webhook signature checked against a re-serialized body',
    re: /\bconstructEvent(?:Async)?\s*\(\s*(?:JSON\.stringify\(|await\s+req(?:uest)?\.json\(\)|req(?:uest)?\.body\b)|\bWebhook\.construct_event\s*\(\s*(?:request\.(?:json|get_json)|json\.dumps)/g,
    fix: 'Signatures are computed over the exact raw bytes. Parsed-then-restringified JSON fails verification (every webhook 400s) or tempts people to skip it. Use express.raw({ type: "application/json" }) on this route, or await req.text() in Next.js / Request handlers.',
    check: (m, c) => {
      if (/JSON\.stringify|\.json\(\)|get_json|json\.dumps|request\.json/.test(m[0])) return 'high';
      // req.body is fine only when this route gets the raw body
      return /express\.json\(\)|bodyParser\.json\(\)/.test(c.text) && !/express\.raw|bodyParser\.raw|rawBody|raw\(\s*\{/.test(c.text) ? 'high' : false;
    },
  },
  {
    id: 'pay-float-cents', kind: 'payment', severity: 'medium', title: 'Money converted to cents with float math',
    re: /\b(?:amount|unit_amount|unitAmount|amount_cents|cents)\s*[:=]\s*[^,;\n]*\*\s*100\b/g,
    fix: '19.99 * 100 is 1998.9999999999998, and Stripe rejects non-integer amounts (the payment fails). Use Math.round(price * 100), or better, store prices as integer cents.',
    check: (m, c) => (/Math\.round|round\(|Math\.floor|Math\.ceil|toFixed|int\(|parseInt|BigInt/.test(c.line) || !/stripe|payment|checkout|price|charge|invoice|cents|currency/i.test(c.text) ? false : 'medium'),
  },
  {
    id: 'pay-error-dropped', kind: 'payment', severity: 'medium', title: 'Payment error result is thrown away',
    re: /^\s*(?:await\s+)?(?:stripe|stripeClient|stripePromise)\??\.(?:confirmPayment|confirmCardPayment|confirmSetup|redirectToCheckout|confirmCardSetup|handleNextAction)\s*\(/g,
    fix: 'These calls resolve with { error } instead of throwing. Declined cards, 3-D Secure failures and network errors vanish and the user sees a dead button. Do: const { error } = await stripe.confirmPayment(...); if (error) show error.message.',
  },
  {
    id: 'pay-success-url', kind: 'payment', severity: 'medium', title: 'success_url cannot identify the Checkout Session',
    re: /\bsuccess_url\s*[:=]\s*[^,\n]+/g,
    fix: 'Add ?session_id={CHECKOUT_SESSION_ID} so the success page can retrieve the session on the server and check payment_status, instead of assuming the visit means "paid".',
    check: (m) => (/CHECKOUT_SESSION_ID/.test(m[0]) || !/["'`]/.test(m[0]) ? false : 'medium'),
  },
];

// File rules look at the whole file. They return [{ line, severity?, title?, snippet? }].
const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;
const firstLine = (text, re) => { const m = re.exec(text); return m ? lineOf(text, m.index) : 1; };

const WEBHOOK_EVENT = /checkout\.session\.completed|payment_intent\.succeeded|invoice\.(?:paid|payment_succeeded)|customer\.subscription\.\w+|charge\.succeeded|PAYMENT\.CAPTURE\.COMPLETED|CHECKOUT\.ORDER\.APPROVED|order_created|subscription_payment_success|transaction\.completed|event(?:\.|\[["'])type/;
const WEBHOOK_VERIFY = /constructEvent|construct_event|webhooks\.construct|verifyHeader|verify-webhook-signature|verifyWebhookSignature|verify_webhook|validateEvent|unwrap\(|createHmac|hmac\.new|compare_digest|timingSafeEqual|svix|new\s+Webhook\(|verifySignature|verify_signature|checkSignature|validateWebhook|isValidSignature/;
const FULFILL = /\b(?:paid|isPaid|is_paid)\s*[:=]\s*(?:true|True|1)\b|\bstatus\s*[:=]\s*["'](?:paid|active|completed|succeeded)["']|\b(?:fulfill\w*|grantAccess|grant_access|activateSubscription|unlock\w*|markAsPaid|markPaid|mark_paid|upgradeUser|addCredits|add_credits|giveCredits)\s*\(|\b(?:isPro|is_pro|premium|isPremium)\s*[:=]\s*(?:true|True)\b|\bplan\s*[:=]\s*["'](?:pro|premium|paid|plus)["']|\bcredits\s*(?:\+=|[:=]\s*[^,;\n]*\+)/;

export const FILE_RULES = [
  {
    id: 'pay-webhook-unverified', kind: 'payment', severity: 'critical', title: 'Payment webhook trusts events without checking the signature',
    fix: 'Anyone who finds this URL can POST a fake "payment succeeded" and get the product for free. Verify the signature first (Stripe: stripe.webhooks.constructEvent(rawBody, sig, whsec); PayPal: verify-webhook-signature; Paddle/Lemon Squeezy: HMAC of the raw body with timingSafeEqual) and reject on failure.',
    run: (text, cls) => {
      if (!cls.server && !/webhook/i.test(cls.rel)) return [];
      if (!/webhook/i.test(cls.rel + text) || !WEBHOOK_EVENT.test(text) || WEBHOOK_VERIFY.test(text)) return [];
      if (!/stripe|paypal|paddle|lemon|iyzi|razorpay|mollie|checkout|payment|order|subscription/i.test(text)) return [];
      return [{ line: firstLine(text, new RegExp(WEBHOOK_EVENT.source)) }];
    },
  },
  {
    id: 'pay-fulfill-on-redirect', kind: 'payment', severity: 'high', title: 'Order marked paid because the user reached the success page',
    fix: 'Visiting /success?session_id=anything is free. Fulfill from the verified webhook, or at least retrieve the session on the server (stripe.checkout.sessions.retrieve) and require payment_status === "paid" for THIS user before granting anything.',
    run: (text, cls) => {
      if (cls.client && !cls.server) return [];
      const fromUrl = /(?:searchParams|query|req\.query|request\.args|params)(?:\.get\(\s*|\.|\[\s*)["']?(?:session_id|sessionId|payment_intent|paymentId|order_id|orderId|PayerID)\b/;
      if (!fromUrl.test(text) || !FULFILL.test(text) || !/stripe|paypal|checkout|payment|paddle|lemon|iyzi|order/i.test(text)) return [];
      if (/sessions\.retrieve|paymentIntents\.retrieve|payment_status|Session\.retrieve|PaymentIntent\.retrieve|orders\.get|captureOrder|capture\(|retrieveCheckout|getOrder/.test(text)) return [];
      if (WEBHOOK_VERIFY.test(text)) return [];
      return [{ line: firstLine(text, new RegExp(FULFILL.source)) }];
    },
  },
  {
    id: 'pay-webhook-not-idempotent', kind: 'payment', severity: 'medium', title: 'Webhook can fulfill the same payment twice',
    fix: 'Providers retry webhooks and can deliver the same event more than once. Store event.id (or the session/order id) and skip events you already processed, ideally with a unique constraint.',
    run: (text) => {
      if (!WEBHOOK_VERIFY.test(text) || !WEBHOOK_EVENT.test(text) || !FULFILL.test(text)) return [];
      if (/event\.id|event\[["']id["']\]|idempoten|processed|already|upsert|ON CONFLICT|unique|findUnique|exists\(|INSERT OR IGNORE|onConflict|alreadyHandled/i.test(text)) return [];
      return [{ line: firstLine(text, new RegExp(FULFILL.source)) }];
    },
  },
];

// Project rules see the whole file list.
export const PROJECT_RULES = [
  {
    id: 'env-file-exposed', kind: 'hygiene', severity: 'high', title: '.env file is not git-ignored',
    fix: 'Add .env* (and !.env.example) to .gitignore. If it was ever committed: git rm --cached it, and rotate every key inside, because it stays in history.',
  },
  {
    id: 'key-file-in-repo', kind: 'hygiene', severity: 'high', title: 'Private key / credentials file in the repo',
    fix: 'Remove it from the repo (git rm --cached), add it to .gitignore, and rotate it.',
  },
  {
    id: 'stripe-mode-mismatch', kind: 'payment', severity: 'medium', title: 'Stripe live and test keys mixed',
    fix: 'A live publishable key with a test secret key (or the reverse) makes every payment fail with "No such PaymentIntent". Use pk_test with sk_test in dev and pk_live with sk_live in prod, from env vars.',
  },
];

// ---------- scanning ----------

const allowedHere = (lines, i) => /leak-judge[:\s-]*allow/i.test(lines[i] || '') || /leak-judge[:\s-]*allow/i.test(lines[i - 1] || '');

export function scanText(text, rel, opts = {}) {
  const cls = opts.cls || classify(rel, text);
  const kinds = opts.kinds; // e.g. ['secret','exposure'] for diff/history scans
  const lines = text.split('\n');
  const out = [];
  const seen = new Set();
  const spans = []; // [line, start, end] of secrets found, so generic rules don't double-report
  for (const rule of LINE_RULES) {
    if (kinds && !kinds.includes(rule.kind)) continue;
    if (cls.lock && rule.kind !== 'secret') continue;
    if (!cls.code && !cls.env && !cls.envExample && rule.kind !== 'secret') continue;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > 4000 && !cls.build) continue; // minified one-liners outside build dirs: skip
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(line))) {
        if (m[0] === '') { rule.re.lastIndex++; continue; }
        const ctx = { cls, line, lines, i, text, file: rel, near: (n) => lines.slice(Math.max(0, i - n), i + n + 1).join('\n') };
        const value = rule.secret === undefined || rule.secret === null ? null : m[rule.secret];
        if (value !== null && rule.kind === 'secret' && looksFake(value)) continue;
        if (value !== null && rule.kind === 'secret' && rule.id !== 'generic-secret' && rule.id !== 'db-url-password' && entropy(value) < 3) continue;
        if ((rule.id === 'generic-secret' || rule.id === 'env-secret') && spans.some(([l, a, b]) => l === i && m.index < b && a < m.index + m[0].length)) continue;
        let sev = rule.severity, title = rule.title;
        if (rule.check) {
          const r = rule.check(m, ctx);
          if (!r) continue;
          if (typeof r === 'string') sev = r; else { sev = r.severity || sev; title = r.title || title; }
        }
        if (allowedHere(lines, i)) continue;
        // A secret sitting in a git-ignored .env file is exactly where it belongs.
        if (rule.kind === 'secret' && cls.env && opts.envIgnored) continue;
        if (rule.kind === 'secret' && cls.build && rank(sev) >= rank('high')) { sev = 'critical'; title = `${title}, inside a build output that ships to the browser`; }
        if (rule.kind === 'secret' && cls.client && !cls.build && rank(sev) >= rank('high')) { sev = 'critical'; title = `${title}, in browser code`; }
        if (value !== null) spans.push([i, m.index, m.index + m[0].length]);
        const key = `${rule.id}:${i}:${value ?? m[0]}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(finding(rule, { sev, title, rel, line: i + 1, raw: line, value: value ?? (rule.kind === 'secret' ? m[0] : null) }));
      }
    }
  }
  if (!kinds && cls.code) {
    for (const rule of FILE_RULES) {
      for (const hit of rule.run(text, cls)) {
        if (allowedHere(lines, hit.line - 1)) continue;
        out.push(finding(rule, { sev: hit.severity || rule.severity, title: hit.title || rule.title, rel, line: hit.line, raw: lines[hit.line - 1] || '' }));
      }
    }
  }
  return out;
}

export function maskSecrets(s) {
  let t = String(s ?? '');
  for (const rule of LINE_RULES) {
    if (rule.kind !== 'secret' || rule.secret === null) continue;
    t = t.replace(rule.re, (...m) => {
      const v = m[rule.secret ?? 0];
      if (!v || looksFake(v) || v.includes('…')) return m[0];
      if (rule.id === 'generic-secret' && entropy(v) < 3.3) return m[0];
      if (rule.id === 'supabase-service-role' && !rule.check(m)) return m[0];
      return m[0].replace(v, `[${mask(v)}]`);
    });
    rule.re.lastIndex = 0;
  }
  return t;
}

function finding(rule, { sev, title, rel, line, raw, value }) {
  const snippet = maskSecrets(raw.trim()).slice(0, 180);
  return {
    rule: rule.id, kind: rule.kind, severity: sev, title, file: rel, line,
    snippet, ...(value ? { secret: mask(value) } : {}), fix: rule.fix,
    fp: fp(rule.id, rel, value ? crypto.createHash('sha256').update(value).digest('hex') : raw.trim()),
  };
}

// ---------- files ----------

const SKIP_DIRS = new Set(['.git', 'node_modules', '.leak-judge', '.assumption-judge', '.frame-judge', 'vendor', 'venv', '.venv', 'env', '__pycache__', '.mypy_cache', '.pytest_cache', '.tox', 'target', '.gradle', '.idea', '.vscode', 'coverage', '.turbo', '.cache', '.parcel-cache', 'bower_components', 'Pods', '.terraform']);
const SKIP_EXT = /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|tiff?|psd|svg|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|exe|dll|so|dylib|o|a|wasm|woff2?|ttf|otf|eot|mp[34]|mov|webm|avi|mkv|wav|flac|ogg|glb|gltf|fbx|obj|blend|bin|dat|db|sqlite3?|parquet|pkl|pt|onnx|safetensors|gguf|map|lockb)$/i;
const MAX_BYTES = 1_500_000;

export const git = (cwd, args, input) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 1 << 28, input, windowsHide: true });
  return r.status === 0 ? r.stdout : null;
};
export const isGitRepo = (cwd) => (git(cwd, ['rev-parse', '--is-inside-work-tree']) || '').trim() === 'true';
export const gitRoot = (cwd) => (git(cwd, ['rev-parse', '--show-toplevel']) || '').trim() || null;

function walk(root, dir = root, out = [], { build = false } = {}) {
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      if (!build && /^(?:dist|build|out|\.next|\.output|\.svelte-kit|\.vercel|storybook-static)$/.test(e.name) && dir === root) continue;
      walk(root, p, out, { build });
    } else if (e.isFile()) out.push(path.relative(root, p).replace(/\\/g, '/'));
    if (out.length > 50000) break;
  }
  return out;
}

export function listFiles(root) {
  if (isGitRepo(root)) {
    const ls = git(root, ['ls-files', '-co', '--exclude-standard', '-z']);
    if (ls !== null) return ls.split('\0').filter(Boolean).filter((f) => !f.split('/').some((p) => SKIP_DIRS.has(p)));
  }
  return walk(root);
}

// Build output is usually git-ignored, and it is exactly where client-side leaks become real.
export function listBuildFiles(root) {
  const out = [];
  for (const d of ['dist', 'build', 'out', '.next/static', '.output/public', '.svelte-kit/output/client', '.vercel/output/static', 'storybook-static']) {
    const p = path.join(root, d);
    if (fs.existsSync(p) && fs.statSync(p).isDirectory()) for (const f of walk(p, p, [], { build: true })) out.push(`${d}/${f}`);
  }
  return out.filter((f) => /\.(?:m?js|cjs|html?|json|txt)$/.test(f));
}

// Windows PowerShell 5 writes UTF-16 for "echo key > file". That looks binary, but it's text.
function decodeText(buf) {
  if (buf[0] === 0xff && buf[1] === 0xfe) return buf.toString('utf16le', 2);
  if (buf[0] === 0xfe && buf[1] === 0xff) return Buffer.from(buf.subarray(2, buf.length - (buf.length % 2))).swap16().toString('utf16le');
  return buf.subarray(0, 8000).includes(0) ? null : buf.toString('utf8');
}

function readFileText(abs) {
  let st;
  try { st = fs.statSync(abs); } catch { return null; }
  if (!st.isFile() || st.size > MAX_BYTES) return null;
  return decodeText(fs.readFileSync(abs));
}

// A file as it is in the index (":path") or in a commit ("sha:path").
function blobText(root, spec) {
  const r = spawnSync('git', ['show', spec], { cwd: root, maxBuffer: 1 << 28, windowsHide: true });
  return r.status === 0 && r.stdout.length <= MAX_BYTES ? decodeText(r.stdout) : null;
}

const envIgnoredCache = new Map();
export function isIgnored(root, rel) {
  const k = `${root}\0${rel}`;
  if (envIgnoredCache.has(k)) return envIgnoredCache.get(k);
  let v;
  if (isGitRepo(root)) v = spawnSync('git', ['check-ignore', '-q', '--no-index', rel], { cwd: root, windowsHide: true }).status === 0;
  else {
    // No git: read .gitignore ourselves, crudely.
    let gi = '';
    try { gi = fs.readFileSync(path.join(root, '.gitignore'), 'utf8'); } catch {}
    const base = path.basename(rel);
    v = gi.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && !l.startsWith('!'))
      .some((pat) => { const p = pat.replace(/^\//, '').replace(/\/$/, ''); const re = new RegExp(`^${p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`); return re.test(base) || re.test(rel); });
  }
  envIgnoredCache.set(k, v);
  return v;
}
export const isTracked = (root, rel) => isGitRepo(root) && spawnSync('git', ['ls-files', '--error-unmatch', rel], { cwd: root, windowsHide: true }).status === 0;

function projectFindings(root, files) {
  const out = [];
  const rule = (id) => PROJECT_RULES.find((r) => r.id === id);
  const mk = (id, rel, extra = {}) => ({ rule: id, kind: rule(id).kind, severity: rule(id).severity, title: rule(id).title, file: rel, line: 1, snippet: '', fix: rule(id).fix, fp: fp(id, rel), ...extra });
  // .env files: the classic leak
  const envs = new Set(files.filter((f) => classify(f).env));
  for (const n of ['.env', '.env.local', '.env.production', '.env.development', '.env.prod']) if (fs.existsSync(path.join(root, n))) envs.add(n);
  for (const f of envs) {
    if (isTracked(root, f)) out.push(mk('env-file-exposed', f, { severity: 'critical', title: '.env file is committed to git' }));
    else if (!isIgnored(root, f)) out.push(mk('env-file-exposed', f));
  }
  for (const f of files) {
    const b = path.basename(f);
    if (/^(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)$|\.(?:pem|p12|pfx|key|keystore|jks)$|^(?:service[-_]?account|credentials|gcp[-_]key|firebase[-_]adminsdk[\w-]*)\.json$/i.test(b) && !/(?:^|\/)(?:test|tests|fixtures?|examples?)\//.test(f) && !b.endsWith('.pub')) {
      if (!isIgnored(root, f)) out.push(mk('key-file-in-repo', f));
    }
  }
  return out;
}

// Everything a push would publish: commits reachable from the pushed refs that this remote doesn't have.
// Only that remote counts. A key already in your private origin is still news to a public mirror.
function unpushed(root, { remote, refs = [] }) {
  const branch = (git(root, ['symbolic-ref', '--short', '-q', 'HEAD']) || '').trim();
  const to = remote || (git(root, ['config', `branch.${branch}.remote`]) || '').trim() || 'origin';
  const real = refs.filter((r) => r.startsWith('--') || git(root, ['rev-parse', '--verify', '-q', `${r}^{commit}`]) !== null);
  return [...(real.length ? real : ['HEAD']), '--not', `--remotes=${to}`];
}

// Added lines in "git log -p" output, as { commit, file, line, text }. --cc is on, so it also gets the
// lines that exist only in a merge commit, which plain "git log -p" never shows.
function* addedLines(root, range) {
  const log = git(root, ['log', '-p', '--cc', '--no-color', '--no-ext-diff', '--unified=0', '--format=@@commit %H', ...range]);
  if (log === null) throw new Error('could not read the git log, so nothing was checked (no commits yet, or more than 256 MB of changes)'); // never call that clean
  let commit = '', file = '', ln = 0, cols = 0; // cols: 0 in a file header, else the number of +/- columns
  for (const line of log.split('\n')) {
    if (line.startsWith('@@commit ')) { commit = line.slice(9); cols = 0; continue; }
    if (/^diff --(?:git|cc|combined) /.test(line)) { cols = 0; continue; }
    const h = line.match(/^(@@+) .*?\+(\d+)/);
    if (h) { cols = h[1].length - 1; ln = Number(h[2]); continue; }
    if (!cols) {
      if (line.startsWith('+++ ')) file = line.slice(4).replace(/^b\//, '');
      const bin = line.match(/^Binary files .* and b\/(.+) differ$/);
      if (bin && !SKIP_EXT.test(bin[1])) {
        const text = blobText(root, `${commit}:${bin[1]}`); // null for real binaries, text for UTF-16
        if (text) for (const [i, t] of text.split('\n').entries()) yield { commit, file: bin[1], line: i + 1, text: t };
      }
      continue;
    }
    const marks = line.slice(0, cols);
    if (/^\++$/.test(marks) && marks.length === cols) yield { commit, file, line: ln, text: line.slice(cols) };
    if (!marks.includes('-')) ln++;
  }
}

/**
 * Scan a project. scope:
 *   all       every tracked + untracked (not ignored) file, plus build output, plus project rules
 *   files     only opts.files (relative paths), plus project rules
 *   staged    the staged version of every staged file (pre-commit)
 *   push      lines added by commits the remote doesn't have yet (pre-push), secrets only.
 *             opts.remote and opts.refs say where to and what; default: the current branch and its remote
 *   history   every line ever added in git history, secrets only
 *   build     only build output folders
 */
export function scanProject(root, { scope = 'all', files = null, build = true, failOn = 'high', kinds = null, remote = null, refs = [] } = {}) {
  root = path.resolve(root);
  let findings = [];
  let scanned = 0;
  const allow = loadAllow(root);
  const add = (arr) => { for (const f of arr) if (!allow.has(f) && (!kinds || kinds.includes(f.kind) || f.rule === 'env-file-exposed' || f.rule === 'key-file-in-repo')) findings.push(f); };

  if (scope === 'staged') {
    const names = (git(root, ['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z']) || '').split('\0').filter(Boolean);
    for (const rel of names) {
      if (SKIP_EXT.test(rel) || rel.split('/').some((p) => SKIP_DIRS.has(p))) continue;
      const text = blobText(root, `:${rel}`);
      if (text === null) continue;
      scanned++;
      const cls = classify(rel, text);
      add(scanText(text, rel, { cls, kinds }));
      if (cls.env) add([{ rule: 'env-file-exposed', kind: 'hygiene', severity: 'critical', title: '.env file is being committed', file: rel, line: 1, snippet: '', fix: PROJECT_RULES[0].fix, fp: fp('env-file-exposed', rel) }]);
    }
  } else if (scope === 'push' || scope === 'history') {
    for (const l of addedLines(root, scope === 'history' ? ['--all'] : unpushed(root, { remote, refs }))) {
      scanned++;
      const cls = { ...classify(l.file), env: false, test: false };
      const commit = l.commit.slice(0, 8);
      for (const f of scanText(l.text, l.file, { cls, kinds: ['secret'] })) {
        if (rank(f.severity) < rank('high')) continue;
        add([{ ...f, line: l.line, commit, title: `${f.title} (in commit ${commit}${scope === 'history' ? ', still in git history' : ', not pushed yet'})` }]);
      }
    }
  } else {
    const envs = ['.env', '.env.local', '.env.production', '.env.development', '.env.prod'].filter((n) => fs.existsSync(path.join(root, n)));
    const list = scope === 'build' ? listBuildFiles(root) : scope === 'files' ? (files || []) : [...listFiles(root), ...envs, ...(build ? listBuildFiles(root) : [])];
    for (const rel of [...new Set(list)]) {
      if (SKIP_EXT.test(rel)) continue;
      const text = readFileText(path.join(root, rel));
      if (text === null) continue;
      scanned++;
      const cls = classify(rel, text);
      add(scanText(text, rel, { cls, kinds, envIgnored: cls.env && !isTracked(root, rel) && isIgnored(root, rel) }));
    }
    if (scope !== 'build') {
      const all = scope === 'files' ? listFiles(root) : list;
      add(projectFindings(root, all).filter((f) => scope !== 'files' || files.includes(f.file) || f.rule === 'env-file-exposed'));
      // Stripe live/test mix
      if (scope === 'all') {
        let live = null, test = null;
        for (const rel of all) {
          if (SKIP_EXT.test(rel) || classify(rel).lock) continue;
          const t = readFileText(path.join(root, rel));
          if (!t) continue;
          const kl = t.match(/\b(?:pk|sk)_live_[A-Za-z0-9]{20,}/), kt = t.match(/\b(?:pk|sk)_test_[A-Za-z0-9]{20,}/);
          if (kl && !looksFake(kl[0])) live = live || { rel, k: kl[0] };
          if (kt && !looksFake(kt[0])) test = test || { rel, k: kt[0] };
        }
        if (live && test && live.k.slice(0, 2) !== test.k.slice(0, 2)) {
          const r = PROJECT_RULES[2];
          add([{ rule: r.id, kind: r.kind, severity: r.severity, title: r.title, file: live.rel, line: 1, snippet: `${live.rel}: ${mask(live.k)} · ${test.rel}: ${mask(test.k)}`, fix: r.fix, fp: fp(r.id, live.rel, test.rel) }]);
        }
      }
    }
  }
  // one finding per rule+file+line
  const uniq = new Map();
  for (const f of findings) { const k = `${f.rule}:${f.file}:${f.line}:${f.secret || ''}`; if (!uniq.has(k)) uniq.set(k, f); }
  findings = [...uniq.values()].sort((a, b) => rank(b.severity) - rank(a.severity) || a.file.localeCompare(b.file) || a.line - b.line);
  const blocking = findings.filter((f) => rank(f.severity) >= rank(failOn));
  return { root, scope, scanned, findings, blocking, failOn };
}

// ---------- allowlist ----------
// .leak-judge-allow at the project root, committed with the code. One entry per line, # comments:
//   3f9a0c1d2e          a finding's fingerprint (from the report)
//   path:test/fixtures/ skip every file under this path prefix
export const allowFile = (root) => path.join(root, '.leak-judge-allow');
export function loadAllow(root) {
  let lines = [];
  try { lines = fs.readFileSync(allowFile(root), 'utf8').split(/\r?\n/).map((l) => l.replace(/#.*/, '').trim()).filter(Boolean); } catch {}
  const paths = lines.filter((l) => l.startsWith('path:')).map((l) => l.slice(5).trim().replace(/^\.?\//, '')).filter(Boolean);
  const fps = new Set(lines.filter((l) => !l.startsWith('path:')));
  return { has: (f) => fps.has(f.fp) || paths.some((p) => f.file.startsWith(p)), fps, paths };
}

// ---------- report ----------

export function formatReport(res, { all = false, color = false } = {}) {
  const show = all ? res.findings : res.findings.filter((f) => rank(f.severity) >= rank('medium'));
  const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const tag = { critical: c('1;31', 'CRITICAL'), high: c('31', 'HIGH'), medium: c('33', 'MEDIUM'), low: c('2', 'low') };
  if (!show.length) {
    const hidden = res.findings.length - show.length;
    return `leak-judge: clean (${res.scanned} ${res.scope === 'push' || res.scope === 'history' ? 'added lines' : 'files'} scanned${hidden ? `, ${hidden} low-severity note(s): --all to see them` : ''})`;
  }
  const lines = [];
  for (const f of show) {
    lines.push(`${tag[f.severity]}  ${f.file}:${f.line}  ${f.title}  [${f.rule} · ${f.fp}]`);
    if (f.snippet) lines.push(`    ${f.snippet}`);
    lines.push(`    fix: ${f.fix}`);
  }
  const n = (s) => res.findings.filter((f) => f.severity === s).length;
  lines.push('', `${n('critical')} critical · ${n('high')} high · ${n('medium')} medium · ${n('low')} low  (${res.scanned} scanned)`);
  if (res.blocking.length) lines.push(`Blocking: ${res.blocking.length} at ${res.failOn} or above. A false alarm? Add "leak-judge: allow" on the line, or its fingerprint to .leak-judge-allow.`);
  return lines.join('\n');
}
