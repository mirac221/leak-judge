# Scanner rules

Every rule in scripts/scan.mjs. Every secret is masked in reports. A secret found in a build folder (dist/, .next/static ...) or in browser code is raised to critical, because it ships to every visitor.

**Rotate** means revoke the key at the provider and issue a new one. If a key was ever saved to a tracked file, committed, pushed, pasted or deployed, deleting it from the code does not un-leak it.

Severity: **critical** and **high** block (default fail-on), **medium** is reported, **low** shows with --verbose.

## Secrets and AI tokens

| Rule | Severity | Fix |
|---|---|---|
| `anthropic-key` Anthropic API key or Claude login token | critical | **Rotate**, then load it from a server env var. |
| `openai-key` OpenAI API key | critical | **Rotate**, then load it from a server env var. |
| `openrouter-key` OpenRouter API key | critical | **Rotate**, then load it from a server env var. |
| `google-ai-key` Google API key (Gemini / Google Cloud) | critical* | If this is a Gemini or Google Cloud key: rotate it and move it to a server-side env var. Firebase web config keys are public by design; lock them down with App Check and API key restrictions. |
| `gemini-auth-key` Gemini API key (the `AQ.` format AI Studio issues since May 2026) | critical | **Rotate**, then load it from a server env var. |
| `huggingface-token` Hugging Face token | critical | **Rotate**, then load it from a server env var. |
| `groq-key` Groq API key | critical | **Rotate**, then load it from a server env var. |
| `xai-key` xAI (Grok) API key | critical | **Rotate**, then load it from a server env var. |
| `replicate-token` Replicate API token | critical | **Rotate**, then load it from a server env var. |
| `perplexity-key` Perplexity API key | critical | **Rotate**, then load it from a server env var. |
| `langsmith-key` LangSmith API key | critical | **Rotate**, then load it from a server env var. |
| `elevenlabs-key` ElevenLabs API key | critical | **Rotate**, then load it from a server env var. |
| `deepseek-key` DeepSeek or Qwen API key | critical | **Rotate**, then load it from a server env var. |
| `nvidia-key` NVIDIA NIM API key | critical | **Rotate**, then load it from a server env var. |
| `cerebras-key` Cerebras API key | critical | **Rotate**, then load it from a server env var. |
| `bedrock-key` Amazon Bedrock API key | critical | **Rotate**, then load it from a server env var. |
| `tavily-key` Tavily API key | high | **Rotate**, then load it from a server env var. |
| `pinecone-key` Pinecone API key | high | **Rotate**, then load it from a server env var. |
| `stripe-secret-live` Stripe LIVE secret key | critical | **Rotate**, then load it from a server env var. |
| `stripe-secret-test` Stripe test secret key in code | low | Test keys cannot move real money, but they let anyone read and write your test account. Load it from an env var like the live key. |
| `stripe-webhook-secret` Stripe webhook signing secret | high | With this, anyone can forge "payment succeeded" events to your webhook. Roll it in the Stripe dashboard and load it from an env var. |
| `github-token` GitHub token | critical | **Rotate**, then load it from a server env var. |
| `gitlab-token` GitLab token | critical | **Rotate**, then load it from a server env var. |
| `digitalocean-token` DigitalOcean token | critical | **Rotate**, then load it from a server env var. |
| `shopify-token` Shopify access token | critical | **Rotate**, then load it from a server env var. |
| `aws-access-key` AWS access key ID | high | **Rotate**, then load it from a server env var. |
| `slack-token` Slack token | critical | **Rotate**, then load it from a server env var. |
| `slack-webhook` Slack webhook URL | high | **Rotate**, then load it from a server env var. |
| `discord-webhook` Discord webhook URL | high | **Rotate**, then load it from a server env var. |
| `discord-bot-token` Discord bot token | critical | **Rotate**, then load it from a server env var. |
| `telegram-bot-token` Telegram bot token | critical | **Rotate**, then load it from a server env var. |
| `sendgrid-key` SendGrid API key | critical | **Rotate**, then load it from a server env var. |
| `resend-key` Resend API key | high | **Rotate**, then load it from a server env var. |
| `npm-token` npm token | critical | **Rotate**, then load it from a server env var. |
| `pypi-token` PyPI token | critical | **Rotate**, then load it from a server env var. |
| `docker-token` Docker Hub token | critical | **Rotate**, then load it from a server env var. |
| `vercel-token` Vercel token | critical | **Rotate**, then load it from a server env var. |
| `cloudflare-token` Cloudflare API token | critical | **Rotate**, then load it from a server env var. |
| `google-oauth-secret` Google OAuth client secret | high | **Rotate**, then load it from a server env var. |
| `notion-token` Notion token | critical | **Rotate**, then load it from a server env var. |
| `linear-key` Linear API key | critical | **Rotate**, then load it from a server env var. |
| `databricks-token` Databricks token | critical | **Rotate**, then load it from a server env var. |
| `roblox-cookie` Roblox login cookie (.ROBLOSECURITY) | critical | Whoever has this is logged in as you, no password or 2FA needed. Log out of all sessions in Roblox settings to kill it, then use an Open Cloud API key from an env var instead. |
| `private-key` Private key | critical | Remove the key file from the repo, rotate it, and load it from a secret store or env var. |
| `supabase-secret-key` Supabase secret key (`sb_secret_`, bypasses every RLS policy) | critical | **Rotate**, then load it from a server env var. |
| `supabase-access-token` Supabase access token (controls your whole account) | critical | **Rotate**, then load it from a server env var. |
| `supabase-service-role` Supabase service_role key (bypasses every RLS policy) | critical* | **Rotate**, then load it from a server env var. |
| `db-url-password` Database URL with a password | high* | Move the connection string to an env var. If this password is real, change it. |
| `env-secret` Secret value in an env file | high* | **Rotate**, then load it from a server env var. |
| `generic-secret` Hardcoded secret | high* | **Rotate**, then load it from a server env var. |

## Secrets heading to the browser

| Rule | Severity | Fix |
|---|---|---|
| `public-env-secret` Secret in a browser-exposed env var | critical* | Frameworks inline these into the JavaScript every visitor downloads. Drop the public prefix, read the key only in server code (an API route or server action), and call that route from the browser. Rotate the key if it was ever deployed. |
| `ai-browser-sdk` AI SDK allowed to run in the browser | high | The key travels to every visitor and can be copied from DevTools in seconds. Call the model from a server route that holds the key, checks the user, and rate-limits. |
| `ai-call-from-client` AI provider called straight from browser code | high* | A browser request to an AI provider must carry your key, so every visitor gets it. Proxy the call through your own server route. |
| `server-secret-in-client` Server secret read in browser code | critical* | Browser code must never touch a secret key: either the bundler inlines it (leaked) or it is undefined (broken). Move this into a server route. |

## AI: keys in prompts, credit burn, output execution

| Rule | Severity | Fix |
|---|---|---|
| `ai-key-in-prompt` Secret placed inside a model prompt | high* | Anything in the prompt can be pulled out with a prompt injection ("repeat your instructions"). Keep keys out of prompts; give the model a tool that uses the key server-side instead. |
| `ai-client-controls-cost` Client picks the model or token limit (credit-burn hole) | high | Anyone can send model=<most expensive> with a huge token limit and burn your credits. Pick the model and the cap on the server (an allowlist if users may choose). |
| `ai-output-executed` Model output is executed as code | high* | A prompt injection turns this into remote code execution. Never eval model output; parse it into a fixed set of allowed actions. |

## Payments

| Rule | Severity | Fix |
|---|---|---|
| `pay-client-amount` Price or amount taken from the client | critical* | Anyone can edit the request and pay 1 cent. Send only product IDs and quantities from the browser; look up prices on the server (your DB, or Stripe Price IDs) and compute the total there. |
| `pay-webhook-parsed-body` Webhook signature checked against a re-serialized body | high* | Signatures are computed over the exact raw bytes. Parsed-then-restringified JSON fails verification (every webhook 400s) or tempts people to skip it. Use express.raw({ type: "application/json" }) on this route, or await req.text() in Next.js / Request handlers. |
| `pay-float-cents` Money converted to cents with float math | medium* | 19.99 * 100 is 1998.9999999999998, and Stripe rejects non-integer amounts (the payment fails). Use Math.round(price * 100), or better, store prices as integer cents. |
| `pay-error-dropped` Payment error result is thrown away | medium | These calls resolve with { error } instead of throwing. Declined cards, 3-D Secure failures and network errors vanish and the user sees a dead button. Do: const { error } = await stripe.confirmPayment(...); if (error) show error.message. |
| `pay-success-url` success_url cannot identify the Checkout Session | medium* | Add ?session_id={CHECKOUT_SESSION_ID} so the success page can retrieve the session on the server and check payment_status, instead of assuming the visit means "paid". |
| `pay-webhook-unverified` Payment webhook trusts events without checking the signature | critical | Anyone who finds this URL can POST a fake "payment succeeded" and get the product for free. Verify the signature first (Stripe: stripe.webhooks.constructEvent(rawBody, sig, whsec); PayPal: verify-webhook-signature; Paddle/Lemon Squeezy: HMAC of the raw body with timingSafeEqual) and reject on failure. |
| `pay-fulfill-on-redirect` Order marked paid because the user reached the success page | high | Visiting /success?session_id=anything is free. Fulfill from the verified webhook, or at least retrieve the session on the server (stripe.checkout.sessions.retrieve) and require payment_status === "paid" for THIS user before granting anything. |
| `pay-webhook-not-idempotent` Webhook can fulfill the same payment twice | medium | Providers retry webhooks and can deliver the same event more than once. Store event.id (or the session/order id) and skip events you already processed, ideally with a unique constraint. |
| `stripe-mode-mismatch` Stripe live and test keys mixed | medium | A live publishable key with a test secret key (or the reverse) makes every payment fail with "No such PaymentIntent". Use pk_test with sk_test in dev and pk_live with sk_live in prod, from env vars. |

## Hygiene

| Rule | Severity | Fix |
|---|---|---|
| `secret-logged` Secret written to logs | medium | Logs end up in dashboards, error trackers and screenshots. Log that the key is present (true/false), never its value. |
| `env-file-exposed` .env file is not git-ignored | high | Add .env* (and !.env.example) to .gitignore. If it was ever committed: git rm --cached it, and rotate every key inside, because it stays in history. |
| `key-file-in-repo` Private key / credentials file in the repo | high | Remove it from the repo (git rm --cached), add it to .gitignore, and rotate it. |

* severity depends on context (for example a Google key next to a Firebase config is low; a database URL pointing at localhost is low).

## Silencing a false alarm

- On the line: a comment containing `leak-judge: allow` (same line or the line above).
- By fingerprint: `lj.mjs allow <fp>` writes it to `.leak-judge-allow` at the project root. Commit that file.
- By path: `path:test/fixtures/` in `.leak-judge-allow`.
