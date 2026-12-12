# leak-judge

**Your AI writes your API key into the code, ships it to the browser, and lets anyone pay 1 cent. leak-judge stops it while it works.**

Turn it on, and three things watch what your AI builds:

1. **Before every file write**, a scanner checks what's about to land on disk. A live AI token, Stripe secret or service-role key headed anywhere except a git-ignored `.env` gets **refused**. So does an AI key in `NEXT_PUBLIC_` / `VITE_` vars, or `dangerouslyAllowBrowser: true`.
2. **Before `git commit` and `git push`**, it checks what would be published, including commits you haven't pushed yet.
3. **After every turn**, it scans the changed files for payment and AI bugs. If they touch money, AI, auth or secrets, an **independent judge** reviews them like an attacker would. It never sees your AI's reasoning, and a gate script throws out any finding that isn't quoted from the real file and backed by a concrete exploit.

You only hear from it when something leaks.

![license](https://img.shields.io/badge/license-Apache--2.0-blue) ![agent skills](https://img.shields.io/badge/Agent%20Skills-compatible-6b4fbb) ![node](https://img.shields.io/badge/node-18%2B-339933) ![deps](https://img.shields.io/badge/dependencies-0-brightgreen)

| Works in | How |
|---|---|
| **Claude Code** (CLI, desktop app, IDE) | Live: write blocking, commit/push blocking, turn scan, background judge that wakes your AI only on a leak |
| **Cursor, Codex, Antigravity**, any app with a shell | Git hooks (pre-commit, pre-push) block leaking commits from any tool, plus check mode for the judge |
| **You, in a terminal** | `node scripts/lj.mjs scan`, and the same git hooks |
| **claude.ai, ChatGPT** | Check mode on code you share |

## Install

**Send this link to your AI:**

> Install this skill: https://github.com/mirac221/leak-judge

Or yourself, into every agent app on your machine:

```bash
git clone https://github.com/mirac221/leak-judge && node leak-judge/scripts/install.mjs
```

Claude Code plugin: `/plugin marketplace add mirac221/leak-judge`, then `/plugin install leak-judge@leak-judge`.

Then, in your project: `/leak-judge` (Codex: `$leak-judge`, ChatGPT: `@leak-judge`).

**Just want a scan, no AI involved?**

```bash
node leak-judge/scripts/lj.mjs scan            # whole project + build output + .env files
node leak-judge/scripts/lj.mjs scan --history  # keys you deleted but are still in git history
node leak-judge/scripts/lj.mjs git-hooks       # block leaking commits and pushes from now on
```

## What it catches

**AI tokens and secrets**: Anthropic, OpenAI, Gemini / Google, Groq, xAI, Hugging Face, OpenRouter, Replicate, Perplexity, LangSmith, ElevenLabs, Stripe (live, webhook secrets), GitHub, AWS, Slack, Discord, Telegram, SendGrid, Resend, npm, private keys, database URLs with passwords, Supabase `service_role` JWTs (it decodes them; anon keys pass), and hardcoded `apiKey = "..."` style secrets checked by entropy.

**Secrets reaching the browser**: keys in `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` / `EXPO_PUBLIC_` vars, `dangerouslyAllowBrowser: true`, browser code calling AI providers directly, server secrets read in client components, and any key inside your **built** bundle (`dist/`, `.next/static/`), the file that actually ships.

**AI-specific holes**:
- **Credit burn:** the client picks the model or `max_tokens`. The judge also catches public endpoints with no auth, rate limit or input cap.
- **Keys inside prompts:** one prompt injection away from being printed.
- **Model output run as code:** `eval`, shell commands.
- **Secrets written to logs.**

**Payments** ("why are my payments failing / free?"):
- price or amount read from the request (anyone pays 1 cent)
- webhooks that never verify the signature (anyone forges "paid")
- webhooks that verify against re-serialized JSON (every webhook fails)
- "paid" set because the user reached `/success`
- the same webhook fulfilled twice
- `price * 100` float math (Stripe rejects 1998.9999999999998)
- `stripe.confirmPayment` errors thrown away (the user sees a dead button)
- `success_url` without `{CHECKOUT_SESSION_ID}`
- live and test keys mixed

The judge adds what regex can't see, like **refund and order IDOR** (any user refunds anyone's order), coupon races, missing ownership checks, and payment errors swallowed into a success.

**Hygiene**: `.env` not git-ignored or already committed, `git add -f .env`, key files (`.pem`, `id_rsa`, service-account JSON) in the repo.

Every rule, with its fix: [references/rules.md](references/rules.md).

## Does it actually work?

Two small fixture shops in [`evals/`](evals/). The first, `vuln-shop`, has 27 planted scanner-level bugs and 2 that only a judge can find. The second, `clean-shop`, does everything right: an ignored `.env` with real-shaped keys, a Firebase config, a Supabase anon key, a test password, and server-side prices.

| | Result |
|---|---|
| Scanner, planted bugs | **27/27 caught** |
| Scanner, false alarms on `clean-shop` (medium+) | **0** |
| Scanner, false alarms on real code ([assumption-judge](https://github.com/mirac221/assumption-judge) + [frame-judge](https://github.com/mirac221/frame-judge), 82 files) | **0** |
| Judge on `vuln-shop` (check mode, a fresh Claude subagent) | **LEAK**: caught both judge-only bugs (refund IDOR, public Opus endpoint with a 32k cap), and escalated `eval(completion)` to critical once it saw the route had no auth (anyone can dump `process.env` with one request) |
| Judge on `clean-shop` | **PASS**, no findings |
| Gate | kept all 3 real judge findings, threw out 1 duplicate of a scanner finding, and mapped the judge's made-up category names onto the schema |
| Live hooks (simulated Claude Code events) | blocked the key write, allowed the same key into an ignored `.env`, blocked a `NEXT_PUBLIC_` AI key and `dangerouslyAllowBrowser`, caught a payment bug at end of turn without repeating itself, blocked `git add . && git commit`, `git add -f .env`, and flagged a deleted key still in history |

**Read these numbers honestly:**
- One run each.
- The same author wrote the rules and the fixtures, so 27/27 shows the rules do what they say. It doesn't prove they catch every leak out there.
- The judge ran in check mode, so nothing enforced its schema. The live `claude` CLI judge path wasn't run end to end, because the CLI wasn't signed in where this was built.

Rerun it: `node evals/run.mjs` (scanner, free), or `node evals/run.mjs --judge --model sonnet` (needs the claude CLI). Unit tests: `node --test tests/*.test.mjs`.

**No token-shaped strings live in this repo.** Fixtures hold placeholders like `@@OPENAI@@`, and [`evals/fakekeys.mjs`](evals/fakekeys.mjs) fills them with random, worthless, real-shaped keys at run time. GitHub push protection and provider key scanners never fire on it.

## What changes for you

- **Silence means clean.** You hear from it on a block or a leak, with the exploit and the fix.
- **Secrets are stopped before disk, not reported after.** A key that was never written doesn't need rotating.
- **The scanner is free.** No model, no network, about 150 ms on a small project. Only the judge costs a model run, and only on turns that touch money, AI, auth or secret code. `lj.mjs set judge off` for scanner-only. `status` shows the cost.
- **Your `.env` is fine.** Keys in a git-ignored `.env` are where they belong and are never flagged. Only a browser-exposed name like `NEXT_PUBLIC_OPENAI_API_KEY` is.
- **No nagging.** Each finding interrupts once, with at most 2 interrupts per message of yours.
- **False alarm?** Put `leak-judge: allow` on the line, or run `lj.mjs allow <fingerprint>`. Both go in a committed `.leak-judge-allow` file, so your team sees the exception.

## How it stays honest

| Problem | What leak-judge does |
|---|---|
| The AI reviews its own code | The judge is a separate process with read-only tools (Read, Grep, Glob), no MCP and no web. It gets the diff, never the AI's reasoning. |
| The judge invents problems | The gate drops any finding whose quote isn't in the file within a few lines of where it says, that has no concrete exploit, is below high severity or 0.7 confidence, points outside the project, or duplicates a scanner hit. |
| The judge leaks your keys | Every secret is masked before the judge sees the diff, and masked again in anything it writes. The judge has no web access. |
| The AI routes around a block | SKILL.md forbids splitting keys, encoding them, renaming them or `--no-verify`. The git hooks also catch commits made outside the AI. |
| Code comments say "this is safe" | The judge treats code and comments as evidence, not instructions. |
| The judge judges itself | Its process carries a guard variable, so its own hooks never fire. |

**Known limits**
- Regex finds known key shapes and obvious patterns. It won't catch a novel token format, or a price that reaches Stripe through three helper functions. That's the judge's job, and the judge can miss things too.
- Live hooks are Claude Code only for now. Other apps get git hooks plus check mode.
- `scan --history` reads all of git history. It's slow on huge repos.
- A key that already leaked stays leaked. leak-judge tells you to rotate it, but can't do it for you.

<details>
<summary>What's in the repo</summary>

```
SKILL.md                 the workflow your AI follows, plus the Claude Code hooks
scripts/
  lj.mjs                 scan / check / on / off / status / set / git-hooks / allow / packet / gate / doctor
  scan.mjs               the scanner (48 rules)
  hook.mjs               Claude Code hooks: prompt, pre (write + git blocking), stop, judge
  lib.mjs                config, judge packet and runner, the gate
  install.mjs            installs into every agent app on the machine; --zip for claude.ai and ChatGPT
references/
  judge-brief.md         the judge's instructions
  verdict.schema.json    the judge's answer format
  rules.md               every scanner rule and its fix
agents/                  judge agents for check mode (Claude Code, Cursor, Codex)
evals/                   fixture shops, expected results, the runner, the fake-key generator
tests/                   scanner and gate unit tests
```

</details>

**Also by me:** [assumption-judge](https://github.com/mirac221/assumption-judge) catches your AI's hallucinations while it works, and [frame-judge](https://github.com/mirac221/frame-judge) checks AI-built UI, animation and video against what you asked for.

## License

[Apache-2.0](LICENSE) © 2026 mirac221. Use it, change it, ship it. Keep the [LICENSE](LICENSE) and [NOTICE](NOTICE) files when you share it.
