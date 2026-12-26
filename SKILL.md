---
name: leak-judge
description: Command-only. Runs only when the user invokes it by name (/leak-judge, $leak-judge, @leak-judge, or "use leak-judge"). Never load it on your own. Stops an AI agent from leaking things while it builds - AI API tokens and other secrets written into code, keys shipped to the browser, AI endpoints anyone can use to burn credits, and payment flows that trust the client (price from the request, unverified webhooks, "paid" on the success page, dropped payment errors). A deterministic scanner blocks secrets before they're written and before git commit/push; an independent judge agent reviews money and AI logic. Works in Claude Code (live), and anywhere with git hooks and check mode.
argument-hint: "[on|off|status|scan|check|model <name>]"
allowed-tools: Bash(node ${CLAUDE_SKILL_DIR}/scripts/lj.mjs *)
license: Apache-2.0
compatibility: Needs Node 18+. Live mode (hooks) in Claude Code; the model judge runs through the claude CLI. Every other app, and humans, get pre-commit and pre-push git hooks plus check mode.
metadata:
  version: "0.2.0"
hooks:
  UserPromptSubmit:
    - hooks:
        - type: command
          command: node
          args: ["-e", "const p=require('path'),f=require('fs'),u=require('url');const a=process.argv.slice(1);let d=a[1]||'';if(!d||d.indexOf('$')>-1)d=process.cwd();const c=[process.env.CLAUDE_PLUGIN_ROOT];try{c.push(JSON.parse(f.readFileSync(p.join(d,'.leak-judge','config.json'),'utf8')).skill_dir)}catch(e){}const s=c.filter(Boolean).map(x=>p.join(x,'scripts','hook.mjs')).find(x=>f.existsSync(x));if(s)import(u.pathToFileURL(s).href).then(w=>w.main(a[0],d));", "prompt", "${CLAUDE_PROJECT_DIR}"]
          timeout: 15
  PreToolUse:
    - matcher: "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell"
      hooks:
        - type: command
          command: node
          args: ["-e", "const p=require('path'),f=require('fs'),u=require('url');const a=process.argv.slice(1);let d=a[1]||'';if(!d||d.indexOf('$')>-1)d=process.cwd();const c=[process.env.CLAUDE_PLUGIN_ROOT];try{c.push(JSON.parse(f.readFileSync(p.join(d,'.leak-judge','config.json'),'utf8')).skill_dir)}catch(e){}const s=c.filter(Boolean).map(x=>p.join(x,'scripts','hook.mjs')).find(x=>f.existsSync(x));if(s)import(u.pathToFileURL(s).href).then(w=>w.main(a[0],d));", "pre", "${CLAUDE_PROJECT_DIR}"]
          timeout: 30
  Stop:
    - hooks:
        - type: command
          command: node
          args: ["-e", "const p=require('path'),f=require('fs'),u=require('url');const a=process.argv.slice(1);let d=a[1]||'';if(!d||d.indexOf('$')>-1)d=process.cwd();const c=[process.env.CLAUDE_PLUGIN_ROOT];try{c.push(JSON.parse(f.readFileSync(p.join(d,'.leak-judge','config.json'),'utf8')).skill_dir)}catch(e){}const s=c.filter(Boolean).map(x=>p.join(x,'scripts','hook.mjs')).find(x=>f.existsSync(x));if(s)import(u.pathToFileURL(s).href).then(w=>w.main(a[0],d));", "stop", "${CLAUDE_PROJECT_DIR}"]
          timeout: 60
        - type: command
          command: node
          args: ["-e", "const p=require('path'),f=require('fs'),u=require('url');const a=process.argv.slice(1);let d=a[1]||'';if(!d||d.indexOf('$')>-1)d=process.cwd();const c=[process.env.CLAUDE_PLUGIN_ROOT];try{c.push(JSON.parse(f.readFileSync(p.join(d,'.leak-judge','config.json'),'utf8')).skill_dir)}catch(e){}const s=c.filter(Boolean).map(x=>p.join(x,'scripts','hook.mjs')).find(x=>f.existsSync(x));if(s)import(u.pathToFileURL(s).href).then(w=>w.main(a[0],d));", "judge", "${CLAUDE_PROJECT_DIR}"]
          async: true
          asyncRewake: true
          timeout: 600
---

# leak-judge

You don't get to decide your own code is safe to ship.

Once this is on, three things watch what you build:

1. **Before every write:** a scanner reads what you're about to put in a file. A live AI token, Stripe secret, service-role key or private key headed for a file that isn't a git-ignored `.env` gets **refused**, and so does a secret in a browser-exposed env var (`NEXT_PUBLIC_`, `VITE_`, ...) or `dangerouslyAllowBrowser: true`.
2. **Before git commit and push:** the same scanner checks what would be published, including unpushed commits, and refuses if a secret is in there. `git add -f .env` is refused too.
3. **After every turn:** the files you changed are scanned for payment and AI bugs, and if they touch money, AI, auth or secrets, a separate **judge** agent reviews them like an attacker would. It never sees your reasoning. A gate script throws out any judge finding whose quote isn't really in the file, or that has no concrete exploit.

You hear from it **only** when it catches something. Silence means clean.

Why: the agent that wrote the checkout route believes it's fine. It "knows" the price gets validated somewhere, that the webhook is internal, that the key is just for testing. Only something with no stake in the code checks it honestly. And for secrets, being told afterwards is too late, so the scanner stops them before they're written.

`<skill>` below is the folder this file is in (in Claude Code: `${CLAUDE_SKILL_DIR}`). Scripts are plain Node 18+ with no install step. State goes in `.leak-judge/` in the project, and that folder git-ignores itself.

## Commands

The user's argument picks one. No argument means `on`.

| Invocation | You do |
|---|---|
| `/leak-judge` or `on` | Steps 1 to 4 below |
| `off` | `node <skill>/scripts/lj.mjs off`, then confirm in one line |
| `status` | `node <skill>/scripts/lj.mjs status`, then relay it |
| `scan` | `node <skill>/scripts/lj.mjs scan` (whole project, free, instant), then report what it found, most severe first |
| `check` | `node <skill>/scripts/lj.mjs check` (scanner plus judge on the changed files; `--all` for everything). Without the claude CLI, use check mode below. |
| `model <name>` | `node <skill>/scripts/lj.mjs set model <name>`, then confirm |

Also useful: `scan --history` finds keys that were deleted from the code but are still in git history (they need rotating).

## Turning it on

```
- [ ] 1. doctor
- [ ] 2. ask which model the judge runs on (Claude Code only)
- [ ] 3. switch it on
- [ ] 4. run a first full scan and tell the user
```

### 1. Doctor

```bash
node <skill>/scripts/lj.mjs doctor
```

It says which app it detected, whether this is a git repo, and whether the `claude` CLI (which runs the judge) is available.

| You are running in | What runs |
|---|---|
| Claude Code (CLI, desktop app, IDE) | **Live**: write blocking, commit/push blocking, turn scan, background judge that wakes you only on a LEAK |
| Cursor, Codex, Antigravity, others with a shell | **Git hooks** (pre-commit, pre-push) plus **check mode** for the judge |
| claude.ai, ChatGPT, no shell | Check mode only, on code the user shares |

### 2. Model (Claude Code, once)

Skip if the user already named one. Ask with AskUserQuestion: Sonnet (recommended), Opus, Haiku, or "Scanner only (free)". Be straight: the judge costs one model run per turn that touches money, AI, auth or secret code, on the user's plan. The scanner and all blocking are free and need no model.

### 3. Switch it on

```bash
node <skill>/scripts/lj.mjs on --platform claude-code --model sonnet --git-hooks
```

- `--no-judge`: scanner and blocking only.
- `--git-hooks`: also protects commits made outside you (by the user, or another tool). Recommended. In other apps `on` installs them automatically.
- If it prints a WARNING that the claude CLI wasn't found, the judge can't run live. Everything else works. Tell the user and offer check mode.

### 4. First scan, then tell the user

Run `node <skill>/scripts/lj.mjs scan`. Then tell the user in a few lines:
- It's on, with which model (or scanner only), and that git hooks are installed if they are.
- What the first scan found, most severe first. A real key in the repo means **rotate it**, not just delete it.
- From now on: secrets are blocked before they're written or committed, and they only hear from it on a LEAK.
- `/leak-judge off` stops it.

## When it blocks or interrupts you

You'll see `[leak-judge] Blocked` (a refused write or git command) or `[leak-judge] LEAK` (after a turn).

1. **Tell the user first**, in plain words: what leaks, and how someone would abuse it ("anyone can POST amount=1 and pay one cent").
2. **Fix it properly.** Secrets go in a git-ignored `.env` and are read from env vars in server code only. Prices come from the server. Webhooks verify signatures over the raw body. Fulfillment follows a verified webhook or a server-side payment lookup. AI calls go through an authenticated, rate-limited server route with a server-chosen model and token cap.
3. **Rotation:** if a real key was ever written to a tracked file, committed, pushed, pasted into chat or deployed, tell the user to revoke and reissue it. Removing it from code doesn't un-leak it.
4. **Don't route around it.** Never split a key across strings, encode it, rename variables, or use `--no-verify` to get past a block. Never write a secret somewhere else to dodge the check.
5. **False alarm?** Show the user the evidence. With their OK, add `leak-judge: allow` on that line, or the fingerprint to `.leak-judge-allow` (`lj.mjs allow <fp>`).

If you see `[leak-judge] The judge could not run`, tell the user once. The scanner still ran.

## Check mode (no hooks, or no claude CLI)

1. `node <skill>/scripts/lj.mjs packet` (or `--all`, or `--files a,b`). It prints the scanner report and writes the judge's packet, with every secret masked.
2. Spawn a **fresh** subagent with exactly the message it prints. Read-only tools. Never a fork: a judge that sees your context isn't independent. Use the installed `leak-judge` agent if there is one.
3. Save its reply to a file, then `node <skill>/scripts/lj.mjs gate --verdict <file>`.
4. On LEAK, fix and tell the user what was caught.

In check mode nothing enforces the judge's independence. Say so if the user asks.

## What blocks

| Layer | Blocks on | Never blocks on |
|---|---|---|
| Write | a new secret or exposure finding at `fail_on` (default high) or above | secrets in a git-ignored `.env`; placeholders and fakes; anything already in the file before the edit |
| Commit / push | secrets and browser exposure in what would be published | payment logic (that's the turn scan's job) |
| Turn scan | any finding at high or above in the files changed this turn, once per finding | findings it already reported this message |
| Judge | critical or high, confidence ≥ 0.7, quote found in the file near the cited line, a concrete exploit, not a duplicate of a scanner finding | medium/low, vague, or unproven findings (logged only) |

At most 2 interrupts per user message (`set max-interrupts`).

## Files

| File | What |
|---|---|
| `scripts/lj.mjs` | Commands: scan, check, on, off, status, set, git-hooks, allow, packet, gate, doctor |
| `scripts/scan.mjs` | The scanner: rules for AI tokens, secrets, browser exposure, AI cost/injection, payments |
| `scripts/hook.mjs` | Claude Code hooks: prompt, pre (write and git blocking), stop (turn scan), judge (async) |
| `scripts/shell.mjs` | Reads bash, PowerShell and cmd commands to find the git calls and file writes in them |
| `scripts/lib.mjs` | Config, the judge packet and runner, the gate |
| [references/judge-brief.md](references/judge-brief.md) | The judge's instructions. Don't edit them to go easier on yourself. |
| [references/rules.md](references/rules.md) | Every scanner rule, why it matters, how to fix it |
| `agents/` | Judge agents for check mode (Claude Code, Codex, Cursor) |
