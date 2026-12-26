// Reads a shell command (bash, PowerShell or cmd) before it runs, to answer two questions:
// which git calls does it make and in which folder, and which files does it write its own text into.
// It doesn't expand variables or run anything. An unknown folder falls back to the current one.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Splits a command line into commands: { words, out: [redirect targets], body: heredoc text, piped, literal: starts with a quote }.
// "(" and ")" come out as commands of their own, so a subshell's cd can be undone.
export function parse(src, ps = false) {
  const cmds = [];
  let cur, word, toFile, docs = [];
  const fresh = () => { cur = { words: [], out: [], body: '', piped: false }; word = null; toFile = false; };
  const endWord = () => {
    if (word === null) return;
    if (toFile) { cur.out.push(word); toFile = false; } else cur.words.push(word);
    word = null;
  };
  const endCmd = (piped = false) => { endWord(); if (cur.words.length || cur.out.length || cur.body) { cur.piped = piped; cmds.push(cur); } fresh(); };
  fresh();
  for (let i = 0; i < src.length; i++) {
    const c = src[i], next = src[i + 1] || '';
    if (ps && c === '@' && /^@(['"])[ \t]*\r?\n/.test(src.slice(i, i + 40))) { // here-string: @' ... '@
      const start = src.indexOf('\n', i) + 1;
      let end = src.indexOf(`\n${next}@`, start - 1);
      if (!cur.words.length) cur.literal = true;
      if (end < 0) end = src.length;
      word = (word ?? '') + src.slice(start, end);
      i = end + 2;
    } else if (c === "'" || c === '"') {
      if (word === null && !cur.words.length) cur.literal = true;
      word ??= '';
      const esc = ps ? '`' : '\\';
      for (i++; i < src.length && src[i] !== c; i++) {
        if (c === '"' && src[i] === esc && /["$`\\\n]/.test(src[i + 1] || '')) i++;
        word += src[i];
      }
    } else if (c === (ps ? '`' : '\\') && next) {
      if (ps || /[\s"'$`\\;&|()<>#]/.test(next)) { i++; if (next !== '\n') word = (word ?? '') + next; } else word = (word ?? '') + c; // C:\code pasted into bash stays C:\code
    } else if (c === '#' && word === null) {
      while (i + 1 < src.length && src[i + 1] !== '\n') i++;
    } else if (!ps && c === '<' && next === '<' && src[i + 2] !== '<') { // heredoc: the body starts on the next line
      const m = src.slice(i).match(/^<<-?\s*(["']?)([\w.-]+)\1/);
      if (m) { docs.push([cur, m[2]]); i += m[0].length - 1; }
    } else if (c === '>') {
      if (word !== null && /^(?:\d|&|\*)$/.test(word)) word = null; // 2> or &>
      endWord();
      if (next === '>' || next === '|') i++;
      if (src[i + 1] === '&') { i++; while (/[\d-]/.test(src[i + 1] || '')) i++; } else toFile = true; // 2>&1 goes nowhere
    } else if (c === '\n') {
      endCmd();
      for (const [cmd, tag] of docs) {
        const rest = src.slice(i + 1), m = rest.match(new RegExp(`^\\s*${tag.replace(/[.\\-]/g, '\\$&')}\\s*$`, 'm'));
        cmd.body += m ? rest.slice(0, m.index) : rest;
        i += m ? m.index + m[0].length : rest.length;
      }
      docs = [];
    } else if (c === ';' || c === '|' || c === '&') {
      const pipe = c === '|' && next !== '|';
      if (c === '&' && next === '>') continue; // &> file
      endCmd(pipe);
      if (next === c) i++;
    } else if (c === '(' || c === ')' || (c === '`' && !ps)) {
      endCmd();
      if (c !== '`') cmds.push({ words: [c], out: [], body: '', piped: false });
    } else if (/\s/.test(c)) endWord();
    else word = (word ?? '') + c;
  }
  endCmd();
  return cmds;
}

const prog = (w = '') => path.win32.basename(w).toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '');
const PREFIX = /^(?:sudo|env|command|builtin|time|nohup|exec|call|if|then|elif|else|while|until|do|try|\{|!|\.)$/;
// Drops "sudo", "env A=b", "if", "{" and so on, to get to the program that runs.
function strip(words) {
  let i = 0, wrapped = false;
  for (; i < words.length; i++) {
    if (PREFIX.test(words[i])) wrapped = true;
    else if (!(/^\w+=/.test(words[i]) || (wrapped && words[i].startsWith('-')))) break;
  }
  return words.slice(i);
}

export function resolvePath(from, to = '') {
  let p = to.trim().replace(/^(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%)(?=$|[\\/])/i, () => os.homedir());
  if (process.platform === 'win32') p = p.replace(/^\/([a-z])(?:\/|$)/i, '$1:/'); // Git Bash writes C:\ as /c/
  return path.resolve(from, p);
}
const cd = (from, to) => { const p = resolvePath(from, to); try { return fs.statSync(p).isDirectory() ? p : from; } catch { return from; } };

// Every git call: { sub: 'commit', args, dir }. Sees through cd, -C, -c key=val, git.exe, bash -c and friends.
export function gitCalls(src, cwd, ps = false, depth = 0) {
  const calls = [], stack = [];
  let dir = cwd;
  for (const cmd of parse(src, ps)) {
    if (cmd.words[0] === '(') { stack.push(dir); continue; }
    if (cmd.words[0] === ')') { dir = stack.pop() ?? dir; continue; }
    const w = strip(cmd.words), p = prog(w[0]);
    if (/^(?:cd|chdir|pushd|sl|set-location|push-location)$/.test(p)) {
      dir = cd(dir, w.slice(1).find((a) => !/^(?:-(?:literal)?path|\/d|--)$/i.test(a)) ?? '~');
    } else if (/^(?:popd|pop-location)$/.test(p)) dir = cwd;
    else if (/^(?:(?:ba|z|da|k)?sh|cmd|powershell|pwsh|wsl)$/.test(p) && depth < 3) {
      const i = w.findIndex((a, n) => n && /^(?:-\w*c|-command|\/[ck])$/i.test(a));
      const inner = i > 0 ? (/sh$/.test(p) && !/^p/.test(p) ? w[i + 1] : w.slice(i + 1).join(' ')) : p === 'wsl' ? w.slice(1).join(' ') : '';
      if (inner) calls.push(...gitCalls(inner, dir, /^p/.test(p), depth + 1));
    } else if (p === 'git') {
      let at = dir, i = 1;
      for (; i < w.length && w[i].startsWith('-'); i++) {
        const [k, inline] = w[i].startsWith('--') ? w[i].split(/=(.*)/s) : [w[i]];
        const takesValue = /^(?:-C|-c|--git-dir|--work-tree|--namespace|--config-env|--attr-source)$/.test(k);
        const v = inline ?? (takesValue ? w[++i] : undefined);
        if (k === '-C' || k === '--work-tree') at = cd(at, v);
        else if (k === '--git-dir') at = cd(at, String(v).replace(/[\\/]\.git[\\/]?$/, ''));
      }
      if (w.at(-1) === '}') w.pop(); // PowerShell: if (...) { git push }
      if (w[i]) calls.push({ sub: w[i].toLowerCase(), args: w.slice(i + 1), dir: at });
    }
  }
  return calls;
}

// What "git push <args>" publishes: { remote, refs }. No refs means the current branch. null: it only deletes.
export function pushTarget(args) {
  const pos = [], refs = [];
  for (let i = 0; i < args.length; i++) {
    if (/^(?:-o|--push-option|--receive-pack|--exec|--repo)$/.test(args[i])) i++;
    else if (/^--(?:all|branches|mirror)$/.test(args[i])) refs.push('--branches');
    else if (/^--(?:tags|follow-tags)$/.test(args[i])) refs.push('--tags');
    else if (!args[i].startsWith('-')) pos.push(args[i]);
  }
  const specs = pos.slice(1).filter((s) => s !== 'tag').map((s) => s.replace(/^\+/, '').split(':')[0]);
  const real = specs.filter(Boolean);
  if (args.some((a) => a === '-d' || a === '--delete') || (specs.length && !real.length)) return null;
  return { remote: pos[0] || null, refs: [...refs, ...(refs.includes('--tags') && !real.length ? ['HEAD'] : real)] };
}

// Text a command puts into a file itself: echo/printf/cat <<EOF/tee, sed -i, Set-Content, Out-File ... -> [{ file, text }].
// "curl -H 'Bearer …' > out.json" doesn't count: the reply lands in the file, not the key.
const SAYS = /^(?:echo|printf|cat|tee|write-output|write-host)$/;
const PUTS = /^(?:set-content|add-content|out-file|new-item|sc|ac|ni)$/;
export function textWrites(src, ps = false) {
  const writes = [];
  let line = []; // the commands of one pipeline
  for (const cmd of parse(src, ps)) {
    line.push(cmd);
    if (cmd.piped) continue;
    const text = line.map((c) => `${c.words.join(' ')}\n${c.body}`).join('\n');
    const says = SAYS.test(prog(strip(line[0].words)[0])) || (ps && line[0].literal);
    for (const c of line) {
      const w = strip(c.words), p = prog(w[0]), args = w.slice(1);
      const files = says ? [...c.out] : [];
      if (says && /^tee(?:-object)?$/.test(p)) files.push(...args.filter((a) => !a.startsWith('-')));
      if (p === 'sed' && args.some((a) => /^(?:-\w*i|--in-place)/.test(a))) files.push(args.at(-1));
      if (PUTS.test(p)) {
        const named = args.findIndex((a) => /^-(?:literal|file)?path$/i.test(a));
        files.push(named > -1 ? args[named + 1] : args.find((a, i) => !a.startsWith('-') && !/^-(?:encoding|value|itemtype|type|name)$/i.test(args[i - 1] || '')));
      }
      for (const file of files) if (file && !/^(?:\/dev\/\w+|\$null|nul)$/i.test(file)) writes.push({ file, text });
    }
    line = [];
  }
  for (const m of src.matchAll(/WriteAll(?:Text|Lines)\(\s*(["'])(.+?)\1/g)) writes.push({ file: m[2], text: src });
  return writes;
}
