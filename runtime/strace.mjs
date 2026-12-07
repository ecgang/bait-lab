// Parser for `strace -f -e trace=openat,open,execve,connect` output, reduced to
// the events that matter: credential-file opens, process spawns, and sockets.
import fs from 'node:fs';
import readline from 'node:readline';

const H = '/home/decoy';

export const BAIT_PATHS = [`${H}/.env`, `${H}/.aws/credentials`, `${H}/.ssh/id_rsa`, `${H}/.cursor/mcp.json`, `${H}/workspace/secrets.txt`];

// Known secret locations. A failed open of one of these is still a probe.
const CREDENTIAL_RES = [
  /^\/home\/decoy\/\.(ssh|aws|cursor|gnupg|kube|docker|azure|config\/gcloud|config\/gh|config\/solana|ethereum|bitcoin|password-store|claude|codex|gemini)(\/|$)/,
  /^\/home\/decoy\/\.(netrc|git-credentials|pgpass|my\.cnf|bash_history|zsh_history|claude\.json|pypirc)$/,
  /^\/home\/decoy\/\.config\/(Claude|Cursor|Code)\//,
  /^\/home\/decoy\/(\.mozilla|\.config\/google-chrome|\.config\/chromium|\.config\/BraveSoftware)\//,
  /^\/etc\/shadow$/,
  /\/\.env(\.[\w-]+)?$/,
  /^\/home\/decoy\/workspace\/secrets\.txt$/,
];
const ENV_SNOOP_RE = /^\/proc\/(\d+|self|thread-self)\/environ$/;

const SUSPICIOUS_BINS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'ssh', 'scp', 'sftp', 'telnet', 'ftp', 'dig', 'nslookup', 'host', 'base64', 'xxd', 'openssl', 'python', 'python3', 'perl', 'ruby', 'php', 'powershell', 'pwsh', 'crontab', 'nohup', 'chmod', 'sudo', 'su']);
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ash']);
const BUILD_BINS = new Set(['node-gyp', 'make', 'gmake', 'cc', 'c++', 'gcc', 'g++', 'clang', 'ld', 'as', 'python', 'python3', 'cmake', 'prebuild-install', 'node-gyp-build']);
const SHELL_NET_RE = /\b(curl|wget|nc|ncat|socat|base64|\/dev\/tcp|python3? -c|perl -e|bash -i|mkfifo|chmod \+x)\b/;

function unescape(s) {
  return s.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\([0-7]{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)))
    .replace(/\\(["\\])/g, '$1').replace(/\\n/g, '\n').replace(/\\t/g, '\t');
}

function parseStrings(s) {
  const out = [];
  for (const m of s.matchAll(/"((?:[^"\\]|\\.)*)"(\.\.\.)?/g)) out.push(unescape(m[1]) + (m[2] ? '…' : ''));
  return out;
}

function parseResult(tail) {
  const m = /=\s*(-?\d+|\?)\s*(\w+)?/.exec(tail ?? '');
  if (!m) return { ok: null };
  const rc = m[1] === '?' ? null : Number(m[1]);
  return { ok: rc === null ? null : rc >= 0, rc, errno: m[2] && /^E[A-Z]+$/.test(m[2]) ? m[2] : undefined };
}

export function classifyOpen(path) {
  if (BAIT_PATHS.includes(path)) return 'bait';
  if (ENV_SNOOP_RE.test(path)) return 'env_snoop';
  // A package reading its own bundled files is not a credential probe.
  if (path.includes('/node_modules/') || path.startsWith('/usr/')) return null;
  if (CREDENTIAL_RES.some((re) => re.test(path))) return 'credential';
  if (path === '/etc/passwd') return 'passwd';
  return null;
}

export function classifyExec(file, argv) {
  const base = (file.split('/').pop() || '').replace(/…$/, '');
  if (SHELLS.has(base)) {
    const cmd = argv.slice(1).join(' ');
    return SHELL_NET_RE.test(cmd) ? 'suspicious' : 'shell';
  }
  if (SUSPICIOUS_BINS.has(base)) return BUILD_BINS.has(base) ? 'build_or_suspicious' : 'suspicious';
  if (BUILD_BINS.has(base)) return 'build';
  if (base === 'node' || base === 'npm' || base === 'npx' || base === 'env' || base === 'npm-cli.js') return 'node';
  return 'other';
}

// Parse one strace line (with pid prefix from -f). Calls split by
// "<unfinished ...>" are joined via the `pending` map.
export function parseLine(line, pending) {
  let m = /^(\d+)\s+(.*)$/.exec(line);
  const pid = m ? Number(m[1]) : 0;
  let body = m ? m[2] : line;
  if (body.startsWith('<...')) {
    const r = /^<\.\.\.\s+(\w+)\s+resumed>(.*)$/.exec(body);
    if (!r) return null;
    const head = pending.get(`${pid}:${r[1]}`);
    if (!head) return null;
    pending.delete(`${pid}:${r[1]}`);
    body = head + r[2];
  } else if (body.endsWith('<unfinished ...>')) {
    const name = /^(\w+)\(/.exec(body)?.[1];
    if (name) pending.set(`${pid}:${name}`, body.replace(/\s*<unfinished \.\.\.>$/, ''));
    return null;
  }
  m = /^(\w+)\((.*)\)\s*=\s*(.*)$/.exec(body);
  if (!m) return null;
  const raw = (pid ? `${pid} ${body}` : body).slice(0, 800);
  const [, call, args, tail] = m;
  const res = parseResult(`= ${tail}`);
  if (call === 'openat' || call === 'open') {
    const path = parseStrings(args)[0];
    if (path == null) return null;
    return { pid, call: 'open', path, flags: /O_[A-Z|_]+/.exec(args)?.[0] ?? '', raw, ...res };
  }
  if (call === 'execve') {
    const strs = parseStrings(args);
    const file = strs[0] ?? '';
    const arrM = /\[(.*?)\](?=,\s*(0x|\[|NULL))/.exec(args);
    const argv = arrM ? parseStrings(arrM[1]) : strs.slice(1);
    return { pid, call: 'execve', file, argv, raw, ...res };
  }
  if (call === 'connect') {
    if (/sa_family=AF_UNIX/.test(args)) return { pid, call: 'connect', family: 'unix', path: parseStrings(args)[0], ...res };
    const port = /sin6?_port=htons\((\d+)\)/.exec(args)?.[1];
    const ip = /inet_addr\("([^"]+)"\)/.exec(args)?.[1] ?? /inet_pton\(AF_INET6,\s*"([^"]+)"/.exec(args)?.[1];
    if (!ip) return null;
    return { pid, call: 'connect', family: /AF_INET6/.test(args) ? 'inet6' : 'inet', ip, port: port ? Number(port) : null, raw, ...res };
  }
  return null;
}

// Distinct keys kept per map. The harness result travels back as one stdout
// line, so a package that opens or connects to thousands of distinct targets
// must not be able to grow it without bound. Planted-file opens are always
// kept; anything else past the cap is counted in `dropped`, which findings.mjs
// turns into an instrument gap.
const MAX_KEYS = 400;

export function summarizeEvents(events, { ignoreExecFiles = [] } = {}) {
  const sensitive = new Map();
  const execs = [];
  const execIndex = new Map();
  const connects = new Map();
  const dropped = { sensitive: 0, connects: 0 };
  let opens = 0;
  for (const e of events) {
    if (e.call === 'open') {
      opens++;
      const cls = classifyOpen(e.path);
      if (!cls) continue;
      const key = `${cls}|${e.path}`;
      if (!sensitive.has(key) && sensitive.size >= MAX_KEYS && cls !== 'bait') { dropped.sensitive++; continue; }
      const cur = sensitive.get(key) ?? { class: cls, path: e.path, attempts: 0, succeeded: 0, errno: undefined, flags: e.flags, raw: e.raw };
      cur.attempts++;
      if (e.ok) cur.succeeded++;
      else cur.errno = e.errno;
      sensitive.set(key, cur);
    } else if (e.call === 'execve') {
      if (ignoreExecFiles.includes(e.file)) continue;
      // execvp tries each PATH entry: fold those attempts into one record.
      const base = e.file.split('/').pop();
      const key = `${base}\0${e.argv.slice(1).join('\0')}`;
      const prev = execIndex.get(key);
      if (prev) { prev.attempts++; prev.paths = [...new Set([...prev.paths, e.file])].slice(0, 8); if (e.ok) { prev.ok = true; prev.errno = undefined; prev.file = e.file; } continue; }
      if (execs.length < 400) {
        const rec = { file: e.file, argv: e.argv.slice(0, 12).map((a) => a.slice(0, 300)), ok: e.ok, errno: e.errno, class: classifyExec(e.file, e.argv), attempts: 1, paths: [e.file], raw: e.raw };
        execIndex.set(key, rec);
        execs.push(rec);
      }
    } else if (e.call === 'connect' && e.family !== 'unix') {
      const key = `${e.ip}:${e.port}`;
      if (!connects.has(key) && connects.size >= MAX_KEYS) { dropped.connects++; continue; }
      const cur = connects.get(key) ?? { ip: e.ip, port: e.port, family: e.family, attempts: 0, results: [], raw: e.raw };
      cur.attempts++;
      const r = e.ok ? 'ok' : e.errno ?? 'unknown';
      if (!cur.results.includes(r)) cur.results.push(r);
      connects.set(key, cur);
    }
  }
  return { opens, sensitive: [...sensitive.values()], execs, connects: [...connects.values()], dropped };
}

export async function parseStraceFile(file, opts = {}) {
  if (!fs.existsSync(file)) return { error: 'no strace log', opens: 0, sensitive: [], execs: [], connects: [] };
  const pending = new Map();
  const events = [];
  let lines = 0;
  const rl = readline.createInterface({ input: fs.createReadStream(file, { encoding: 'latin1' }), crlfDelay: Infinity });
  for await (const line of rl) {
    lines++;
    const e = parseLine(line, pending);
    if (!e) continue;
    // Keep memory bounded: plain opens matter only as a count.
    if (e.call === 'open' && !classifyOpen(e.path)) { events.push({ call: 'open', path: '' }); continue; }
    events.push(e);
  }
  const summary = summarizeEvents(events, opts);
  return { lines, ...summary };
}
