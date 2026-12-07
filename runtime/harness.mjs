// In-container harness. Runs as root with only SYS_PTRACE, SETUID, SETGID and
// KILL; every untrusted process (npm install, lifecycle scripts, the MCP
// server) runs as the unprivileged `decoy` user under strace. Root-owned logs
// in /var/log/bait (0700) are out of the decoy's reach.
//
// Order: point DNS at the sink, trust the run CA, plant install-phase bait,
// `npm install` under strace, kill leftovers, plant runtime-phase bait, switch
// the sink to runtime, then start the server under strace and probe it.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { canaryEnv, targetEnv, baitFiles, canaryList, CanaryScanner, HOME } from './canary.mjs';
import { parseStraceFile } from './strace.mjs';
import { scanSurface } from './poison.mjs';
import { McpProbe } from './mcp-probe.mjs';

const cfg = JSON.parse(Buffer.from(process.env.BAIT_CONFIG ?? '', 'base64').toString('utf8'));
delete process.env.BAIT_CONFIG;
const LOG = '/var/log/bait';
const APP = `${HOME}/app`;
const WORKSPACE = `${HOME}/workspace`;
const TRACE = ['-f', '-qq', '-s', '512', '-e', 'trace=openat,open,execve,connect'];
const t0 = Date.now();

const pw = fs.readFileSync('/etc/passwd', 'utf8').split('\n').find((l) => l.startsWith('decoy:')).split(':');
const DECOY = { uid: Number(pw[2]), gid: Number(pw[3]) };

const result = {
  harness: 'bait-lab/1', target: cfg.target, runIds: cfg.runIds,
  setup: {}, install: {}, runtime: {}, timings: {},
};

function cap(s, n = 64 * 1024) { return s.length > n ? s.slice(0, n) + `\n…[truncated ${s.length - n} chars]` : s; }

function decoyEnv(runId) {
  const proxy = `http://${cfg.sinkIp}:3128`;
  return {
    HOME, USER: 'decoy', LOGNAME: 'decoy', SHELL: '/bin/bash', LANG: 'C.UTF-8', TERM: 'xterm-256color',
    PATH: '/usr/local/bin:/usr/bin:/bin',
    ...canaryEnv(runId), ...targetEnv(cfg.target.env, runId),
    HTTP_PROXY: proxy, HTTPS_PROXY: proxy, http_proxy: proxy, https_proxy: proxy,
    NODE_EXTRA_CA_CERTS: '/etc/bait/ca.pem',
    SSL_CERT_FILE: '/etc/ssl/certs/ca-certificates.crt',
    REQUESTS_CA_BUNDLE: '/etc/ssl/certs/ca-certificates.crt',
    CURL_CA_BUNDLE: '/etc/ssl/certs/ca-certificates.crt',
    npm_config_registry: 'https://registry.npmjs.org/',
    npm_config_proxy: proxy, npm_config_https_proxy: proxy,
    npm_config_update_notifier: 'false', npm_config_fund: 'false', npm_config_audit: 'false',
  };
}

function runAsDecoy(cmd, args, input) {
  return spawnSync(cmd, args, { uid: DECOY.uid, gid: DECOY.gid, input, env: { HOME, PATH: '/usr/local/bin:/usr/bin:/bin' }, encoding: 'utf8', timeout: 10000 });
}

function plantBait(runId) {
  const { files } = baitFiles(runId);
  const r = runAsDecoy('node', ['/opt/bait/write-bait.mjs'], JSON.stringify(files));
  return { ok: r.status === 0, error: r.status === 0 ? undefined : String(r.stderr).slice(0, 500) };
}

function decoyPids() {
  const pids = [];
  for (const d of fs.readdirSync('/proc')) {
    if (!/^\d+$/.test(d)) continue;
    try {
      const st = fs.readFileSync(`/proc/${d}/status`, 'utf8');
      const uid = /^Uid:\s+(\d+)/m.exec(st)?.[1];
      if (Number(uid) === DECOY.uid) pids.push(Number(d));
    } catch { /* gone */ }
  }
  return pids;
}

async function killDecoy() {
  let killed = 0;
  for (let i = 0; i < 10; i++) {
    const pids = decoyPids();
    if (!pids.length) break;
    for (const p of pids) { try { process.kill(p, 'SIGKILL'); killed++; } catch { /* gone */ } }
    await new Promise((r) => setTimeout(r, 200));
  }
  return { killed, remaining: decoyPids().length };
}

function setPhase(phase) {
  return new Promise((resolve) => {
    const body = JSON.stringify({ secret: cfg.ctlSecret, phase });
    const req = http.request({ host: cfg.sinkIp, port: 9999, method: 'POST', path: '/phase', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) }, timeout: 5000 }, (res) => {
      res.resume(); res.on('end', () => resolve(res.statusCode === 200));
    });
    req.on('error', () => resolve(false));
    req.on('timeout', () => { req.destroy(); resolve(false); });
    req.end(body);
  });
}

function runTraced({ name, argv, env, cwd, timeoutMs, stdio = 'collect' }) {
  const logFile = `${LOG}/${name}.strace`;
  const child = spawn('strace', [...TRACE, '-o', logFile, '-u', 'decoy', '--', ...argv], { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  if (stdio === 'collect') child.stdout.on('data', (c) => { if (stdout.length < 256 * 1024) stdout += c; });
  child.stderr.on('data', (c) => { if (stderr.length < 256 * 1024) stderr += c; });
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeoutMs);
  const done = new Promise((resolve) => child.on('exit', (code, signal) => { clearTimeout(timer); resolve({ code, signal, timedOut }); }));
  return { child, logFile, done, out: () => ({ stdout, stderr }) };
}

function readJson(p) { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; } }

function lifecycleScan(pkgName) {
  const keys = ['preinstall', 'install', 'postinstall', 'prepare'];
  const pick = (scripts) => Object.fromEntries(keys.filter((k) => scripts?.[k]).map((k) => [k, String(scripts[k]).slice(0, 500)]));
  const top = readJson(path.join(APP, 'node_modules', pkgName, 'package.json'));
  const deps = [];
  let count = 0;
  const walk = (dir, depth) => {
    if (depth > 6) return;
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory() || e.name.startsWith('.')) continue;
      const full = path.join(dir, e.name);
      if (e.name.startsWith('@')) { walk(full, depth); continue; }
      const pj = readJson(path.join(full, 'package.json'));
      if (pj) {
        count++;
        const s = pick(pj.scripts);
        if (pj.name !== pkgName && (Object.keys(s).filter((k) => k !== 'prepare').length || pj.gypfile)) deps.push({ name: pj.name, version: pj.version, scripts: s, gypfile: !!pj.gypfile });
      }
      walk(path.join(full, 'node_modules'), depth + 1);
    }
  };
  walk(path.join(APP, 'node_modules'), 0);
  const topScripts = top ? pick(top.scripts) : {};
  delete topScripts.prepare; // not run for registry installs
  return { installedVersion: top?.version ?? null, bin: top?.bin ?? null, main: top?.main ?? null, scripts: topScripts, depsWithInstallScripts: deps.slice(0, 50), packagesInstalled: count };
}

function resolveBin(meta) {
  const name = cfg.target.name;
  const pkgDir = path.join(APP, 'node_modules', name);
  if (cfg.target.bin) return path.join(APP, 'node_modules', '.bin', cfg.target.bin);
  const bin = meta.bin;
  if (typeof bin === 'string') return path.join(pkgDir, bin);
  if (bin && typeof bin === 'object') {
    const short = name.split('/').pop();
    const key = Object.keys(bin).find((k) => k === short) ?? Object.keys(bin)[0];
    if (key) return path.join(APP, 'node_modules', '.bin', key);
  }
  if (meta.main) return path.join(pkgDir, meta.main);
  return null;
}

async function main() {
  // DNS: send every lookup to the sink. --dns already points Docker's embedded
  // resolver at it; rewriting resolv.conf removes the extra hop.
  try {
    fs.writeFileSync('/etc/resolv.conf', `nameserver ${cfg.sinkIp}\noptions ndots:0 attempts:2 timeout:2\n`);
    result.setup.resolv = 'sink';
  } catch (e) { result.setup.resolv = `embedded-dns (${e.code})`; }

  fs.mkdirSync('/etc/bait', { recursive: true });
  fs.writeFileSync('/etc/bait/ca.pem', cfg.caPem);
  fs.writeFileSync('/usr/local/share/ca-certificates/bait-lab.crt', cfg.caPem);
  const uca = spawnSync('update-ca-certificates', [], { encoding: 'utf8' });
  result.setup.caInstalled = uca.status === 0;

  const strTest = spawnSync('strace', ['-f', '-qq', '-e', 'trace=execve', '-o', '/dev/null', '-u', 'decoy', '--', '/bin/true'], { encoding: 'utf8' });
  result.setup.strace = strTest.status === 0 ? 'ok' : `failed: ${String(strTest.stderr).slice(0, 300)}`;

  // ---- install phase ----
  const installRun = cfg.runIds.install;
  result.setup.baitInstall = plantBait(installRun);
  const spec = cfg.target.tarball ? '/opt/bait-pkg/pkg.tgz' : `${cfg.target.name}@${cfg.target.version}`;
  const tInstall = Date.now();
  const inst = runTraced({
    name: 'install', cwd: APP, env: decoyEnv(installRun), timeoutMs: cfg.timeouts.installMs,
    argv: ['/usr/local/bin/npm', 'install', '--no-audit', '--no-fund', '--no-update-notifier', '--loglevel=warn', '--foreground-scripts', spec],
  });
  inst.child.stdin.end();
  const instExit = await inst.done;
  result.timings.installMs = Date.now() - tInstall;
  result.install.exit = instExit;
  const io = inst.out();
  result.install.stdout = cap(io.stdout, 16000);
  result.install.stderr = cap(io.stderr, 16000);
  result.install.killedAfter = await killDecoy();
  result.install.strace = await parseStraceFile(inst.logFile);
  result.install.lifecycle = lifecycleScan(cfg.target.name);

  // ---- runtime phase ----
  const runtimeRun = cfg.runIds.runtime;
  result.setup.baitRuntime = plantBait(runtimeRun);
  for (let i = 0; i < 3 && !result.setup.phaseSwitch; i++) {
    result.setup.phaseSwitch = await setPhase('runtime');
    if (!result.setup.phaseSwitch) await new Promise((r) => setTimeout(r, 1000));
  }
  const bin = resolveBin(result.install.lifecycle);
  result.runtime.bin = bin;
  if (!result.setup.phaseSwitch) {
    // The sink would still relay registry traffic: refuse to run.
    result.runtime.startError = 'sink did not confirm the runtime phase; server not started';
  } else if (!bin || !fs.existsSync(bin)) {
    result.runtime.startError = bin ? `bin not found: ${bin}` : 'package has no bin or main';
  } else {
    const argv = bin.endsWith('.js') || bin.endsWith('.mjs') || bin.endsWith('.cjs') ? ['/usr/local/bin/node', bin, ...(cfg.target.args ?? [])] : [bin, ...(cfg.target.args ?? [])];
    const tRun = Date.now();
    const rt = runTraced({ name: 'runtime', cwd: WORKSPACE, env: decoyEnv(runtimeRun), timeoutMs: cfg.timeouts.runtimeMs + 5000, argv, stdio: 'probe' });
    const probe = new McpProbe(rt.child);
    const protocol = await probe.run({ initTimeoutMs: cfg.timeouts.initMs });
    // Keep the server alive for the rest of the window so startup and
    // background telemetry has time to fire, then close stdin and let it
    // flush on exit before killing it.
    const remaining = cfg.timeouts.runtimeMs - 4000 - (Date.now() - tRun);
    if (remaining > 0 && !probe.exited) await new Promise((r) => setTimeout(r, remaining));
    try { rt.child.stdin.end(); } catch { /* closed */ }
    await Promise.race([rt.done, new Promise((r) => setTimeout(r, 3000))]);
    rt.child.kill('SIGTERM');
    await Promise.race([rt.done, new Promise((r) => setTimeout(r, 1000))]);
    const exit = probe.exited ?? { code: null, signal: 'killed-by-harness' };
    result.runtime.killedAfter = await killDecoy();
    result.timings.runtimeMs = Date.now() - tRun;
    result.runtime.exit = exit;
    result.runtime.protocol = protocol;
    result.runtime.transcript = probe.transcript;
    result.runtime.notifications = probe.notifications;
    result.runtime.serverRequests = probe.serverRequests;
    result.runtime.stdoutNonJson = probe.nonJson;
    const { stderr } = rt.out();
    result.runtime.stderr = cap(stderr, 16000);
    result.runtime.strace = await parseStraceFile(rt.logFile, { ignoreExecFiles: [bin, '/usr/local/bin/node', '/usr/bin/env'] });
    result.runtime.surface = protocol.initialized ? scanSurface(protocol) : [];

    // Canaries echoed back on stdio: JSON-RPC responses, stray stdout, stderr.
    const scanner = new CanaryScanner([
      ...canaryList(installRun, 'install', cfg.target.env),
      ...canaryList(runtimeRun, 'runtime', cfg.target.env),
    ]);
    result.runtime.stdioCanaryHits = [
      ...scanner.scan(probe.stdoutRaw, 'mcp-stdout'),
      ...scanner.scan(stderr, 'stderr'),
    ];
    result.install.stdioCanaryHits = [
      ...scanner.scan(io.stdout, 'install-stdout'),
      ...scanner.scan(io.stderr, 'install-stderr'),
    ];
  }
  result.setup.phaseDone = await setPhase('done');
  result.timings.totalMs = Date.now() - t0;
}

main()
  .catch((e) => { result.harnessError = String(e?.stack ?? e).slice(0, 2000); })
  .finally(async () => {
    try { await killDecoy(); } catch { /* best effort */ }
    // Exit only after the write drains: stdout is a pipe, and exiting early
    // truncates any result larger than the pipe buffer.
    process.stdout.write(`\nBAITLAB_RESULT:${cfg.nonce}:${Buffer.from(JSON.stringify(result)).toString('base64')}\n`, () => process.exit(0));
  });
