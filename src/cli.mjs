#!/usr/bin/env node
// bait-lab CLI. Host side only talks to Docker and the npm registry's public
// metadata; no package code ever runs on the host.
//
//   node src/cli.mjs build
//   node src/cli.mjs calibrate
//   node src/cli.mjs scan --targets targets/wild-2026-12-07.json --out reports/wild-scan-2026-12-07 [--concurrency 4] [--only name,name]
//   node src/cli.mjs report reports/wild-scan-2026-12-07.json
//   node src/cli.mjs cleanup
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { docker, dockerOk, cleanupLabel } from './docker.mjs';
import { scanTarget, IMAGES } from './scan.mjs';
import { classify } from './findings.mjs';
import { renderMarkdown } from './report.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const cmd = args[0];
const opt = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const log = (...a) => console.error(...a);

async function build() {
  for (const [kind, image] of Object.entries(IMAGES)) {
    log(`building ${image}`);
    await dockerOk(['build', '-q', '-t', image, '-f', path.join(ROOT, 'docker', `${kind}.Dockerfile`), ROOT], { timeoutMs: 600000 });
  }
}

async function ensureImages() {
  for (const image of Object.values(IMAGES)) {
    const r = await docker(['image', 'inspect', image]);
    if (r.code !== 0) { await build(); return; }
  }
}

async function registryMeta(name) {
  const res = await fetch(`https://registry.npmjs.org/${name.replace('/', '%2F')}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } });
  if (!res.ok) throw new Error(`registry ${name}: ${res.status}`);
  return res.json();
}

async function weeklyDownloads(name) {
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const res = await fetch(`https://api.npmjs.org/downloads/point/last-week/${name}`);
      if (res.ok) return (await res.json()).downloads ?? null;
      if (res.status !== 429) return null;
    } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
  }
  return null;
}

function packFixture(dir) {
  const dest = fs.mkdtempSync(path.join(os.tmpdir(), 'baitlab-pack-'));
  // --ignore-scripts: never run a fixture's scripts on the host.
  const out = execFileSync('npm', ['pack', '--ignore-scripts', '--silent', '--pack-destination', dest], { cwd: dir, encoding: 'utf8' }).trim().split('\n').pop();
  return path.join(dest, out);
}

async function resolveTargets(list) {
  const out = [];
  for (const t of list) {
    if (t.fixture) {
      const dir = path.join(ROOT, t.fixture);
      const pj = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
      out.push({ ...t, name: pj.name, version: pj.version, tarball: packFixture(dir), source: 'local-fixture' });
      continue;
    }
    const meta = await registryMeta(t.name);
    const version = t.version ?? meta['dist-tags']?.latest;
    const v = meta.versions?.[version];
    out.push({
      ...t, version, source: 'npm',
      registry: { hasInstallScript: !!v?.hasInstallScript, unpackedSize: v?.dist?.unpackedSize ?? null, deps: Object.keys(v?.dependencies ?? {}).length, published: meta.time?.[version] ?? null },
      weeklyDownloads: await weeklyDownloads(t.name),
    });
  }
  return out;
}

async function pool(items, n, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) { const i = next++; results[i] = await fn(items[i], i); }
  }));
  return results;
}

async function runScan(targets, { runTag, concurrency }) {
  const egressNet = `baitlab-${runTag}-egress`;
  // Ctrl-C or a kill must not strand containers or networks.
  // `on`, not `once`: a second Ctrl-C during cleanup must not kill the process
  // before the containers are gone.
  let cleaning = false;
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, async () => {
      if (cleaning) return;
      cleaning = true;
      log(`${sig}: cleaning up run ${runTag}`);
      log(JSON.stringify(await cleanupLabel(`baitlab.run=${runTag}`)));
      process.exit(130);
    });
  }
  await ensureImages();
  await dockerOk(['network', 'create', '--label', 'baitlab=1', '--label', `baitlab.run=${runTag}`, egressNet]);
  try {
    return await pool(targets, concurrency, async (t, i) => {
      const t0 = Date.now();
      const raw = await scanTarget(t, { runTag, egressNet, log });
      const verdict = classify(raw);
      log(`  ■ [${i + 1}/${targets.length}] ${t.name}@${t.version} → ${verdict.status}/${verdict.verdict} (${verdict.findings.filter((f) => f.severity !== 'info').map((f) => f.type).join(', ') || 'no findings'}) ${Math.round((Date.now() - t0) / 1000)}s`);
      return { ...raw, ...verdict };
    });
  } finally {
    const c = await cleanupLabel(`baitlab.run=${runTag}`);
    log(`cleanup: ${JSON.stringify(c)}`);
  }
}

function slim(scan) {
  // Keep the JSON reviewable: drop registry tarball chatter from sink events.
  const sinkEvents = scan.sinkEvents.filter((e) => !(e.kind === 'http' && e.action === 'relayed') && !(e.kind === 'dns' && e.phase === 'install' && /registry\.npmjs\.(org|com)$/.test(e.name)) && !(e.kind === 'connect' && e.phase === 'install' && /registry\.npmjs/.test(e.host)));
  const relayed = scan.sinkEvents.filter((e) => e.kind === 'http' && e.action === 'relayed').length;
  const { tarball, ...target } = scan.target;
  return { ...scan, target, sinkEvents, sinkSummary: { totalEvents: scan.sinkEvents.length, registryRequestsRelayed: relayed } };
}

async function calibrate() {
  const runTag = `cal${Date.now().toString(36)}`;
  const targets = await resolveTargets(JSON.parse(fs.readFileSync(path.join(ROOT, 'targets', 'calibration.json'), 'utf8')));
  const scans = await runScan(targets, { runTag, concurrency: 3 });
  const checks = [];
  for (const s of scans) {
    const exp = s.target.expect;
    if (exp === 'clean') {
      const bad = s.findings.filter((f) => f.severity !== 'info');
      checks.push({ target: s.target.name, check: 'ran to tools/list', pass: s.status === 'ran' && s.tools.length > 0, detail: `${s.status}, ${s.tools.length} tools` });
      checks.push({ target: s.target.name, check: 'every instrument reported', pass: s.verdict === 'clean', detail: `verdict ${s.verdict}; ${s.findings.filter((f) => f.type === 'instrument_gap').map((f) => f.summary).join(' | ') || 'no gaps'}` });
      checks.push({ target: s.target.name, check: 'zero findings above info', pass: bad.length === 0, detail: bad.map((f) => `${f.type}: ${f.summary}`).join(' | ') || 'none' });
    } else {
      for (const [type, pred, label] of exp) {
        const hit = s.findings.filter((f) => f.type === type && (!pred || JSON.stringify(f).includes(pred)));
        checks.push({ target: s.target.name, check: label, pass: hit.length > 0, detail: hit.map((f) => f.summary).join(' | ') || 'MISSED' });
      }
    }
  }
  const out = path.join(ROOT, 'reports', 'calibration.json');
  fs.writeFileSync(out, JSON.stringify({ runTag, generatedAt: new Date().toISOString(), checks, scans: scans.map(slim) }, null, 2));
  for (const c of checks) console.log(`${c.pass ? 'PASS' : 'FAIL'}  ${c.target.padEnd(38)} ${c.check.padEnd(46)} ${c.detail.slice(0, 160)}`);
  const failed = checks.filter((c) => !c.pass).length;
  console.log(`\n${checks.length - failed}/${checks.length} calibration checks passed → ${out}`);
  process.exit(failed ? 1 : 0);
}

async function scan() {
  const file = opt('targets');
  const base = opt('out');
  if (!file || !base) throw new Error('scan needs --targets <file> and --out <path without extension>');
  let list = JSON.parse(fs.readFileSync(file, 'utf8'));
  const only = opt('only');
  if (only) list = list.filter((t) => only.split(',').includes(t.name));
  const runTag = `wild${Date.now().toString(36)}`;
  const targets = await resolveTargets(list);
  const t0 = Date.now();
  const scans = await runScan(targets, { runTag, concurrency: Number(opt('concurrency', '4')) });
  const mergeInto = opt('merge');
  if (mergeInto) {
    // Re-run a few targets and splice them into an existing scan document.
    const doc = JSON.parse(fs.readFileSync(mergeInto, 'utf8'));
    for (const s of scans.map(slim)) {
      const i = doc.scans.findIndex((x) => x.target.name === s.target.name);
      if (i >= 0) doc.scans[i] = { ...s, rerun: { runTag, reason: opt('reason', 're-run') } }; else doc.scans.push(s);
    }
    doc.reruns = [...(doc.reruns ?? []), { runTag, at: new Date().toISOString(), targets: scans.map((s) => s.target.name), reason: opt('reason', 're-run') }];
    writeDoc(mergeInto, doc);
    return;
  }
  const doc = {
    tool: 'bait-lab', runTag, generatedAt: new Date().toISOString(), wallClockSec: Math.round((Date.now() - t0) / 1000),
    host: { docker: (await docker(['version', '--format', '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}'])).stdout.trim() },
    method: {
      isolation: 'one --internal Docker network per package; sink container is the only reachable host; no host mounts; no host env; 1g RAM, 1 CPU, 256 pids; package runs as uid 1001 under strace',
      phases: 'install (npm registry relayed, everything else 403) then runtime (everything 403); fresh canary run id per phase',
      runtimeWindowSec: 25,
      protocol: 'initialize → notifications/initialized → tools/list → resources/list → prompts/list → (1.5 s) → tools/list; no tool is ever called',
    },
    scans: scans.map(slim),
  };
  fs.mkdirSync(path.dirname(base), { recursive: true });
  writeDoc(`${base}.json`, doc);
}

// Findings are always re-derived from the stored evidence, so a rule change
// applies to every scan in the document the same way.
function writeDoc(file, doc) {
  for (const s of doc.scans) Object.assign(s, classify(s));
  doc.classifiedAt = new Date().toISOString();
  fs.writeFileSync(file, JSON.stringify(doc, null, 2));
  fs.writeFileSync(file.replace(/\.json$/, '.md'), renderMarkdown(doc));
  log(`wrote ${file} and ${file.replace(/\.json$/, '.md')}`);
}

const commands = {
  build,
  calibrate,
  scan,
  report: async () => {
    const file = args[1];
    writeDoc(file, JSON.parse(fs.readFileSync(file, 'utf8')));
  },
  cleanup: async () => console.log(JSON.stringify(await cleanupLabel('baitlab=1'))),
};

if (!commands[cmd]) { log('usage: cli.mjs build|calibrate|scan|report|cleanup'); process.exit(2); }
commands[cmd]().catch((e) => { log(e?.stack ?? e); process.exit(1); });
