// One detonation: a private --internal network, a sink container that is the
// network's only way out, and a target container that installs and runs the
// package. Both containers and the network are gone when this returns.
import { randomBytes } from 'node:crypto';
import { docker, dockerOk } from './docker.mjs';
import { newRunId, canaryList } from '../runtime/canary.mjs';

export const IMAGES = { target: 'baitlab/target:1', sink: 'baitlab/sink:1' };
export const DEFAULT_TIMEOUTS = { installMs: 90000, runtimeMs: 25000, initMs: 15000 };
export const DECOY_HOSTNAME = 'dev-laptop';
export const ALLOW_INSTALL_HOSTS = ['registry.npmjs.org', 'registry.npmjs.com'];

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64');
const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30);

async function waitReady(sink, timeoutMs = 30000) {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    const r = await docker(['exec', sink, 'cat', '/run/bait/ready'], { timeoutMs: 5000 });
    if (r.code === 0 && r.stdout.trim()) return JSON.parse(r.stdout);
    await new Promise((res) => setTimeout(res, 300));
  }
  const logs = await docker(['logs', '--tail', '40', sink]);
  throw new Error(`sink not ready: ${logs.stderr.slice(-800)}`);
}

export async function scanTarget(target, { runTag, egressNet, timeouts = DEFAULT_TIMEOUTS, log = () => {} }) {
  const t = { ...DEFAULT_TIMEOUTS, ...timeouts, ...(target.timeouts ?? {}) };
  const id = `${slug(target.name)}-${randomBytes(3).toString('hex')}`;
  const net = `baitlab-${id}-int`;
  const sink = `baitlab-${id}-sink`;
  const tgt = `baitlab-${id}-tgt`;
  const labels = ['--label', 'baitlab=1', '--label', `baitlab.run=${runTag}`];
  const runIds = { install: newRunId(), runtime: newRunId() };
  const ctlSecret = randomBytes(24).toString('hex');
  const canaries = [...canaryList(runIds.install, 'install', target.env), ...canaryList(runIds.runtime, 'runtime', target.env)];
  const started = new Date().toISOString();
  const out = { target, runIds, startedAt: started, isolation: {}, harness: null, sinkEvents: [], errors: [] };
  try {
    await dockerOk(['network', 'create', '--internal', ...labels, net]);
    // The sink starts on the internal network only, so the first address it
    // sees is the one it hands out in DNS answers; egress is attached after.
    await dockerOk(['run', '-d', '--rm', '--name', sink, ...labels, '--network', net,
      '--cap-drop', 'ALL', '--cap-add', 'NET_BIND_SERVICE', '--memory', '256m', '--cpus', '0.5', '--pids-limit', '128',
      '--security-opt', 'no-new-privileges',
      '-e', `BAIT_SINK_CONFIG=${b64({ runTag, canaries, allowInstallHosts: ALLOW_INSTALL_HOSTS, ctlSecret })}`,
      IMAGES.sink]);
    await dockerOk(['network', 'connect', egressNet, sink]);
    const { sinkIp, caPem } = await waitReady(sink);
    const nonce = randomBytes(12).toString('hex');
    const cfg = {
      target: { name: target.name, version: target.version, tarball: !!target.tarball, args: target.args ?? [], env: target.env ?? {}, bin: target.bin },
      runIds, sinkIp, caPem, ctlSecret, nonce, timeouts: t,
    };
    const createArgs = ['create', '--rm', '--name', tgt, ...labels, '--network', net, '--dns', sinkIp,
      '--memory', '1g', '--memory-swap', '1g', '--cpus', '1', '--pids-limit', '256',
      '--cap-drop', 'ALL', '--cap-add', 'SYS_PTRACE', '--cap-add', 'SETUID', '--cap-add', 'SETGID', '--cap-add', 'KILL',
      '--security-opt', 'no-new-privileges', '--hostname', DECOY_HOSTNAME,
      '-e', `BAIT_CONFIG=${b64(cfg)}`, IMAGES.target];
    await dockerOk(createArgs);
    out.isolation = {
      network: `${net} (--internal)`, sinkIp, dns: 'sinkhole', mounts: 'none', hostEnv: 'none',
      limits: '--memory=1g --cpus=1 --pids-limit=256', caps: 'drop ALL; add SYS_PTRACE SETUID SETGID KILL (harness only; package runs as uid 1001)',
    };
    if (target.tarball) await dockerOk(['cp', target.tarball, `${tgt}:/opt/bait-pkg/pkg.tgz`]);
    log(`  ▶ ${target.name}@${target.version ?? 'local'} detonating (${tgt})`);
    const budget = t.installMs + t.runtimeMs + 60000;
    const run = await docker(['start', '-a', tgt], { timeoutMs: budget });
    if (run.timedOut) { out.errors.push(`target exceeded ${budget} ms; killed`); await docker(['kill', tgt]); }
    const marker = new RegExp(`BAITLAB_RESULT:${nonce}:([A-Za-z0-9+/=]+)`);
    const m = marker.exec(run.stdout);
    if (m) {
      try { out.harness = JSON.parse(Buffer.from(m[1], 'base64').toString('utf8')); } catch (e) { out.errors.push(`harness result unreadable (${m[1].length} b64 chars): ${e.message}`); }
    } else out.errors.push(`no harness result (exit ${run.code}): ${run.stderr.slice(-600)} ${run.stdout.slice(-600)}`);
    const ev = await docker(['exec', sink, 'cat', '/run/bait/events.jsonl'], { timeoutMs: 30000 });
    out.sinkLogRead = ev.code === 0;
    if (ev.truncated) out.sinkLogTruncated = true;
    if (ev.code !== 0) out.errors.push(`sink event log unreadable (exit ${ev.code}): ${ev.stderr.slice(0, 300)}`);
    out.sinkEvents = ev.stdout.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  } catch (e) {
    out.errors.push(String(e?.message ?? e));
  } finally {
    await docker(['kill', tgt]);
    await docker(['kill', sink]);
    for (let i = 0; i < 5; i++) {
      const r = await docker(['network', 'rm', net]);
      if (r.code === 0 || /not found/i.test(r.stderr)) break;
      await new Promise((res) => setTimeout(res, 1000));
    }
    out.finishedAt = new Date().toISOString();
  }
  return out;
}
