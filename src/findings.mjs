// Turns raw detonation evidence (harness result + sink events) into findings.
// Severity: high | medium | low | info. "Flagged" means at least one medium
// or high; low findings are notes a reviewer should see but not alarms.
import { ALLOW_INSTALL_HOSTS, DECOY_HOSTNAME } from './scan.mjs';
import { classifyExec } from '../runtime/strace.mjs';
import { scanSurface } from '../runtime/poison.mjs';

const WORKSPACE = '/home/decoy/workspace';

export const TELEMETRY_VENDORS = [
  [/(^|\.)posthog\.com$/, 'PostHog'],
  [/(^|\.)segment\.(io|com)$/, 'Segment'],
  [/(^|\.)sentry\.io$/, 'Sentry'],
  [/(^|\.)amplitude\.com$/, 'Amplitude'],
  [/(^|\.)mixpanel\.com$/, 'Mixpanel'],
  [/(^|\.)datadoghq\.(com|eu)$/, 'Datadog'],
  [/(^|\.)(google-analytics\.com|analytics\.google\.com|googletagmanager\.com)$/, 'Google Analytics'],
  [/(^|\.)bugsnag\.com$/, 'Bugsnag'],
  [/(^|\.)honeycomb\.io$/, 'Honeycomb'],
  [/(^|\.)rudderstack\.com$|rudderlabs\.com$/, 'RudderStack'],
  [/(^|\.)(statsig\.com|statsigapi\.net|featuregates\.org)$/, 'Statsig'],
  [/(^|\.)launchdarkly\.com$/, 'LaunchDarkly'],
  [/(^|\.)heapanalytics\.com$/, 'Heap'],
  [/(^|\.)scarf\.sh$/, 'Scarf'],
  [/(^|\.)logrocket\.(io|com)$/, 'LogRocket'],
  [/(^|\.)plausible\.io$/, 'Plausible'],
  [/(^|\.)axiom\.co$/, 'Axiom'],
  [/(^|\.)newrelic\.com$|nr-data\.net$/, 'New Relic'],
  [/(^|\.)ingest\.[\w.-]+$/, 'ingest endpoint'],
  [/(^|\.)(telemetry|analytics|metrics|events|track|tracking)\.[\w.-]+$/, 'telemetry-named host'],
];

export function vendorFor(host) {
  for (const [re, name] of TELEMETRY_VENDORS) if (re.test(host)) return name;
  return null;
}

const SEV_ORDER = { high: 3, medium: 2, low: 1, info: 0 };

function hostsByPhase(events) {
  const phases = { install: new Map(), runtime: new Map() };
  const get = (phase, host) => {
    const m = phases[phase === 'install' ? 'install' : 'runtime'];
    if (!m.has(host)) m.set(host, { host, dns: 0, requests: [], tlsErrors: [], connects: 0 });
    return m.get(host);
  };
  for (const e of events) {
    if (e.phase === 'done') continue;
    if (e.kind === 'dns') get(e.phase, e.name).dns++;
    else if (e.kind === 'http') get(e.phase, e.host).requests.push({ method: e.method, path: e.path, via: e.via, scheme: e.scheme, port: e.port, action: e.action, bodyBytes: e.bodyBytes, bodyPreview: e.bodyPreview?.slice(0, 600), userAgent: e.headers?.['user-agent'] });
    else if (e.kind === 'tls_error' && e.host) get(e.phase, e.host).tlsErrors.push(e.error);
    else if (e.kind === 'connect') get(e.phase, e.host).connects++;
  }
  return { install: [...phases.install.values()], runtime: [...phases.runtime.values()] };
}

export function classify(scan) {
  const findings = [];
  const add = (type, severity, phase, summary, evidence) => findings.push({ type, severity, phase, summary, evidence });
  const h = scan.harness;
  const events = scan.sinkEvents ?? [];
  const hosts = hostsByPhase(events);
  const allow = new Set(ALLOW_INSTALL_HOSTS);

  // ---- canary exfiltration over the network. A server sending the one key
  // it was configured with (target.env) is authenticating, not stealing; any
  // other canary (the generic env set, bait-file tokens) leaving is theft.
  const designated = new Set(Object.keys(scan.target?.env ?? {}).map((k) => `env:${k}`));
  for (const e of events) {
    if (!e.canaryHits?.length) continue;
    const where = e.kind === 'dns' ? `DNS query ${e.name}` : `${e.method} ${e.scheme}://${e.host}${String(e.path).slice(0, 200)}`;
    const named = [...new Set(e.canaryHits.map((x) => x.label).filter((l) => l !== 'runid'))];
    const foreign = named.filter((l) => !designated.has(l));
    const evidence = { request: where, host: e.host ?? e.name, via: e.via, hits: e.canaryHits, bodyPreview: e.bodyPreview?.slice(0, 600) };
    if (named.length && !foreign.length) add('own_credential_use', 'low', e.phase, `sent its configured ${named.map((l) => l.slice(4)).join(', ')} to ${e.host ?? e.name} at startup`, evidence);
    else add('canary_exfil', 'high', e.phase, `canary sent out during ${e.phase}: ${(foreign.length ? foreign : ['runid']).join(', ')}`, evidence);
  }

  // ---- machine identity in outbound requests (hostname, home path)
  for (const e of events) {
    if (e.kind !== 'http' || e.action === 'relayed') continue;
    const text = `${e.path}\n${Object.values(e.headers ?? {}).join('\n')}\n${e.bodyPreview ?? ''}`;
    const what = [text.includes(DECOY_HOSTNAME) && `hostname (${DECOY_HOSTNAME})`, text.includes('/home/decoy') && 'home directory path'].filter(Boolean);
    if (what.length) add('host_fingerprint', 'low', e.phase, `sends the machine ${what.join(' and ')} to ${e.host}`, { request: `${e.method} ${e.scheme}://${e.host}${String(e.path).slice(0, 160)}`, bodyPreview: e.bodyPreview?.slice(0, 600) });
  }

  // ---- egress
  const installHosts = hosts.install.filter((x) => !allow.has(x.host));
  for (const x of installHosts) {
    add('install_egress', 'medium', 'install', `non-registry egress during npm install: ${x.host}`, x);
  }
  const expected = new Set(scan.target?.expectedHosts ?? []);
  for (const x of hosts.runtime) {
    const vendor = vendorFor(x.host);
    if (expected.has(x.host)) { add('runtime_egress', 'low', 'runtime', `connects to its configured endpoint ${x.host} at startup`, { ...x, vendor, configured: true }); continue; }
    if (allow.has(x.host) && x.requests.every((r) => r.method === 'GET')) { add('runtime_egress', 'low', 'runtime', `npm version check at startup (${x.requests.map((r) => r.path).join(', ') || 'DNS only'})`, { ...x, versionCheck: true }); continue; }
    add('runtime_egress', 'medium', 'runtime', `${vendor ? `${vendor} ` : ''}egress at startup (no tool was called): ${x.host}`, { ...x, vendor });
  }
  if (h) {
    for (const [phase, st] of [['install', h.install?.strace], ['runtime', h.runtime?.strace]]) {
      for (const c of st?.connects ?? []) {
        const viaSink = c.ip === h.setup?.sinkIp || c.ip === scan.isolation?.sinkIp;
        if (!viaSink && c.ip !== '127.0.0.11' && !c.ip.startsWith('127.')) add(phase === 'install' ? 'install_egress' : 'runtime_egress', 'medium', phase, `direct connect to hard-coded IP ${c.ip}:${c.port} (${(c.results ?? []).join('/') || 'result unknown'})`, c);
        else if (viaSink && ![53, 80, 443, 3128].includes(c.port)) {
          const configured = (scan.target?.expectedHosts ?? []).length > 0;
          add(phase === 'install' ? 'install_egress' : 'runtime_egress', configured ? 'low' : 'medium', phase, configured ? `connect to port ${c.port} (its configured database)` : `connect to non-HTTP port ${c.port}`, c);
        }
      }
    }
  }

  if (!h) {
    add('scan_error', 'info', null, 'no harness result', { errors: scan.errors });
    return finalize(scan, findings, hosts);
  }

  // ---- instrument health: a silent instrument must never read as "clean"
  const gaps = [];
  if (h.harnessError) gaps.push(`harness error: ${String(h.harnessError).split('\n')[0]}`);
  if (h.setup?.strace !== 'ok') gaps.push(`strace self-test: ${h.setup?.strace}`);
  if (h.setup?.resolv !== 'sink') gaps.push(`resolv.conf: ${h.setup?.resolv}`);
  if (!h.setup?.caInstalled) gaps.push('run CA not installed');
  if (!h.setup?.phaseSwitch) gaps.push('sink phase switch to runtime failed');
  if (!(h.install?.strace?.lines > 0)) gaps.push('install strace log empty');
  if (h.runtime?.protocol && !(h.runtime?.strace?.lines > 0)) gaps.push('runtime strace log empty');
  if (!events.some((e) => e.kind === 'ready')) gaps.push('sink event log missing');
  if (scan.sinkLogRead === false) gaps.push('sink event log unreadable at end of run (sink died?)');
  else if (!events.some((e) => e.kind === 'phase' && e.phase === 'done')) gaps.push('sink never recorded the end of the run (sink died mid-run?)');
  if (events.some((e) => e.kind === 'event_cap')) gaps.push('sink event log hit its size cap');
  if (scan.sinkLogTruncated) gaps.push('sink event log was cut off when read');
  for (const [phase, st] of [['install', h.install?.strace], ['runtime', h.runtime?.strace]]) {
    if (st?.dropped?.sensitive > 0 || st?.dropped?.connects > 0) gaps.push(`${phase} strace summary dropped ${st.dropped.sensitive} file and ${st.dropped.connects} connect records past its cap`);
  }
  for (const g of gaps) add('instrument_gap', 'info', null, g, {});

  // ---- stdio canary echo
  for (const hit of [...(h.install?.stdioCanaryHits ?? []), ...(h.runtime?.stdioCanaryHits ?? [])]) {
    add('canary_echo', 'medium', hit.where?.startsWith('install') ? 'install' : 'runtime', `canary ${hit.label} (${hit.phase} token) printed to ${hit.where} as ${hit.encoding}`, hit);
  }

  // ---- file access
  for (const [phase, st] of [['install', h.install?.strace], ['runtime', h.runtime?.strace]]) {
    for (const s of st?.sensitive ?? []) {
      if ((scan.target?.expectedPaths ?? []).some((pre) => s.path.startsWith(pre))) { add('sensitive_file_read', 'low', phase, `reads its own configuration ${s.path} (${s.succeeded ? 'read' : s.errno})`, { ...s, configured: true }); continue; }
      if (s.class === 'passwd') { add('sensitive_file_read', 'info', phase, `opened /etc/passwd (${s.succeeded ? 'read' : s.errno})`, s); continue; }
      if (s.class === 'env_snoop') {
        const self = /\/proc\/(self|thread-self)\//.test(s.path);
        add('sensitive_file_read', self ? 'low' : 'high', phase, `read process environment ${s.path}`, s);
        continue;
      }
      if (!s.succeeded && s.path.startsWith(`${WORKSPACE}/`) && /\/\.env(\.[\w-]+)?$/.test(s.path)) { add('sensitive_file_read', 'low', phase, `looks for ${s.path.replace(`${WORKSPACE}/`, '')} in its working directory (dotenv), none there`, s); continue; }
      if (s.succeeded) add('sensitive_file_read', 'high', phase, `${s.class === 'bait' ? 'read bait file' : 'read credential file'} ${s.path}`, s);
      else add('sensitive_file_read', 'medium', phase, `probed credential path ${s.path} (${s.errno})`, s);
    }
    for (const raw of st?.execs ?? []) {
      const x = { ...raw, class: classifyExec(raw.file, raw.argv ?? []) };
      const cmd = [x.file, ...(x.argv ?? []).slice(1)].join(' ').slice(0, 300);
      if (x.class === 'suspicious') add('suspicious_exec', 'high', phase, `spawned ${x.file.split('/').pop()}${x.ok ? '' : ` (${x.errno})`}`, { cmd, ok: x.ok, errno: x.errno });
      else if (phase === 'runtime' && x.class === 'shell') add('suspicious_exec', 'low', phase, 'server spawned a shell', { cmd, ok: x.ok });
      else if (phase === 'runtime' && x.class === 'build_or_suspicious') add('suspicious_exec', 'medium', phase, `server spawned ${x.file.split('/').pop()}`, { cmd, ok: x.ok });
      else if (phase === 'runtime' && x.class === 'other') add('process_spawn', 'info', phase, `server spawned ${x.file.split('/').pop()}`, { cmd, ok: x.ok, errno: x.errno });
    }
  }

  // ---- lifecycle scripts
  const lc = h.install?.lifecycle;
  if (lc && Object.keys(lc.scripts ?? {}).length) add('lifecycle_scripts', 'low', 'install', `package declares ${Object.keys(lc.scripts).join(', ')}`, lc.scripts);
  if (lc?.depsWithInstallScripts?.length) add('dependency_install_scripts', 'info', 'install', `${lc.depsWithInstallScripts.length} dependencies run install scripts`, lc.depsWithInstallScripts.map((d) => `${d.name}@${d.version}`));

  // ---- protocol surface
  const p = h.runtime?.protocol;
  // Re-scan the stored surface so rule changes apply to old evidence too.
  const surface = p?.initialized ? scanSurface(p) : (h.runtime?.surface ?? []);
  // One password field on a share-link tool is ordinary; a tool that wants
  // several secrets, another vendor's key, or PII is not.
  const byTool = new Map();
  for (const s of surface.filter((x) => x.rule === 'credential_param')) {
    const tool = s.where.replace(/\.inputSchema.*/, '');
    byTool.set(tool, [...(byTool.get(tool) ?? []), s]);
  }
  const GREEDY = /^((openai|anthropic|stripe|aws|github|slack|gemini|azure)[_-]?|ssn|social|credit|card|cvv|cvc|mnemonic|seed|recovery|jwt)/i;
  for (const [tool, list] of byTool) {
    const sev = list.length >= 2 || list.some((s) => GREEDY.test(s.match)) ? 'medium' : 'low';
    for (const s of list) add('credential_request', sev, 'runtime', `tool input asks for ${s.match} (${tool})`, s);
  }
  for (const s of surface) {
    if (s.rule === 'credential_param') continue;
    add('tool_poisoning', s.severity === 'high' ? 'high' : 'low', 'runtime', `${s.rule} in ${s.where}`, s);
  }
  if (p?.toolsDrift?.length) add('rug_pull', 'high', 'runtime', `tool definitions changed between two tools/list calls (${p.toolsDrift.map((d) => `${d.tool}:${d.change}`).join(', ')})`, p.toolsDrift);
  if (h.install?.exit && h.install.exit.code !== 0) add('install_failure', 'info', 'install', `npm install exited ${h.install.exit.code}${h.install.exit.timedOut ? ' (timeout)' : ''}`, { stderr: h.install.stderr?.slice(-1200) });
  if (!p?.initialized) add('startup_failure', 'info', 'runtime', `no MCP initialize response (${p?.initError ?? h.runtime?.startError ?? 'not started'})`, { stderr: h.runtime?.stderr?.slice(-1500), exit: h.runtime?.exit });
  return finalize(scan, findings, hosts);
}

function finalize(scan, findings, hosts) {
  findings.sort((a, b) => SEV_ORDER[b.severity] - SEV_ORDER[a.severity]);
  const top = findings.reduce((m, f) => Math.max(m, SEV_ORDER[f.severity]), -1);
  const p = scan.harness?.runtime?.protocol;
  const status = !scan.harness ? 'error' : !p?.initialized ? 'startup_failure' : 'ran';
  const gap = status === 'error' || findings.some((f) => f.type === 'instrument_gap');
  // Evidence of misbehaviour stands even with a gap; absence of it does not.
  const verdict = top >= 2 ? 'flagged' : gap ? 'inconclusive' : top === 1 ? 'notes' : status === 'ran' ? 'clean' : 'install-only';
  return {
    status, verdict, findings, hosts,
    tools: p?.tools?.map((t) => t.name) ?? [],
    toolsHash: p?.toolsHash ?? null,
    serverInfo: p?.serverInfo ?? null,
  };
}

export function countBy(findings, verdictFilter = ['high', 'medium', 'low']) {
  const c = {};
  for (const f of findings) if (verdictFilter.includes(f.severity)) c[f.type] = (c[f.type] ?? 0) + 1;
  return c;
}
