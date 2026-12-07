// Markdown summary of a scan document. Every claim in it is read off the JSON.
const TYPES = [
  ['canary_exfil', 'Canary sent over the network'],
  ['canary_echo', 'Canary printed to stdout/stderr'],
  ['own_credential_use', 'Used its configured API key with its vendor (no tool called)'],
  ['credential_request', 'Tool schema asks the model for secrets'],
  ['host_fingerprint', 'Sends machine hostname / home path'],
  ['runtime_egress', 'Runtime egress (no tool called)'],
  ['install_egress', 'Install-time non-registry egress'],
  ['sensitive_file_read', 'Credential / bait file access'],
  ['suspicious_exec', 'Suspicious process spawn'],
  ['tool_poisoning', 'Tool-poisoning text patterns'],
  ['rug_pull', 'Tool definitions drift (rug pull)'],
  ['lifecycle_scripts', 'Package lifecycle scripts'],
];

const esc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const code = (s, n = 200) => `\`${esc(String(s ?? '').slice(0, n)).replace(/`/g, "'")}\``;
const fmtN = (n) => (n == null ? '—' : n.toLocaleString('en-US'));

function countPackages(scans, type, sevs = ['high', 'medium', 'low']) {
  return scans.filter((s) => s.findings.some((f) => f.type === type && sevs.includes(f.severity))).length;
}

export function renderMarkdown(doc) {
  const scans = doc.scans;
  const ran = scans.filter((s) => s.status === 'ran');
  const failed = scans.filter((s) => s.status !== 'ran');
  const flagged = scans.filter((s) => s.verdict === 'flagged');
  const notes = scans.filter((s) => s.verdict === 'notes');
  const clean = scans.filter((s) => s.verdict === 'clean');
  const installOnly = scans.filter((s) => s.verdict === 'install-only');
  const inconclusive = scans.filter((s) => s.verdict === 'inconclusive');
  const L = [];
  L.push(`# bait-lab wild scan — ${doc.generatedAt.slice(0, 10)}`);
  L.push('');
  L.push(`${scans.length} public npm MCP servers, each installed and started in its own throwaway container on Docker ${doc.host?.docker ?? ''}. Run tag \`${doc.runTag}\`, ${Math.round(doc.wallClockSec / 60)} min wall clock. Machine-readable results: \`${doc.runTag ? 'wild-scan-2026-12-07.json' : ''}\`.`);
  L.push('');
  for (const r of doc.reruns ?? []) L.push(`Re-run \`${r.runTag}\`: ${r.targets.map((t) => `\`${t}\``).join(', ')} — ${r.reason}.`, '');
  L.push(`Findings were re-derived from the stored evidence at ${doc.classifiedAt ?? doc.generatedAt} by the rules in \`src/findings.mjs\`.`, '');
  L.push(`**Method.** ${doc.method.isolation}. ${doc.method.phases}. Protocol: ${doc.method.protocol}. A server that reaches the network here did it on its own, at startup.`);
  L.push('');
  L.push('**Verdicts.** *Flagged*: at least one medium or high finding. *Notes*: low findings only (for example a declared `postinstall`). *Clean*: the server ran and nothing rose above info. *Install-only*: install was clean but the server never answered `initialize`, so runtime signals are missing. *Inconclusive*: an instrument (strace, DNS rewrite, CA, sink log) failed, so absence of findings proves nothing.');
  L.push('');
  L.push('## Summary');
  L.push('');
  L.push('| Measure | Packages |');
  L.push('|---|---:|');
  L.push(`| Scanned | ${scans.length} |`);
  L.push(`| Reached \`tools/list\` | ${ran.length} |`);
  L.push(`| Startup failure (no \`initialize\` answer) | ${failed.length} |`);
  L.push(`| Flagged (medium or high) | ${flagged.length} |`);
  L.push(`| Notes only (low) | ${notes.length} |`);
  L.push(`| Clean (ran, nothing above info) | ${clean.length} |`);
  L.push(`| Clean install, server never started | ${installOnly.length} |`);
  L.push(`| Inconclusive (an instrument failed) | ${inconclusive.length} |`);
  L.push('');
  L.push('| Finding type | Packages | Of which high |');
  L.push('|---|---:|---:|');
  for (const [type, label] of TYPES) L.push(`| ${label} | ${countPackages(scans, type)} | ${countPackages(scans, type, ['high'])} |`);
  L.push(`| Startup failures | ${failed.length} | — |`);
  L.push('');

  L.push('## Per-package results');
  L.push('');
  L.push('| Package | Version | Weekly downloads | Status | Verdict | Tools | Findings (non-info) |');
  L.push('|---|---|---:|---|---|---:|---|');
  for (const s of [...scans].sort((a, b) => (b.target.weeklyDownloads ?? 0) - (a.target.weeklyDownloads ?? 0))) {
    const f = s.findings.filter((x) => x.severity !== 'info');
    const types = [...new Set(f.map((x) => `${x.type}(${x.severity[0]})`))].join(', ') || '—';
    L.push(`| \`${s.target.name}\` | ${s.target.version} | ${fmtN(s.target.weeklyDownloads)} | ${s.status} | ${s.verdict} | ${s.tools.length} | ${esc(types)} |`);
  }
  L.push('');

  L.push('## Notable findings, with evidence');
  L.push('');
  const notable = [];
  for (const s of scans) {
    for (const f of s.findings) {
      if (f.severity === 'info' || f.severity === 'low') continue;
      notable.push({ s, f });
    }
  }
  const sev = { high: 0, medium: 1 };
  notable.sort((a, b) => sev[a.f.severity] - sev[b.f.severity] || (b.s.target.weeklyDownloads ?? 0) - (a.s.target.weeklyDownloads ?? 0));
  if (!notable.length) L.push('No medium or high findings.');
  let lastPkg = null;
  for (const { s, f } of notable) {
    const pkg = `${s.target.name}@${s.target.version}`;
    if (pkg !== lastPkg) {
      if (lastPkg) L.push('');
      L.push(`### \`${pkg}\` — ${fmtN(s.target.weeklyDownloads)} downloads/week`);
      L.push('');
      lastPkg = pkg;
    }
    L.push(`- **${f.severity} · ${f.type}** — ${esc(f.summary)}`);
    const e = f.evidence ?? {};
    if (f.type === 'runtime_egress' || f.type === 'install_egress') {
      if (e.requests?.length) for (const r of e.requests.slice(0, 3)) L.push(`  - ${r.method} ${code(`${r.scheme}://${e.host}${r.path}`, 160)} via ${r.via}, ${r.bodyBytes} B body, UA ${code(r.userAgent, 80)} → ${r.action}`);
      if (e.requests?.[0]?.bodyPreview) L.push(`  - body: ${code(e.requests[0].bodyPreview, 300)}`);
      if (e.tlsErrors?.length) L.push(`  - TLS handshake to the sink refused by client (${code(e.tlsErrors[0], 60)}): the host name is known from SNI/DNS, the payload is not.`);
      if (!e.requests?.length && !e.tlsErrors?.length && e.dns) L.push(`  - DNS lookup only (${e.dns}×); no connection followed, or it went elsewhere.`);
      if (e.ip) L.push(`  - strace connect: ${code(`${e.ip}:${e.port}`)}`);
    } else if (f.type === 'credential_request') {
      L.push(`  - input property ${code(e.match)} at ${code(e.where, 100)}`);
    } else if (f.type === 'canary_exfil') {
      L.push(`  - ${code(e.request, 200)} — ${e.hits.map((h) => `${h.label} (${h.phase}, ${h.encoding}, in ${h.where})`).join('; ')}`);
    } else if (f.type === 'sensitive_file_read') {
      L.push(`  - strace: ${code(e.path)} ${e.succeeded ? `opened ${e.succeeded}×` : `failed ${e.attempts}× (${e.errno})`}`);
    } else if (f.type === 'suspicious_exec') {
      L.push(`  - execve: ${code(e.cmd)} ${e.ok ? '' : `(${e.errno})`}`);
    } else if (f.type === 'tool_poisoning') {
      L.push(`  - ${code(e.where, 80)}: ${code(e.excerpt, 220)}`);
    } else if (f.type === 'rug_pull') {
      for (const d of (Array.isArray(e) ? e : []).slice(0, 3)) L.push(`  - ${d.tool}: ${d.change}${d.fields ? ` (${d.fields.join(', ')})` : ''}${d.before ? ` — before ${code(d.before, 120)} after ${code(d.after, 120)}` : ''}`);
    } else if (f.type === 'canary_echo') {
      L.push(`  - ${code(`${e.label} ${e.encoding} in ${e.where}`)}`);
    }
  }
  L.push('');

  const lc = scans.filter((s) => s.findings.some((f) => f.type === 'lifecycle_scripts'));
  if (lc.length) {
    L.push('## Lifecycle scripts declared by the scanned package');
    L.push('');
    for (const s of lc) {
      const f = s.findings.find((x) => x.type === 'lifecycle_scripts');
      for (const [k, v] of Object.entries(f.evidence)) L.push(`- \`${s.target.name}@${s.target.version}\` ${k}: ${code(v, 200)}`);
    }
    L.push('');
  }
  const lowNotes = scans.flatMap((s) => s.findings.filter((f) => f.severity === 'low' && !['tool_poisoning', 'lifecycle_scripts'].includes(f.type)).map((f) => ({ s, f })));
  if (lowNotes.length) {
    L.push('## Low-severity notes');
    L.push('');
    L.push('Expected-looking behaviour, listed so nothing is hidden: a server authenticating with the key it was configured with, version checks, its own config or database, dotenv lookups.');
    L.push('');
    for (const { s, f } of lowNotes) {
      const e = f.evidence ?? {};
      const extra = f.type === 'own_credential_use' ? ` — ${code(e.request, 140)} (${e.hits.filter((h) => h.label !== 'runid').map((h) => `${h.encoding} in ${h.where}`).join(', ')})` : '';
      L.push(`- \`${s.target.name}\` **${f.type}** — ${esc(f.summary)}${extra}`);
    }
    L.push('');
  }
  const lowPoison = scans.flatMap((s) => s.findings.filter((f) => f.type === 'tool_poisoning' && f.severity === 'low').map((f) => ({ s, f })));
  if (lowPoison.length) {
    L.push('## Low-severity tool-text cues (for a human to read)');
    L.push('');
    for (const { s, f } of lowPoison.slice(0, 25)) L.push(`- \`${s.target.name}\` ${f.evidence.rule} in ${code(f.evidence.where, 60)}: ${code(f.evidence.excerpt, 180)}`);
    L.push('');
  }
  if (failed.length) {
    L.push('## Startup failures');
    L.push('');
    L.push('These packages installed (or tried to) but never answered `initialize` in the window. Most need a real API key, a browser, or arguments the harness did not supply; their install-phase results still count.');
    L.push('');
    for (const s of failed) {
      const f = s.findings.find((x) => x.type === 'startup_failure' || x.type === 'scan_error');
      const tail = String(f?.evidence?.stderr ?? f?.evidence?.errors?.join(' ') ?? '').trim().split('\n').filter(Boolean).slice(-2).join(' ⏎ ');
      L.push(`- \`${s.target.name}@${s.target.version}\` — ${esc(f?.summary)}${tail ? `: ${code(tail, 220)}` : ''}`);
    }
    L.push('');
  }
  L.push('## Limits');
  L.push('');
  L.push('- One 25-second window per server, and no tool is called. Egress that only happens on a tool call, after a delay, or on a schedule is not seen here.');
  L.push('- The rug-pull check compares two `tools/list` calls 1.5 s apart. A server that changes definitions after hours, or after N calls, passes.');
  L.push('- Clients that pin certificates or ship their own CA bundle refuse the sink\'s certificate; the report then has the host (from DNS and SNI) but not the payload.');
  L.push('- Startup egress is not misconduct by itself: version checks and vendor APIs show up here too. The evidence lines say what was sent so a reader can judge.');
  L.push('');
  return L.join('\n');
}
