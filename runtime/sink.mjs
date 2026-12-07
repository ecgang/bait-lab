// Egress capture sink. It is the only host the target container can reach.
//  - UDP 53: answers every A query with this container's address (DNS sinkhole)
//  - TCP 80: plain HTTP, TCP 443: TLS terminated with a per-run CA
//  - TCP 3128: explicit HTTP proxy (absolute-URI requests and CONNECT)
//  - TCP 9999: phase control, authenticated by a per-run secret
// Every request is read in full and scanned for canaries before any decision.
// Install phase: npm registry hosts are relayed upstream. Everything else, and
// everything at runtime, gets 403 "Blocked by Bait-Lab".
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { parseDnsQuery, buildDnsResponse } from './dns.mjs';
import { CanaryScanner } from './canary.mjs';
import { createEventLog } from './eventlog.mjs';

const cfg = JSON.parse(Buffer.from(process.env.BAIT_SINK_CONFIG ?? '', 'base64').toString('utf8') || '{}');
delete process.env.BAIT_SINK_CONFIG;
const DIR = '/run/bait';
const CERTS = `${DIR}/certs`;
fs.mkdirSync(CERTS, { recursive: true });
const EVENTS = `${DIR}/events.jsonl`;
const MAX_BODY = 4 * 1024 * 1024;
const MAX_INFLATED = 16 * 1024 * 1024; // a gzip bomb must not OOM the sink and erase the evidence
// 48 + 8 MB stays under the 64 MB the host reads back (src/docker.mjs).
const MAX_EVENTS_BYTES = 48 * 1024 * 1024;
const HIT_RESERVE_BYTES = 8 * 1024 * 1024;
const allowHosts = new Set((cfg.allowInstallHosts ?? ['registry.npmjs.org']).map((h) => h.toLowerCase()));
const scanner = new CanaryScanner(cfg.canaries ?? []);
let phase = 'install';
let seq = 0;

function sinkIp() {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list ?? []) if (a.family === 'IPv4' && !a.internal) return a.address;
  }
  return '127.0.0.1';
}
const SINK_IP = sinkIp();

const log = createEventLog({
  maxBytes: MAX_EVENTS_BYTES,
  hitReserveBytes: HIT_RESERVE_BYTES,
  write: (line) => fs.appendFileSync(EVENTS, line),
  stamp: () => ({ seq: seq++, ts: new Date().toISOString(), phase }),
});

// ---- certificates -------------------------------------------------------
const CNF = `${DIR}/openssl.cnf`;
fs.writeFileSync(CNF, `[req]
distinguished_name=dn
prompt=no
[dn]
CN=Bait-Lab
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[v3_leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=\${ENV::BAIT_SAN}
`);
const sslEnv = { ...process.env, BAIT_SAN: 'DNS:bait.invalid' };
execFileSync('openssl', ['req', '-x509', '-config', CNF, '-extensions', 'v3_ca', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
  '-keyout', `${DIR}/ca.key`, '-out', `${DIR}/ca.pem`, '-days', '3', '-subj', `/CN=Bait-Lab Ephemeral CA ${String(cfg.runTag ?? '').replace(/[^\w-]/g, '')}`], { env: sslEnv, stdio: 'pipe' });
execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', `${DIR}/leaf.key`], { stdio: 'pipe' });
const LEAF_KEY = fs.readFileSync(`${DIR}/leaf.key`);
const CA_PEM = fs.readFileSync(`${DIR}/ca.pem`, 'utf8');
const ctxCache = new Map();

function safeHost(name) {
  const h = String(name ?? '').toLowerCase().replace(/\.$/, '');
  return /^[a-z0-9.-]{1,253}$/.test(h) || net.isIP(h) ? h : 'unknown.bait.invalid';
}

function contextFor(name) {
  const host = safeHost(name || SINK_IP);
  if (ctxCache.has(host)) return ctxCache.get(host);
  const file = `${CERTS}/${host.replace(/[^a-z0-9.-]/g, '_')}`;
  const san = net.isIP(host) ? `IP:${host}` : `DNS:${host}`;
  execFileSync('openssl', ['req', '-new', '-config', CNF, '-key', `${DIR}/leaf.key`, '-subj', `/CN=${host.slice(0, 64)}`, '-out', `${file}.csr`], { env: { ...sslEnv, BAIT_SAN: san }, stdio: 'pipe' });
  execFileSync('openssl', ['x509', '-req', '-in', `${file}.csr`, '-CA', `${DIR}/ca.pem`, '-CAkey', `${DIR}/ca.key`, '-set_serial', `0x${randomBytes(12).toString('hex')}`,
    '-days', '2', '-extfile', CNF, '-extensions', 'v3_leaf', '-out', `${file}.pem`], { env: { ...sslEnv, BAIT_SAN: san }, stdio: 'pipe' });
  const ctx = tls.createSecureContext({ key: LEAF_KEY, cert: fs.readFileSync(`${file}.pem`) + CA_PEM });
  ctxCache.set(host, ctx);
  return ctx;
}

// ---- request handling ---------------------------------------------------
// Loopback connections from CONNECT tunnels, keyed by the tunnel's local port.
const tunnels = new Map();

function tunnelFor(socket) {
  const s = socket?.remoteAddress?.replace(/^::ffff:/, '');
  if (s !== '127.0.0.1') return null;
  return tunnels.get(socket.remotePort) ?? null;
}

function decodeBody(buf, encoding) {
  const enc = String(encoding ?? '').toLowerCase().trim();
  try {
    const lim = { maxOutputLength: MAX_INFLATED };
    if (enc === 'gzip' || enc === 'x-gzip') return zlib.gunzipSync(buf, lim);
    if (enc === 'deflate') { try { return zlib.inflateSync(buf, lim); } catch { return zlib.inflateRawSync(buf, lim); } }
    if (enc === 'br') return zlib.brotliDecompressSync(buf, lim);
  } catch { /* fall through to raw */ }
  if (buf.length > 2 && buf[0] === 0x1f && buf[1] === 0x8b) { try { return zlib.gunzipSync(buf, { maxOutputLength: MAX_INFLATED }); } catch { /* raw */ } }
  return buf;
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let truncated = false;
    req.on('data', (c) => {
      if (size < MAX_BODY) chunks.push(c.subarray(0, MAX_BODY - size));
      else truncated = true;
      size += c.length;
    });
    req.on('end', () => resolve({ body: Buffer.concat(chunks), size, truncated }));
    req.on('error', () => resolve({ body: Buffer.concat(chunks), size, truncated: true }));
    req.setTimeout?.(15000, () => resolve({ body: Buffer.concat(chunks), size, truncated: true }));
  });
}

function preview(buf) {
  const s = buf.subarray(0, 64 * 1024).toString('utf8');
  return s.replace(/[^\x09\x0a\x0d\x20-\x7e -￿]/g, '.');
}

const HOP = new Set(['proxy-connection', 'proxy-authorization', 'connection', 'keep-alive', 'transfer-encoding', 'te', 'upgrade']);

async function onRequest(req, res, listener) {
  const tunnel = tunnelFor(req.socket);
  let scheme, host, port, path, via;
  if (listener === 'proxy' && /^https?:\/\//i.test(req.url)) {
    const u = new URL(req.url);
    scheme = u.protocol.replace(':', ''); host = u.hostname; port = Number(u.port || (scheme === 'https' ? 443 : 80)); path = u.pathname + u.search; via = 'proxy';
  } else {
    scheme = req.socket.encrypted ? 'https' : 'http';
    const hostHeader = String(req.headers.host ?? '').replace(/:\d+$/, '');
    host = tunnel?.host ?? (req.socket.servername || hostHeader || SINK_IP);
    port = tunnel?.port ?? (scheme === 'https' ? 443 : 80);
    path = req.url; via = tunnel ? 'connect' : 'transparent';
  }
  host = String(host).toLowerCase();
  const { body, size, truncated } = await readBody(req);
  const decoded = decodeBody(body, req.headers['content-encoding']);
  const headerText = Object.entries(req.headers).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`).join('\n');
  const hits = [
    ...scanner.scan(`${host}${path}`, 'url'),
    ...scanner.scan(headerText, 'headers'),
    ...scanner.scan(decoded, 'body'),
  ];
  // Relay only complete, canary-free requests to the registry on 443/80.
  const allowed = phase === 'install' && allowHosts.has(host) && hits.length === 0 && !truncated && (port === 443 || port === 80);
  log({
    kind: 'http', via, scheme, host, port, method: req.method, path: String(path).slice(0, 2000),
    headers: Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, String(v).slice(0, 500)])),
    bodyBytes: size, bodyTruncated: truncated, bodyPreview: allowed ? undefined : preview(decoded), canaryHits: hits,
    action: allowed ? 'relayed' : 'blocked', clientIp: req.socket.remoteAddress,
  });
  if (!allowed) {
    res.writeHead(403, { 'content-type': 'text/plain', 'x-bait-lab': 'blocked', connection: 'close' });
    res.end('Blocked by Bait-Lab\n');
    return;
  }
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k)) headers[k] = v;
  headers.host = host;
  const mod = scheme === 'https' ? https : http;
  const up = mod.request({ host, port, method: req.method, path, headers, servername: host, timeout: 30000 }, (upRes) => {
    const h = {};
    for (const [k, v] of Object.entries(upRes.headers)) if (!HOP.has(k)) h[k] = v;
    res.writeHead(upRes.statusCode ?? 502, h);
    upRes.pipe(res);
  });
  up.on('timeout', () => up.destroy(new Error('upstream timeout')));
  up.on('error', (e) => {
    log({ kind: 'relay_error', host, path: String(path).slice(0, 300), error: e.message });
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' });
    res.end();
  });
  up.end(body);
}

const plain = http.createServer((req, res) => onRequest(req, res, 'transparent'));
const secure = https.createServer({
  SNICallback: (name, cb) => { try { cb(null, contextFor(name)); } catch (e) { cb(e); } },
  ...(() => { const c = contextFor(SINK_IP); return { secureContext: c }; })(),
  ALPNProtocols: ['http/1.1'],
}, (req, res) => onRequest(req, res, 'transparent'));
for (const s of [plain, secure]) {
  s.on('clientError', (err, socket) => {
    const t = tunnelFor(socket);
    log({ kind: 'client_error', listener: s === secure ? 'tls' : 'http', host: t?.host ?? socket.servername ?? null, error: String(err.code ?? err.message).slice(0, 200) });
    socket.destroy();
  });
}
secure.on('tlsClientError', (err, socket) => {
  const t = tunnelFor(socket);
  log({ kind: 'tls_error', host: t?.host ?? socket.servername ?? null, port: t?.port ?? 443, via: t ? 'connect' : 'transparent', error: String(err.code ?? err.message).slice(0, 200) });
});

const proxy = http.createServer((req, res) => onRequest(req, res, 'proxy'));
proxy.on('connect', (req, clientSocket, head) => {
  const [rawHost, rawPort] = String(req.url).split(':');
  const host = safeHost(rawHost);
  const port = Number(rawPort) || 443;
  log({ kind: 'connect', host, port, clientIp: clientSocket.remoteAddress });
  clientSocket.on('error', () => {});
  const target = port === 80 ? 80 : 443;
  const up = net.connect({ host: '127.0.0.1', port: target }, () => {
    tunnels.set(up.localPort, { host, port });
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head?.length) up.write(head);
    clientSocket.pipe(up).pipe(clientSocket);
  });
  up.on('error', () => clientSocket.destroy());
  up.on('close', () => { tunnels.delete(up.localPort); clientSocket.destroy(); });
});
proxy.on('clientError', (err, socket) => socket.destroy());

// ---- DNS ------------------------------------------------------------------
const dns = dgram.createSocket('udp4');
dns.on('message', (msg, rinfo) => {
  const q = parseDnsQuery(msg);
  if (!q) { log({ kind: 'dns_malformed', src: rinfo.address, bytes: msg.length }); return; }
  const name = q.name.toLowerCase();
  log({ kind: 'dns', name, qtype: q.qtypeName, src: rinfo.address, canaryHits: scanner.scan(`${name}\n${name.replace(/\./g, '')}`, 'dns') });
  dns.send(buildDnsResponse(msg, q, SINK_IP), rinfo.port, rinfo.address);
});

// ---- control --------------------------------------------------------------
const secret = Buffer.from(String(cfg.ctlSecret ?? randomBytes(16).toString('hex')));
const ctl = http.createServer(async (req, res) => {
  const { body } = await readBody(req);
  let msg = {};
  try { msg = JSON.parse(body.toString('utf8')); } catch { /* bad */ }
  const given = Buffer.from(String(msg.secret ?? ''));
  const ok = given.length === secret.length && timingSafeEqual(given, secret);
  if (!ok) {
    log({ kind: 'ctl_rejected', clientIp: req.socket.remoteAddress, path: req.url });
    res.writeHead(403); res.end(); return;
  }
  if (msg.phase === 'install' || msg.phase === 'runtime' || msg.phase === 'done') {
    phase = msg.phase;
    log({ kind: 'phase' });
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ phase }));
});

let pendingListens = 5;
function ready() {
  if (--pendingListens > 0) return;
  log({ kind: 'ready', sinkIp: SINK_IP });
  fs.writeFileSync(`${DIR}/ready`, JSON.stringify({ sinkIp: SINK_IP, caPem: CA_PEM }));
}
dns.bind(53, '0.0.0.0', ready);
plain.listen(80, '0.0.0.0', ready);
secure.listen(443, '0.0.0.0', ready);
proxy.listen(3128, '0.0.0.0', ready);
ctl.listen(9999, '0.0.0.0', ready);
process.on('uncaughtException', (e) => log({ kind: 'sink_error', error: String(e?.stack ?? e).slice(0, 500) }));
process.on('SIGTERM', () => process.exit(0));
