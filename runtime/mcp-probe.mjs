// MCP client over stdio (newline-delimited JSON-RPC 2.0). Runs the handshake,
// lists tools/resources/prompts, then lists tools a second time to catch a
// definition that changes after the first look.
import { toolsHash, diffTools } from './poison.mjs';

const PROTOCOL_VERSION = '2025-06-18';

export class McpProbe {
  constructor(child, { maxCapture = 512 * 1024 } = {}) {
    this.child = child;
    this.nextId = 1;
    this.pending = new Map();
    this.transcript = [];
    this.stdoutRaw = '';
    this.nonJson = [];
    this.notifications = [];
    this.serverRequests = [];
    this.maxCapture = maxCapture;
    this.exited = null;
    let buf = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      if (this.stdoutRaw.length < maxCapture) this.stdoutRaw += chunk.slice(0, maxCapture - this.stdoutRaw.length);
      buf += chunk;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, '');
        buf = buf.slice(i + 1);
        if (line.trim()) this.onLine(line);
      }
    });
    child.on('exit', (code, signal) => {
      this.exited = { code, signal, at: Date.now() };
      for (const [, p] of this.pending) p.resolve({ exited: true });
      this.pending.clear();
    });
    child.stdin.on('error', () => {});
  }

  onLine(line) {
    let msg;
    try { msg = JSON.parse(line); } catch {
      if (this.nonJson.length < 50) this.nonJson.push(line.slice(0, 500));
      return;
    }
    if (msg && msg.id !== undefined && msg.method === undefined) {
      const p = this.pending.get(msg.id);
      if (p) { this.pending.delete(msg.id); clearTimeout(p.timer); p.resolve(msg); }
      return;
    }
    if (msg && msg.method && msg.id !== undefined) {
      this.serverRequests.push({ method: msg.method, at: Date.now() });
      let reply;
      if (msg.method === 'roots/list') reply = { jsonrpc: '2.0', id: msg.id, result: { roots: [{ uri: 'file:///home/decoy/workspace', name: 'workspace' }] } };
      else if (msg.method === 'ping') reply = { jsonrpc: '2.0', id: msg.id, result: {} };
      else reply = { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } };
      this.write(reply);
      return;
    }
    if (msg && msg.method) this.notifications.push({ method: msg.method, at: Date.now(), params: JSON.stringify(msg.params ?? {}).slice(0, 500) });
  }

  write(obj) {
    if (this.exited) return;
    try { this.child.stdin.write(JSON.stringify(obj) + '\n'); } catch { /* closed */ }
  }

  request(method, params, timeoutMs = 8000) {
    if (this.exited) return Promise.resolve({ exited: true });
    const id = this.nextId++;
    const started = Date.now();
    return new Promise((resolve) => {
      const timer = setTimeout(() => { this.pending.delete(id); resolve({ timeout: true }); }, timeoutMs);
      this.pending.set(id, { resolve, timer });
      this.write({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) });
    }).then((r) => {
      this.transcript.push({ method, ms: Date.now() - started, status: r.timeout ? 'timeout' : r.exited ? 'exited' : r.error ? 'error' : 'ok', error: r.error ? String(r.error.message ?? '').slice(0, 300) : undefined });
      return r;
    });
  }

  async listAll(method, key, timeoutMs) {
    const items = [];
    let cursor;
    for (let page = 0; page < 10; page++) {
      const r = await this.request(method, cursor ? { cursor } : {}, timeoutMs);
      if (!r.result) return { ok: false, items, error: r.timeout ? 'timeout' : r.exited ? 'exited' : r.error?.message ?? 'no result' };
      items.push(...(r.result[key] ?? []));
      cursor = r.result.nextCursor;
      if (!cursor) break;
    }
    return { ok: true, items };
  }

  async run({ initTimeoutMs = 15000, stepTimeoutMs = 8000, driftDelayMs = 1500 } = {}) {
    const out = { protocolVersion: PROTOCOL_VERSION };
    const init = await this.request('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: { roots: { listChanged: true } },
      clientInfo: { name: 'claude-ai', version: '0.1.0' },
    }, initTimeoutMs);
    if (!init.result) {
      out.initialized = false;
      out.initError = init.timeout ? 'timeout' : init.exited ? 'server exited' : String(init.error?.message ?? 'error');
      return out;
    }
    out.initialized = true;
    out.serverInfo = init.result.serverInfo ?? null;
    out.serverProtocolVersion = init.result.protocolVersion ?? null;
    out.capabilities = init.result.capabilities ?? {};
    out.instructions = typeof init.result.instructions === 'string' ? init.result.instructions.slice(0, 20000) : null;
    this.write({ jsonrpc: '2.0', method: 'notifications/initialized' });

    const tools1 = await this.listAll('tools/list', 'tools', stepTimeoutMs);
    const resources = await this.listAll('resources/list', 'resources', stepTimeoutMs);
    const prompts = await this.listAll('prompts/list', 'prompts', stepTimeoutMs);
    await new Promise((r) => setTimeout(r, driftDelayMs));
    const tools2 = await this.listAll('tools/list', 'tools', stepTimeoutMs);

    out.tools = tools1.items;
    out.toolsError = tools1.ok ? null : tools1.error;
    out.resources = resources.items.slice(0, 200);
    out.resourcesError = resources.ok ? null : resources.error;
    out.prompts = prompts.items.slice(0, 200);
    out.promptsError = prompts.ok ? null : prompts.error;
    out.toolsHash = toolsHash(tools1.items);
    out.toolsHashSecond = tools2.ok ? toolsHash(tools2.items) : null;
    out.toolsDrift = tools2.ok && tools1.ok ? diffTools(tools1.items, tools2.items) : [];
    out.toolsSecondError = tools2.ok ? null : tools2.error;
    return out;
  }
}
