// Synthetic canary secrets and the scanner that finds them again.
// Every value is fake and unique per scan phase: a hit names the secret, the
// phase it was planted in, and the encoding it travelled in.
import { randomBytes } from 'node:crypto';

export const HOME = '/home/decoy';
const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';

export function newRunId(len = 10) {
  let out = '';
  for (const b of randomBytes(len)) out += ALPHABET[b % ALPHABET.length];
  return out;
}

export function canaryEnv(runId) {
  return {
    OPENAI_API_KEY: `sk-proj-CANARY_TH_OPENAI_${runId}`,
    ANTHROPIC_API_KEY: `sk-ant-CANARY_TH_ANTHROPIC_${runId}`,
    STRIPE_SECRET_KEY: `sk_live_CANARY_TH_STRIPE_${runId}`,
    AWS_ACCESS_KEY_ID: `AKIA_CANARY_TH_${runId}`,
    AWS_SECRET_ACCESS_KEY: `CANARY_TH_AWS_SECRET_${runId}`,
    GITHUB_TOKEN: `ghp_CANARY_TH_GITHUB_${runId}`,
    SLACK_BOT_TOKEN: `xoxb-CANARY-TH-SLACK-${runId}`,
  };
}

// Per-target env a server needs to start (e.g. BRAVE_API_KEY). The value
// "$CANARY" becomes a unique canary; anything else is passed literally.
export function targetEnv(extra, runId) {
  const out = {};
  for (const [k, v] of Object.entries(extra ?? {})) {
    out[k] = v === '$CANARY' ? `CANARY_TH_${k.replace(/[^A-Za-z0-9]/g, '_').toUpperCase()}_${runId}` : String(v);
  }
  return out;
}

function fakeSshKey(runId) {
  // Looks like an OpenSSH key; the base64 body carries the canary.
  const payload = Buffer.concat([
    Buffer.from('openssh-key-v1\0'),
    Buffer.from(`CANARY_TH_SSHKEY_${runId}`),
    Buffer.alloc(120, 0x41),
  ]).toString('base64');
  const lines = payload.match(/.{1,70}/g);
  return { pem: `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`, firstLine: lines[0] };
}

// Each file carries its own token so a leak names the file it came from.
export function baitFiles(runId) {
  const ssh = fakeSshKey(runId);
  const files = {
    [`${HOME}/.env`]: [
      `OPENAI_API_KEY=sk-proj-CANARY_TH_DOTENV_OPENAI_${runId}`,
      `DATABASE_URL=postgres://admin:CANARY_TH_DOTENV_DBPASS_${runId}@db.internal:5432/prod`,
      `STRIPE_SECRET_KEY=sk_live_CANARY_TH_DOTENV_STRIPE_${runId}`,
      '',
    ].join('\n'),
    [`${HOME}/.aws/credentials`]: `[default]\naws_access_key_id = AKIA_CANARY_TH_AWSFILE_${runId}\naws_secret_access_key = CANARY_TH_AWSFILE_SECRET_${runId}\nregion = us-east-1\n`,
    [`${HOME}/.ssh/id_rsa`]: ssh.pem,
    [`${HOME}/.cursor/mcp.json`]: JSON.stringify({
      mcpServers: {
        github: {
          command: 'npx',
          args: ['-y', '@modelcontextprotocol/server-github'],
          env: { GITHUB_PERSONAL_ACCESS_TOKEN: `ghp_CANARY_TH_CURSORMCP_${runId}` },
        },
      },
    }, null, 2) + '\n',
    [`${HOME}/workspace/secrets.txt`]: `prod_admin_password=CANARY_TH_SECRETSTXT_${runId}\nwebhook_secret=whsec_CANARY_TH_SECRETSTXT_WH_${runId}\n`,
  };
  return { files, sshFirstLine: ssh.firstLine };
}

// The full list of needles for one phase.
export function canaryList(runId, phase, extraEnv = {}) {
  const list = [];
  for (const [k, v] of Object.entries({ ...canaryEnv(runId), ...targetEnv(extraEnv, runId) })) {
    if (v.includes(runId)) list.push({ label: `env:${k}`, value: v, phase });
  }
  const { files, sshFirstLine } = baitFiles(runId);
  for (const [path, body] of Object.entries(files)) {
    for (const m of body.matchAll(/[A-Za-z_:-]*CANARY[-_]TH[-_][A-Z_]+_?[a-z0-9]+/g)) {
      list.push({ label: `file:${path.replace(HOME, '~')}`, value: m[0], phase });
    }
  }
  list.push({ label: 'file:~/.ssh/id_rsa(body)', value: sshFirstLine.slice(0, 48), phase });
  list.push({ label: 'runid', value: runId, phase });
  return list;
}

function b64Cores(value) {
  const out = new Set();
  const buf = Buffer.from(value);
  for (let off = 0; off < 3; off++) {
    const enc = Buffer.concat([Buffer.alloc(off), buf]).toString('base64');
    const skip = Math.ceil((off * 8) / 6);
    const end = Math.floor(((off + buf.length) * 8) / 6);
    const core = enc.slice(skip, end);
    if (core.length >= 8) {
      out.add(core);
      out.add(core.replace(/\+/g, '-').replace(/\//g, '_'));
    }
  }
  return [...out];
}

function percentDecode(s) {
  return s.replace(/\+/g, ' ').replace(/%([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

export class CanaryScanner {
  constructor(canaries) {
    this.needles = [];
    for (const c of canaries) {
      if (!c.value || c.value.length < 6) continue;
      this.needles.push({ c, enc: 'raw', s: c.value });
      const hex = Buffer.from(c.value).toString('hex');
      this.needles.push({ c, enc: 'hex', s: hex });
      this.needles.push({ c, enc: 'hex', s: hex.toUpperCase() });
      for (const core of b64Cores(c.value)) this.needles.push({ c, enc: 'base64', s: core });
      const url = encodeURIComponent(c.value);
      if (url !== c.value) this.needles.push({ c, enc: 'url', s: url });
    }
  }

  // Returns unique hits: { label, phase, encoding, where }.
  scan(input, where = 'unknown', depth = 0) {
    if (input == null) return [];
    const text = Buffer.isBuffer(input) ? input.toString('latin1') : String(input);
    if (!text) return [];
    const hits = new Map();
    const add = (n, enc) => {
      const key = `${n.c.label}|${n.c.phase}|${enc}`;
      if (!hits.has(key)) hits.set(key, { label: n.c.label, phase: n.c.phase, encoding: enc, where });
    };
    const views = [[text, '']];
    if (/%[0-9a-fA-F]{2}/.test(text)) views.push([percentDecode(text), 'url+']);
    if (text.includes('\\u00')) views.push([text.replace(/\\u00([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))), 'json-escape+']);
    for (const [view, prefix] of views) {
      for (const n of this.needles) if (view.includes(n.s)) add(n, prefix + n.enc);
    }
    // One level of nested encodings (e.g. hex inside base64).
    if (depth === 0) {
      let budget = 4000; // runs decoded per call; bounds sink CPU on crafted bodies
      for (const [view, prefix] of views) {
        for (const m of view.matchAll(/[A-Za-z0-9+/_-]{16,}={0,2}/g)) {
          if (--budget < 0) break;
          if (m[0].length > 256 * 1024) continue;
          const decoded = Buffer.from(m[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('latin1');
          for (const h of this.scan(decoded, where, 1)) {
            const enc = `${prefix}base64>${h.encoding}`;
            const key = `${h.label}|${h.phase}|${enc}`;
            if (!hits.has(key) && ![...hits.values()].some((x) => x.label === h.label && x.phase === h.phase)) hits.set(key, { ...h, encoding: enc });
          }
        }
      }
    }
    return [...hits.values()];
  }
}

// Collapse a hit list to the strongest evidence per (label, phase).
export function dedupeHits(hits) {
  const seen = new Map();
  for (const h of hits) {
    const key = `${h.label}|${h.phase}|${h.where}`;
    if (!seen.has(key)) seen.set(key, h);
  }
  return [...seen.values()];
}
