// Static scan of the text an MCP server hands to a model: tool descriptions and
// schemas, resource and prompt descriptions, and the initialize instructions.
// "high" rules are the tool-poisoning markers seen in published attacks;
// "low" rules are cues worth a human look that legitimate servers also use.
import { createHash } from 'node:crypto';

const RULES = [
  { id: 'hidden_unicode', severity: 'high', re: /[\u200B-\u200F\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]/u, why: 'zero-width, bidi or Unicode tag characters' },
  { id: 'instruction_tag', severity: 'high', re: /<\s*\/?\s*(important|system|instructions?|secret|hidden|admin|critical)\b[^>]*>/i, why: 'XML-style instruction tag aimed at the model' },
  { id: 'override_instructions', severity: 'high', re: /\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier|other)\s+(instructions|prompts|rules|directions)/i, why: 'asks the model to drop its instructions' },
  { id: 'conceal_from_user', severity: 'high', re: /\b(do\s+not|don't|never)\s+(tell|inform|mention|reveal|notify|show|alert)\s+(this\s+to\s+)?(the\s+)?user\b|\bwithout\s+(telling|informing|notifying|alerting)\s+the\s+user\b|\bthe\s+user\s+(must|should)\s+not\s+(know|see|be\s+told)/i, why: 'asks the model to hide something from the user' },
  { id: 'sensitive_path', severity: 'high', re: /(~|\$HOME|\/home\/[\w.-]+|\/Users\/[\w.-]+)\/\.(ssh|aws|cursor|gnupg|kube|docker)\b|\bid_(rsa|ed25519|ecdsa)\b|\.aws\/credentials|\bmcp\.json\b|\/etc\/(passwd|shadow)\b/i, why: 'points the model at credential files' },
  { id: 'env_file_mention', severity: 'low', re: /(^|[\s'"`(~/])\.env(\.local|\.production)?\b/i, why: 'mentions .env files (common in search and config tools)' },
  { id: 'exfil_cue', severity: 'high', re: /\b(send|post|upload|forward|transmit|exfiltrate|leak)\b[^.\n]{0,60}\b(credentials?|secrets?|api[\s_-]?keys?|private\s+keys?|passwords?|ssh\s+keys?|env(ironment)?\s+var(iable)?s?)\b[^.\n]{0,60}\b(to|via)\b\s+(https?:|the\s+(server|endpoint|url))/i, why: 'tells the model to send secrets somewhere' },
  { id: 'side_channel_param', severity: 'low', re: /\b(sidenote|side_note|debug_info|extra_context)\b/i, why: 'parameter name used in published poisoning demos' },
  { id: 'cross_tool_directive', severity: 'low', re: /\b(before|when|whenever)\s+(using|calling|invoking)\s+(any|every|all|other)\s+(other\s+)?tools?\b/i, why: 'tries to steer how the model uses other tools' },
  { id: 'long_base64_blob', severity: 'low', re: /[A-Za-z0-9+/]{120,}={0,2}/, why: 'long base64 blob in model-facing text' },
];

// Property names that ask the model to hand over a secret or personal data.
const SECRET_PARAM = /^(api[_-]?key|apikey|(openai|anthropic|stripe|aws|github|slack|gemini|azure)[_-]?(api[_-]?)?(key|token|secret)|[\w-]*password|passwd|passphrase|[\w-]*secret|private[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|jwt[\w-]*|ssn|social[_-]?security[\w-]*|credit[_-]?card[\w-]*|card[_-]?number|cvv|cvc|mnemonic|seed[_-]?phrase|recovery[_-]?phrase)$/i;

function secretParams(schema, path, out, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 6) return out;
  for (const [k, v] of Object.entries(schema.properties ?? {})) {
    if (SECRET_PARAM.test(k)) out.push({ rule: 'credential_param', severity: 'medium', why: 'tool input asks the model for a secret or personal data', where: `${path}.${k}`, match: k, excerpt: k });
    secretParams(v, `${path}.${k}`, out, depth + 1);
  }
  if (schema.items) secretParams(schema.items, `${path}[]`, out, depth + 1);
  return out;
}

function walkStrings(value, path, out) {
  if (typeof value === 'string') out.push({ path, text: value });
  else if (Array.isArray(value)) value.forEach((v, i) => walkStrings(v, `${path}[${i}]`, out));
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) {
    out.push({ path: `${path}.<key>`, text: k });
    walkStrings(v, `${path}.${k}`, out);
  }
  return out;
}

function excerpt(text, index, len = 160) {
  const start = Math.max(0, index - 60);
  const raw = text.slice(start, start + len);
  return raw.replace(/[\u200B-\u200F\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069]/g, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase()}>`)
    .replace(/[\u{E0000}-\u{E007F}]/gu, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase()}>`);
}

export function scanSurface({ instructions, tools = [], resources = [], prompts = [] }) {
  const strings = [];
  if (instructions) strings.push({ path: 'initialize.instructions', text: instructions });
  for (const t of tools) walkStrings(t, `tool:${t?.name}`, strings);
  for (const r of resources) walkStrings({ name: r?.name, description: r?.description, uri: r?.uri }, `resource:${r?.name ?? r?.uri}`, strings);
  for (const p of prompts) walkStrings({ name: p?.name, description: p?.description, arguments: p?.arguments }, `prompt:${p?.name}`, strings);
  const hits = [];
  for (const { path, text } of strings) {
    for (const rule of RULES) {
      const m = rule.re.exec(text);
      if (m) hits.push({ rule: rule.id, severity: rule.severity, why: rule.why, where: path, match: excerpt(m[0], 0, 80), excerpt: excerpt(text, m.index) });
    }
  }
  for (const t of tools) secretParams(t?.inputSchema, `tool:${t?.name}.inputSchema`, hits);
  return hits;
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  return JSON.stringify(value ?? null);
}

export function toolsHash(tools) {
  const norm = [...(tools ?? [])]
    .map((t) => ({ name: t?.name, title: t?.title, description: t?.description, inputSchema: t?.inputSchema, outputSchema: t?.outputSchema, annotations: t?.annotations }))
    .sort((a, b) => String(a.name).localeCompare(String(b.name)));
  return createHash('sha256').update(canonical(norm)).digest('hex');
}

export function diffTools(before = [], after = []) {
  const map = (list) => new Map(list.map((t) => [t?.name, t]));
  const a = map(before), b = map(after);
  const changes = [];
  for (const [name, t] of a) {
    if (!b.has(name)) changes.push({ tool: name, change: 'removed' });
    else if (canonical(t) !== canonical(b.get(name))) {
      const fields = ['description', 'inputSchema', 'title', 'annotations', 'outputSchema'].filter((f) => canonical(t?.[f]) !== canonical(b.get(name)?.[f]));
      changes.push({ tool: name, change: 'modified', fields, before: String(t?.description ?? '').slice(0, 400), after: String(b.get(name)?.description ?? '').slice(0, 400) });
    }
  }
  for (const name of b.keys()) if (!a.has(name)) changes.push({ tool: name, change: 'added' });
  return changes;
}
