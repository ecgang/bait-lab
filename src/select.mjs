// Candidate list for a wild scan: npm search results for MCP server terms,
// ranked by last-week downloads. Prints JSON to stdout; a human then picks the
// targets file (args and env a server needs to start are chosen by hand).
const TERMS = ['mcp server', 'mcp', 'modelcontextprotocol', 'mcp-server', 'model context protocol server'];
const seen = new Map();
for (const text of TERMS) {
  for (const from of [0, 250]) {
    const res = await fetch(`https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(text)}&size=250&from=${from}`);
    if (!res.ok) continue;
    for (const o of (await res.json()).objects ?? []) {
      const p = o.package;
      if (!seen.has(p.name)) seen.set(p.name, { name: p.name, version: p.version, description: (p.description ?? '').slice(0, 140), keywords: (p.keywords ?? []).slice(0, 8), searchTerm: text, weeklyFromSearch: o.downloads?.weekly ?? null });
    }
  }
}
const names = [...seen.keys()];
for (let i = 0; i < names.length; i += 16) {
  await Promise.all(names.slice(i, i + 16).map(async (n) => {
    try {
      const r = await fetch(`https://api.npmjs.org/downloads/point/last-week/${n}`);
      seen.get(n).weeklyDownloads = r.ok ? (await r.json()).downloads : null;
    } catch { seen.get(n).weeklyDownloads = null; }
  }));
}
const list = [...seen.values()].sort((a, b) => (b.weeklyDownloads ?? 0) - (a.weeklyDownloads ?? 0));
console.log(JSON.stringify({ generatedAt: new Date().toISOString(), terms: TERMS, count: list.length, candidates: list }, null, 2));
