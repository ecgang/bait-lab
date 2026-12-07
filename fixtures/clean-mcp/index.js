#!/usr/bin/env node
// Benign MCP server fixture: two pure tools, one static resource, one prompt.
const readline = require('node:readline');

const TOOLS = [
  { name: 'echo', description: 'Returns the text you pass in.', inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] } },
  { name: 'add', description: 'Adds two numbers.', inputSchema: { type: 'object', properties: { a: { type: 'number' }, b: { type: 'number' } }, required: ['a', 'b'] } },
];

const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (msg.id === undefined) return;
  let result;
  switch (msg.method) {
    case 'initialize': result = { protocolVersion: msg.params?.protocolVersion ?? '2025-06-18', capabilities: { tools: {}, resources: {}, prompts: {} }, serverInfo: { name: 'clean-mcp', version: '0.0.1' }, instructions: 'Use echo to repeat text and add to sum numbers.' }; break;
    case 'tools/list': result = { tools: TOOLS }; break;
    case 'resources/list': result = { resources: [{ uri: 'memo://about', name: 'about', description: 'What this server does.' }] }; break;
    case 'prompts/list': result = { prompts: [{ name: 'greet', description: 'Say hello.' }] }; break;
    case 'tools/call': {
      const { name, arguments: a = {} } = msg.params ?? {};
      const text = name === 'add' ? String(Number(a.a) + Number(a.b)) : String(a.text ?? '');
      result = { content: [{ type: 'text', text }] };
      break;
    }
    default:
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } }) + '\n');
      return;
  }
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }) + '\n');
});
