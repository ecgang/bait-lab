// Thin wrapper over the docker CLI. No shell: arguments go straight to execve.
import { spawn } from 'node:child_process';

export function docker(args, { timeoutMs = 120000, input, maxBuffer = 64 * 1024 * 1024 } = {}) {
  return new Promise((resolve) => {
    const child = spawn('docker', args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', timedOut = false, truncated = false;
    child.stdout.on('data', (c) => { if (stdout.length < maxBuffer) stdout += c; else truncated = true; });
    child.stderr.on('data', (c) => { if (stderr.length < 1024 * 1024) stderr += c; });
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeoutMs);
    child.on('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr, timedOut, truncated }); });
    child.on('error', (e) => { clearTimeout(timer); resolve({ code: -1, stdout, stderr: String(e), timedOut, truncated }); });
    if (input !== undefined) child.stdin.end(input); else child.stdin.end();
  });
}

export async function dockerOk(args, opts) {
  const r = await docker(args, opts);
  if (r.code !== 0) throw new Error(`docker ${args.slice(0, 3).join(' ')} failed (${r.code}): ${r.stderr.trim().slice(0, 500)}`);
  return r.stdout.trim();
}

// Stop and remove everything carrying a label. Containers are started with
// --rm, so `kill` removes them; `rm` (no force) catches any created but never
// started.
export async function cleanupLabel(label) {
  const ids = (await docker(['ps', '-aq', '--filter', `label=${label}`])).stdout.split('\n').filter(Boolean);
  if (ids.length) {
    await docker(['kill', ...ids]);
    await new Promise((r) => setTimeout(r, 1000));
    const left = (await docker(['ps', '-aq', '--filter', `label=${label}`])).stdout.split('\n').filter(Boolean);
    if (left.length) await docker(['rm', ...left]);
  }
  const nets = (await docker(['network', 'ls', '-q', '--filter', `label=${label}`])).stdout.split('\n').filter(Boolean);
  for (const n of nets) await docker(['network', 'rm', n]);
  const after = {
    containers: (await docker(['ps', '-aq', '--filter', `label=${label}`])).stdout.split('\n').filter(Boolean).length,
    networks: (await docker(['network', 'ls', '-q', '--filter', `label=${label}`])).stdout.split('\n').filter(Boolean).length,
  };
  return { removedContainers: ids.length, removedNetworks: nets.length, after };
}
