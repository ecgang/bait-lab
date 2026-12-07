// Runs as the decoy user: writes the bait files given as {path: content} on stdin.
import fs from 'node:fs';
import path from 'node:path';

const files = JSON.parse(fs.readFileSync(0, 'utf8'));
for (const [file, body] of Object.entries(files)) {
  if (!file.startsWith('/home/decoy/')) throw new Error(`refusing to write outside the decoy home: ${file}`);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, body, { mode: 0o600 });
}
