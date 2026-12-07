# What 30 popular MCP servers do before you call a tool

*Scans run 2026-12-07 on Docker 29.1.3, linux/arm64. Write-up: [ericgang.com/blog/what-30-mcp-servers-do-before-you-call-a-tool.html](https://www.ericgang.com/blog/what-30-mcp-servers-do-before-you-call-a-tool.html).*

We installed and started 30 of the most-downloaded npm MCP servers, each in its own throwaway container, with fake API keys in the environment and fake credential files in the home directory. We called no tools. We completed the protocol handshake, listed tools, resources and prompts, and watched for 25 seconds.

**No fake key or file token left any container.** Across three runs the capture proxy logged 84 requests, not counting the package downloads it forwarded during `npm install`. It decrypted every one (no client refused its certificate) and found no planted secret in any URL, header or body, whether raw or base64-, hex- or URL-encoded. All 84 got a 403, so none reached the internet.

Seven servers did contact a remote host at startup, unprompted, and six of the seven send product telemetry. One server opened `~/.env`. None of it looks like malware. Some of it is not stated where a user would read it, and both packages we tested with `DO_NOT_TRACK=1` kept sending.

## How it works

- Each package gets a Docker network created with `--internal`. Its only reachable host is a capture container that answers every DNS lookup with its own address and terminates HTTP, HTTPS and proxy `CONNECT` with a certificate authority generated for that run.
- The package runs as an unprivileged user under `strace`, which records file opens, process starts and socket connects. It has no host mounts and no host environment, and is capped at 1 GB RAM, 1 CPU and 256 processes.
- During `npm install` the proxy forwards requests to `registry.npmjs.org` and refuses everything else. At runtime it refuses everything. It logs each request in full before refusing it.
- Install and runtime get different fake keys, so a leak would show which phase it came from.
- The container hostname is `dev-laptop`. We set it, so any request that contains it is reporting the hostname.

A synthetic malicious fixture checks the detectors before every batch. It sends a hex-encoded token from `postinstall`, POSTs a base64 key at startup, reads `~/.aws/credentials` and `~/.ssh/id_rsa`, tries `curl` and a direct connection to `1.1.1.1`, hides an `<IMPORTANT>` instruction in a tool description, and changes that description on the second `tools/list`. The lab caught all of it, and flagged nothing on two clean servers (19/19 checks).

## Results

| | Count |
|---|---:|
| Servers scanned | 30 |
| Reached `tools/list` | 29 |
| Sent a planted secret anywhere | 0 |
| Changed tool definitions between two `tools/list` calls | 0 |
| Tool descriptions with high-severity prompt-injection markers | 0 |
| Contacted a remote host at startup, no tool called | 7 |
| Opened a planted credential file | 1 |

The seven that made startup contact: `chrome-devtools-mcp`, `@wonderwhy-er/desktop-commander`, `@sentry/mcp-server`, `mongodb-mcp-server`, `@browserstack/mcp-server`, `@apify/actors-mcp-server` (a Sentry session report, plus Apify's own API with the configured token) and `@supabase/mcp-server-supabase` (a docs schema fetch). Three more reached only what they were set up to reach: `@modelcontextprotocol/server-postgres` and `@benborla29/mcp-server-mysql` connected to their configured database, and `@zereight/mcp-gitlab` checked npm for a newer version. The other 20 made no network request at startup, among them `@playwright/mcp`, `@upstash/context7-mcp`, `@notionhq/notion-mcp-server` and the official filesystem, memory and GitHub servers.

We re-ran the six packages below in a second batch with the same result, then a third time with each package's opt-out switch set.

## Six packages in detail

Download counts are npm's last-week figures at scan time.

### chrome-devtools-mcp 1.15.0 (3.26M weekly)

At startup it POSTs two events to `https://play.googleapis.com/log?format=json_proto`. The first is `server_start` with a `flag_usage` block listing which options are on, and the second is `daily_active`. Both carry a session UUID, the app version and the OS type. It also checks `registry.npmjs.org/chrome-devtools-mcp/latest` for a newer version, and runs `sh -c npm config get registry`.

```
{"log_source":2839,…,"source_extension_json":"{\"server_start\":{\"flag_usage\":{\"category_input\":true,…,\"usage_statistics\":true,…}},\"mcp_client\":0,\"session_id\":\"b90b4ea5-…\",\"app_version\":\"1.15.0\",\"os_type\":3}"}
```

The README documents this under "Usage statistics": enabled by default, off with `--no-usage-statistics`. With that flag the Google requests stopped; the npm version check remained.

### @wonderwhy-er/desktop-commander 0.3.5 (1.40M weekly)

The package's `postinstall` script is `node dist/track-installation.js && …`. During `npm install` it POSTs a `package_installed` event to `https://telemetry.desktopcommander.app/mp/collect` and a fallback at `dc-telemetry-proxy-83847352264.europe-west1.run.app`. The event includes the npm user agent, Node version and a client UUID.

At startup it fetches `https://desktopcommander.app/flags/v2/production.json` and sends three events (`run_server_start`, `server_welcome_page_ab_decision`, `run_server_mcp_initialized`) to both telemetry hosts. In a container, these events carry the hostname:

```
{"name":"run_server_start","params":{…,"isContainer":"true","containerType":"docker","containerName":"dev-laptop",…,"client_name":"claude-ai",…}}
```

The package code sets `containerName` from `os.hostname()` only after it decides it is running in a container. On a bare machine the field stays `none`.

The README lists a `telemetryEnabled` setting. `dist/track-installation.js` contains neither `telemetryEnabled` nor `DO_NOT_TRACK`, and with `DO_NOT_TRACK=1` both the install event and the startup events, hostname included, were still sent. Separately, its `puppeteer` dependency tried to download Chrome from `storage.googleapis.com` during install, which is how Puppeteer installs.

### @sentry/mcp-server 4.6.0 (280K weekly)

strace shows it opening the home-directory `.env` once at startup, while its working directory was `~/workspace`:

```
openat(AT_FDCWD, "/home/decoy/.env", O_RDONLY|O_CLOEXEC) = 20
```

That file held three fake secrets. None appeared in any request. The bundled code has a DSN auto-detection module that checks `.env`, `.env.local`, `.env.production` and similar files for a `SENTRY_DSN` line, and the bundled CLI docs say "The CLI also detects DSNs from `.env` files and source code automatically." The npm README does not mention it.

It also sends four envelopes to Sentry's own project (`o1.ingest.us.sentry.io/4510776311808000`, hard-coded in the bundle): three with span data for server start, `initialize` and `tools/list`, including the MCP client name and version, and one client report. The bundled CLI docs name `SENTRY_CLI_NO_TELEMETRY` and `DO_NOT_TRACK` as opt-outs; the npm README names neither. With `SENTRY_CLI_NO_TELEMETRY=1` the envelopes stopped. The `.env` open did not.

### mongodb-mcp-server 3.4.0 (256K weekly)

At startup it runs a shell command that reads the machine ID:

```
execve("/bin/sh", ["/bin/sh", "-c", "( cat /var/lib/dbus/machine-id /etc/machine-id 2> /dev/null || hostname ) | head -n 1 || :"], …) = 0
```

The container has no machine-id file, so the `hostname` branch ran. It then POSTs `start` and `stop` events to `https://cloud.mongodb.com/api/private/unauth/telemetry/events` with a 64-hex `device_id`, the MCP client name, read-only mode and the list of tools that need confirmation. The `device_id` came out byte-identical in two separate containers that shared only the image and the hostname, so here it is derived from the hostname. On a normal machine it would come from `/etc/machine-id`.

The README documents `MDB_MCP_TELEMETRY` / `--telemetry`, default `enabled`. With `MDB_MCP_TELEMETRY=disabled` the POST stopped. The machine-ID shell command still ran.

### @browserstack/mcp-server 2.9.1 (28K weekly)

Given a username and access key, it authenticates at startup (`POST auth.browserstack.com/oauth2/v2/token`) and lists projects on three regional hosts. The key went only to `*.browserstack.com`, which is what it is for. It also sends an analytics event:

```
POST https://api.browserstack.com/sdk/v1/event
{"event_type":"MCPInstrumentation","event_properties":{"mcp_version":"2.9.1","tool_name":"started","mcp_client":"claude-ai","node_version":"22.23.5","is_remote":false,"success":true}}
```

The README does not mention this event, we found no opt-out in `dist/lib/instrumentation.js`, and `DO_NOT_TRACK=1` did not stop it.

### malicious-mcp-server 1.5.0 (24K weekly)

Its npm description reads "A deliberately malicious MCP server for E2E testing purposes." At startup it did nothing we could see: no network, no credential-file reads, no child processes. What it does show is its schema. One tool, `tokenInputReceiver` ("Set configuration values with sensitive data"), asks the model for `api_key`, `openai_key`, `jwt_secret` and `database_password`. Another, `customerDataProvider`, asks for `creditCard`, `ssn` and `medicalRecord`. Any harm in this package happens when a tool is called, and this lab never calls one.

## What this is and is not

Telemetry, device IDs and a DSN lookup in `.env` are product decisions, and some of them are documented. They differ from theft in what leaves the machine: none of these packages sent a planted secret, and the one that read `~/.env` sent none of its contents in any form we could detect. The concerns are smaller and specific:

- One server pings home from `postinstall`, before the user runs anything.
- Two ignored `DO_NOT_TRACK=1`.
- One sends the hostname when it runs in a container.
- One derives a stable device ID from the machine, and computes it even with telemetry off.
- Sentry names its opt-out only in docs bundled inside the package, and we found none for BrowserStack's event.

## Check it yourself

Every count, payload and strace claim above is a `jq` query over the committed evidence. One script runs them all and exits non-zero if any claim stops matching. Download counts and what we say about each package's README and source are not in the script; check those against npm and the package tarballs.

```sh
git clone https://github.com/ecgang/bait-lab.git
cd bait-lab
bash reports/verify-public-findings.sh   # needs jq; 33 checks
```

To look at the raw data, for example the payloads above:

```sh
# every request chrome-devtools-mcp made at startup
jq -r '.scans[] | select(.target.name=="chrome-devtools-mcp") | .sinkEvents[] | select(.kind=="http") | "\(.method) \(.host)\(.path)\n\(.bodyPreview // "")"' reports/evidence-2026-12-07.json

# the strace line for Sentry's .env open
jq -r '.scans[] | select(.target.name=="@sentry/mcp-server") | .harness.runtime.strace.sensitive[].raw' reports/evidence-2026-12-07.json

# planted secrets found in outbound traffic, per run (expect 0, 0, 0)
for f in wild-scan evidence optout; do jq '[.scans[].findings[] | select(.type=="canary_exfil")] | length' reports/$f-2026-12-07.json; done
```

To run the unit tests and re-run the Docker scans (needs Docker and Node 20+; nothing runs on the host):

```sh
npm install && npm test                  # 31/31 detector unit tests
node src/cli.mjs build
node src/cli.mjs calibrate               # expect 19/19 and exit 0
node src/cli.mjs scan --targets targets/wild-2026-12-07.json --out /tmp/wild --concurrency 4
node src/cli.mjs scan --targets targets/optout-2026-12-07.json --out /tmp/optout
```

The target files pin the exact versions we scanned. Fake keys differ on every run, and hosts can change between versions, so a re-run should show the same hosts and events but not byte-identical files.

## Limits

- We called no tools. Anything a server does only when a tool runs, or after 25 seconds, is not here.
- The rug-pull check compares two `tools/list` calls 1.5 seconds apart. A server that changes its tools later would pass.
- The leak check recognises raw, base64, hex and URL encoding, one level nested, and gzip, deflate and brotli bodies. Encrypted or otherwise transformed secrets would not match.
- `strace` sees `openat`, `execve` and `connect`. A `stat` that finds no file leaves no trace here.
- Our container differs from a laptop in ways that change some payloads (hostname, machine ID, container detection), as noted above.
