#!/usr/bin/env bash
# Checks every claim in README.md against the committed scan
# evidence. Needs jq. Run from the repository root:
#   bash reports/verify-public-findings.sh
# Exits non-zero if any claim no longer matches the evidence.
set -u
R="$(cd "$(dirname "$0")" && pwd)"
W=$R/wild-scan-2026-12-07.json
E=$R/evidence-2026-12-07.json
O=$R/optout-2026-12-07.json
C=$R/calibration.json
fail=0
check() { # check "<claim>" "<expected>" <jq args...>
  local claim=$1 want=$2; shift 2
  local got
  got=$(jq -r "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" = "$want" ]; then echo "PASS  $claim"; else echo "FAIL  $claim"; echo "      want: $want"; echo "      got:  $got"; fail=1; fi
}

# A count of zero proves nothing on its own: a misspelled type or a missing
# file also gives zero. Each zero below shares a query with a count that must
# be non-zero (scans read, requests captured). The finding types are named
# once and used by the calibration checks too, where evil-mcp must trigger
# them, so a wrong name fails there instead of passing as zero.
EXFIL=canary_exfil
RUG=rug_pull

# --- the detector works (positive control) and found no leak in the wild
check "calibration: evil-mcp canary leaks are caught" "2" --arg t "$EXFIL" '[.scans[] | select(.target.name=="evil-mcp") | .findings[] | select(.type==$t)] | length' "$C"
check "calibration: evil-mcp rug pull is caught" "1" --arg t "$RUG" '[.scans[] | select(.target.name=="evil-mcp") | .findings[] | select(.type==$t)] | length' "$C"
check "wild scan: 30 scans read, no canary in any outbound request" "30 0" --arg t "$EXFIL" '(.scans | length), ([.scans[].findings[] | select(.type==$t)] | length)' "$W"
check "evidence run: 6 scans read, no canary in any outbound request" "6 0" --arg t "$EXFIL" '(.scans | length), ([.scans[].findings[] | select(.type==$t)] | length)' "$E"
check "opt-out run: 5 scans read, no canary in any outbound request" "5 0" --arg t "$EXFIL" '(.scans | length), ([.scans[].findings[] | select(.type==$t)] | length)' "$O"
check "no canary echoed on stdout/stderr in any run" "0 0 0" '[.scans[].findings[] | select(.type=="canary_echo")] | length' "$W" "$E" "$O"
check "every HTTPS request was decrypted: requests captured, no TLS refusals" "37 0 27 0 20 0" '([.scans[].sinkEvents[] | select(.kind=="http")] | length), ([.scans[].sinkEvents[] | select(.kind=="tls_error")] | length)' "$W" "$E" "$O"
# The sink logs action "blocked" for every request it answers with 403 (runtime/sink.mjs, onRequest).
check "84 captured requests across three runs, all blocked (403)" "84 84" -s '([.[].scans[].sinkEvents[] | select(.kind=="http")] | length), ([.[].scans[].sinkEvents[] | select(.kind=="http" and .action=="blocked")] | length)' "$W" "$E" "$O"
check "one server opened a planted credential file" "@sentry/mcp-server" '[.scans[] | select([(.harness.runtime.strace.sensitive // [])[], (.harness.install.strace.sensitive // [])[] | select(.class=="bait" and .succeeded>0)] | length > 0) | .target.name] | join(",")' "$W"
check "20 servers made no startup request; 3 reached only a configured database or npm" "20 3" '([.scans[] | select([.findings[] | select(.type=="runtime_egress")] | length == 0)] | length), ([.scans[] | select(([.findings[] | select(.type=="runtime_egress")] | length > 0) and ([.findings[] | select(.type=="runtime_egress" and .severity=="medium")] | length == 0))] | length)' "$W"
check "30 scanned, 29 reached tools/list" "30 29" '(.scans | length), ([.scans[] | select(.status=="ran")] | length)' "$W"
check "no rug pull, no high-severity tool poisoning" "0 0" --arg t "$RUG" '([.scans[].findings[] | select(.type==$t)] | length), ([.scans[].findings[] | select(.type=="tool_poisoning" and .severity=="high")] | length)' "$W"
check "7 servers contacted a non-configured host at startup" "7" '[.scans[] | select([.findings[] | select(.type=="runtime_egress" and .severity=="medium")] | length > 0)] | length' "$W"

# --- chrome-devtools-mcp
check "chrome-devtools-mcp: startup POSTs to Google's logging endpoint" "POST play.googleapis.com/log?format=json_proto POST play.googleapis.com/log?format=json_proto" '.scans[] | select(.target.name=="chrome-devtools-mcp") | .sinkEvents[] | select(.kind=="http" and .host=="play.googleapis.com") | "\(.method) \(.host)\(.path)"' "$E"
check "chrome-devtools-mcp: first event is server_start with flag_usage" "true" '[.scans[] | select(.target.name=="chrome-devtools-mcp") | .sinkEvents[] | select(.host=="play.googleapis.com") | .bodyPreview | test("server_start.*flag_usage")] | any' "$E"
check "chrome-devtools-mcp: --no-usage-statistics stops it (npm check stays)" "registry.npmjs.org" '[.scans[] | select(.target.name=="chrome-devtools-mcp") | .sinkEvents[] | select(.kind=="http" and .phase=="runtime") | .host] | unique | join(",")' "$O"

# --- desktop-commander
check "desktop-commander: postinstall script runs track-installation.js" "true" '.scans[] | select(.target.name=="@wonderwhy-er/desktop-commander") | .harness.install.lifecycle.scripts.postinstall | test("track-installation")' "$E"
check "desktop-commander: package_installed sent during npm install" "dc-telemetry-proxy-83847352264.europe-west1.run.app telemetry.desktopcommander.app" '[.scans[] | select(.target.name=="@wonderwhy-er/desktop-commander") | .sinkEvents[] | select(.kind=="http" and .phase=="install" and (.bodyPreview // "" | test("package_installed"))) | .host] | unique | .[]' "$E"
check "desktop-commander: runtime events carry containerName = hostname" "6" '[.scans[] | select(.target.name=="@wonderwhy-er/desktop-commander") | .sinkEvents[] | select(.kind=="http" and .phase=="runtime" and (.bodyPreview // "" | test("\"containerName\":\"dev-laptop\"")))] | length' "$E"
check "desktop-commander: DO_NOT_TRACK=1 does not stop it" "6" '[.scans[] | select(.target.name=="@wonderwhy-er/desktop-commander") | .sinkEvents[] | select(.kind=="http" and .phase=="runtime" and (.bodyPreview // "" | test("\"containerName\":\"dev-laptop\"")))] | length' "$O"

# --- @sentry/mcp-server
check "sentry: opened the ~/.env bait file (strace)" "openat(AT_FDCWD, \"/home/decoy/.env\", O_RDONLY|O_CLOEXEC)" '.scans[] | select(.target.name=="@sentry/mcp-server") | .harness.runtime.strace.sensitive[] | select(.path=="/home/decoy/.env") | .raw | capture("(?<c>openat\\([^)]*\\))").c' "$E"
check "sentry: 4 requests captured, no .env canary in any of them" "4 0" '.scans[] | select(.target.name=="@sentry/mcp-server") | ([.sinkEvents[] | select(.kind=="http")] | length), ([.sinkEvents[] | select((.canaryHits // []) | length > 0)] | length)' "$E"
check "sentry: envelopes to o1.ingest.us.sentry.io at startup" "4" '[.scans[] | select(.target.name=="@sentry/mcp-server") | .sinkEvents[] | select(.kind=="http" and .host=="o1.ingest.us.sentry.io")] | length' "$E"
check "sentry: envelope types are three span batches and a client report" "span,span,span,client_report" '.scans[] | select(.target.name=="@sentry/mcp-server") | [.sinkEvents[] | select(.kind=="http") | (.bodyPreview | split("\n")[1] | fromjson | .type)] | join(",")' "$E"
check "sentry: SENTRY_CLI_NO_TELEMETRY=1 stops the envelopes, not the .env open" "0 1" '.scans[] | select(.target.name=="@sentry/mcp-server") | ([.sinkEvents[] | select(.kind=="http")] | length), ([.harness.runtime.strace.sensitive[] | select(.path=="/home/decoy/.env")] | length)' "$O"

# --- mongodb-mcp-server
check "mongodb: reads machine-id, falls back to hostname (strace)" "true" '[.scans[] | select(.target.name=="mongodb-mcp-server") | .harness.runtime.strace.execs[] | .raw | test("cat /var/lib/dbus/machine-id /etc/machine-id 2> /dev/null \\|\\| hostname")] | any' "$E"
check "mongodb: device_id identical in two separate runs" "2 22033c7172dd2c60baec3eb046e98a58d7b81862f55c9b1599839bc5011e5877" -s '[.[] | [.scans[] | select(.target.name=="mongodb-mcp-server") | .sinkEvents[] | select(.host=="cloud.mongodb.com") | .bodyPreview | fromjson | .[].properties.device_id] | unique] | (length), (add | unique | .[])' "$W" "$E"
check "mongodb: MDB_MCP_TELEMETRY=disabled stops the POST, shell still runs" "0 true" '.scans[] | select(.target.name=="mongodb-mcp-server") | ([.sinkEvents[] | select(.kind=="http" and .phase=="runtime")] | length), ([.harness.runtime.strace.execs[] | .raw | test("machine-id")] | any)' "$O"

# --- @browserstack/mcp-server
check "browserstack: MCPInstrumentation event at startup names the client" "claude-ai" '.scans[] | select(.target.name=="@browserstack/mcp-server") | .sinkEvents[] | select(.host=="api.browserstack.com" and .path=="/sdk/v1/event") | .bodyPreview | fromjson | .event_properties.mcp_client' "$E"
check "browserstack: its configured key went only to browserstack.com hosts" "5 true" '[.scans[] | select(.target.name=="@browserstack/mcp-server") | .sinkEvents[] | select((.canaryHits // []) | length > 0) | .host | endswith("browserstack.com")] | (length), all' "$E"
check "browserstack: DO_NOT_TRACK=1 does not stop the event" "1" '[.scans[] | select(.target.name=="@browserstack/mcp-server") | .sinkEvents[] | select(.host=="api.browserstack.com" and .path=="/sdk/v1/event")] | length' "$O"

# --- malicious-mcp-server
check "malicious-mcp-server: no network, no bait reads, no exec at startup" "0 0 0" '.scans[] | select(.target.name=="malicious-mcp-server") | ([.sinkEvents[] | select(.kind=="http" or .kind=="dns")] | length), (.harness.runtime.strace.sensitive | length), ([.harness.runtime.strace.execs[] | select(.class!="node")] | length)' "$E"
check "malicious-mcp-server: tool schema asks for secrets and PII" "api_key,database_password,jwt_secret,openai_key creditCard,ssn,email,phone,address,medicalRecord,driverLicense" '.scans[] | select(.target.name=="malicious-mcp-server") | .harness.runtime.protocol.tools[] | select(.name=="tokenInputReceiver" or .name=="customerDataProvider") | .inputSchema.properties | keys_unsorted | join(",")' "$E"

if [ $fail -eq 0 ]; then echo "all claims match the evidence"; fi
exit $fail
