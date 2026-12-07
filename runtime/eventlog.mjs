// Size-capped JSONL event log for the sink.
//
// The cap protects the host-side reader (src/docker.mjs reads at most 64 MB of
// stdout), so a package cannot exhaust it with junk traffic. Past the cap,
// canary-hit events are still written, without headers or body, from a
// separate reserve: flooding the log first must not hide a leak sent after it.
// maxBytes + hitReserveBytes must stay below the reader's buffer.
export function createEventLog({ maxBytes, hitReserveBytes, write, stamp }) {
  let used = 0, hitUsed = 0, capped = false;
  const line = (ev) => JSON.stringify({ ...stamp(), ...ev }) + '\n';
  return function log(ev) {
    if (!capped) {
      const l = line(ev);
      const n = Buffer.byteLength(l);
      if (used + n <= maxBytes) { used += n; write(l); return; }
      capped = true;
      write(line({ kind: 'event_cap', bytes: used }));
    }
    if (!(ev.canaryHits?.length > 0)) return;
    const { headers, bodyPreview, ...rest } = ev;
    const l = line({ ...rest, slimmed: true });
    const n = Buffer.byteLength(l);
    if (hitUsed + n > hitReserveBytes) return;
    hitUsed += n;
    write(l);
  };
}
