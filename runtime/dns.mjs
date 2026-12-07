// Minimal DNS wire format for the sinkhole: parse one question, answer every
// A query with the sink's own address, and return an empty NOERROR for every
// other type so clients fall back to IPv4. Nothing is ever forwarded upstream.

export const QTYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY' };

export function parseDnsQuery(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qdcount = buf.readUInt16BE(4);
  if (qdcount < 1) return null;
  const labels = [];
  let off = 12;
  for (let guard = 0; guard < 128; guard++) {
    if (off >= buf.length) return null;
    const len = buf[off];
    if (len === 0) { off += 1; break; }
    if ((len & 0xc0) !== 0) return null; // no compression in questions we accept
    if (off + 1 + len > buf.length) return null;
    labels.push(buf.subarray(off + 1, off + 1 + len).toString('latin1'));
    off += 1 + len;
  }
  if (off + 4 > buf.length) return null;
  const qtype = buf.readUInt16BE(off);
  const qclass = buf.readUInt16BE(off + 2);
  return { id, flags, name: labels.join('.'), qtype, qtypeName: QTYPES[qtype] ?? String(qtype), qclass, questionEnd: off + 4 };
}

export function buildDnsResponse(buf, query, ipv4) {
  const question = buf.subarray(12, query.questionEnd);
  const answerA = query.qtype === 1 && query.qclass === 1 && ipv4;
  const header = Buffer.alloc(12);
  header.writeUInt16BE(query.id, 0);
  // QR=1, opcode copied (0), AA=1, RD copied, RA=1, RCODE=0
  header.writeUInt16BE(0x8000 | 0x0400 | (query.flags & 0x0100) | 0x0080, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answerA ? 1 : 0, 6);
  if (!answerA) return Buffer.concat([header, question]);
  const answer = Buffer.alloc(16);
  answer.writeUInt16BE(0xc00c, 0); // pointer to the question name
  answer.writeUInt16BE(1, 2);
  answer.writeUInt16BE(1, 4);
  answer.writeUInt32BE(5, 6); // short TTL
  answer.writeUInt16BE(4, 10);
  ipv4.split('.').forEach((o, i) => answer.writeUInt8(Number(o) & 0xff, 12 + i));
  return Buffer.concat([header, question, answer]);
}

export function buildDnsQuery(name, qtype = 1, id = 0x1234) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const parts = name.split('.').filter(Boolean).map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'latin1')]));
  const tail = Buffer.alloc(5);
  tail.writeUInt16BE(qtype, 1);
  tail.writeUInt16BE(1, 3);
  return Buffer.concat([header, ...parts, tail]);
}
