// Minimal pcap reader for SIP over UDP/IPv4 (what tcpdump writes on the loopback interface),
// plus a SIP message parser. Pure JS: runs in Node and in the browser.

export function readPcap(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const magic = dv.getUint32(0, true);
  const le = magic === 0xa1b2c3d4 || magic === 0xa1b23c4d;
  if (!le && dv.getUint32(0, false) !== 0xa1b2c3d4) throw new Error('not a pcap file');
  const nano = magic === 0xa1b23c4d;
  const link = dv.getUint32(20, le);
  const out = [];
  let off = 24;
  const text = new TextDecoder('latin1');
  while (off + 16 <= b.length) {
    const sec = dv.getUint32(off, le), frac = dv.getUint32(off + 4, le), incl = dv.getUint32(off + 8, le);
    const p = off + 16;
    off = p + incl;
    let ip = p;
    if (link === 1) { if (dv.getUint16(p + 12, false) !== 0x0800) continue; ip = p + 14; } // Ethernet
    else if (link === 113) { ip = p + 16; } // Linux cooked
    else if (link !== 101) continue; // raw IP
    if (b[ip] >> 4 !== 4 || b[ip + 9] !== 17) continue; // IPv4 + UDP only
    const ihl = (b[ip] & 15) * 4, u = ip + ihl;
    const src = `${b[ip + 12]}.${b[ip + 13]}.${b[ip + 14]}.${b[ip + 15]}`, dst = `${b[ip + 16]}.${b[ip + 17]}.${b[ip + 18]}.${b[ip + 19]}`;
    const sport = dv.getUint16(u, false), dport = dv.getUint16(u + 2, false), ulen = dv.getUint16(u + 4, false);
    const payload = text.decode(b.subarray(u + 8, u + ulen));
    out.push({ t: sec + frac / (nano ? 1e9 : 1e6), src, sport, dst, dport, payload });
  }
  return out;
}

export function parseSip(raw) {
  const [head, ...rest] = raw.split('\r\n\r\n');
  const lines = head.split('\r\n');
  const first = lines.shift() || '';
  const m = first.match(/^SIP\/2\.0 (\d{3}) (.*)$/);
  const headers = [];
  for (const l of lines) {
    if (/^[ \t]/.test(l) && headers.length) headers[headers.length - 1][1] += ' ' + l.trim();
    else { const i = l.indexOf(':'); if (i > 0) headers.push([l.slice(0, i).trim(), l.slice(i + 1).trim()]); }
  }
  const get = (n) => headers.filter(([k]) => k.toLowerCase() === n.toLowerCase()).map(([, v]) => v);
  const cseq = (get('CSeq')[0] || '').split(/\s+/);
  return {
    first,
    isRequest: !m,
    method: m ? cseq[1] : first.split(' ')[0],
    status: m ? Number(m[1]) : null,
    reason: m ? m[2] : null,
    ruri: m ? null : first.split(' ')[1],
    callId: get('Call-ID')[0] || get('i')[0] || '',
    cseq: Number(cseq[0]) || 0,
    headers,
    get,
    body: rest.join('\r\n\r\n'),
  };
}

// Messages in capture order, each with its parsed SIP view; non-SIP datagrams are dropped.
export function sipMessages(packets) {
  return packets.filter((p) => /^(SIP\/2\.0 \d{3}|[A-Z]+ \S+ SIP\/2\.0)/.test(p.payload)).map((p) => ({ ...p, sip: parseSip(p.payload) }));
}
