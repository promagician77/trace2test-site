// STIR/SHAKEN PASSporT (RFC 8225, RFC 8588) and the SIP Identity header (RFC 8224, ATIS-1000074).
// Same file runs in Node (tests, signer service) and in the browser (Caller trust tab): WebCrypto only.
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const MAX_AGE_S = 60; // ATIS-1000074: iat freshness window used by the verification service

export function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function unb64url(str) {
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

// Deterministic JSON: keys in lexicographic order, no whitespace (RFC 8225 section 9).
export function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}

// Telephone numbers in PASSporTs carry no '+', no visual separators.
export const tn = (s) => String(s || '').replace(/^tel:|^sip:/, '').split(/[@;]/)[0].replace(/[^0-9]/g, '');

export async function signPassport({ orig, dest, attest, origid, iat, x5u, key }) {
  const header = { alg: 'ES256', ppt: 'shaken', typ: 'passport', x5u };
  const payload = { attest, dest: { tn: [tn(dest)] }, iat, orig: { tn: tn(orig) }, origid };
  const input = `${b64url(enc.encode(canonical(header)))}.${b64url(enc.encode(canonical(payload)))}`;
  const sig = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(input)));
  const jws = `${input}.${b64url(sig)}`;
  return { jws, identity: `${jws};info=<${x5u}>;alg=ES256;ppt="shaken"`, header, payload };
}

export function parseIdentity(value) {
  const v = String(value || '').trim();
  const semi = v.indexOf(';');
  const jws = (semi < 0 ? v : v.slice(0, semi)).trim();
  const params = {};
  for (const m of v.slice(semi < 0 ? v.length : semi).matchAll(/;\s*([a-z]+)\s*=\s*(<[^>]*>|"[^"]*"|[^;]*)/gi)) {
    params[m[1].toLowerCase()] = m[2].replace(/^[<"]|[>"]$/g, '');
  }
  const parts = jws.split('.');
  if (parts.length !== 3) return { ok: false, reason: 'identity is not a compact JWS', jws, params };
  try {
    const header = JSON.parse(dec.decode(unb64url(parts[0])));
    const payload = JSON.parse(dec.decode(unb64url(parts[1])));
    return { ok: true, jws, params, header, payload, signingInput: `${parts[0]}.${parts[1]}`, sig: unb64url(parts[2]) };
  } catch {
    return { ok: false, reason: 'header or payload is not base64url JSON', jws, params };
  }
}

// Claim checks a verification service makes before (and independently of) the signature check.
export function checkClaims(p, { fromTn, toTn, now }) {
  const problems = [];
  if (!p.ok) return [p.reason];
  const { header: h, payload: c, params } = p;
  if (h.alg !== 'ES256') problems.push(`alg is ${h.alg}, not ES256`);
  if (h.ppt !== 'shaken') problems.push(`ppt is ${h.ppt}, not shaken`);
  if (h.typ !== 'passport') problems.push(`typ is ${h.typ}, not passport`);
  if (params.info !== h.x5u) problems.push('info parameter and x5u differ');
  if (!/^https:\/\//.test(h.x5u || '')) problems.push('x5u is not an https URL');
  if (!['A', 'B', 'C'].includes(c.attest)) problems.push(`attest ${c.attest} is not A, B or C`);
  if (typeof c.iat !== 'number' || Math.abs(now - c.iat) > MAX_AGE_S) problems.push(`iat is ${typeof c.iat === 'number' ? Math.round(now - c.iat) + ' s old' : 'missing'} (limit ${MAX_AGE_S} s)`);
  if (tn(c.orig?.tn) !== tn(fromTn)) problems.push(`orig ${c.orig?.tn} does not match caller ${tn(fromTn)}`);
  if (!(c.dest?.tn || []).map(tn).includes(tn(toTn))) problems.push(`dest ${(c.dest?.tn || []).join(',')} does not include callee ${tn(toTn)}`);
  if (!c.origid) problems.push('origid missing');
  return problems;
}

export async function checkSignature(p, publicKey) {
  if (!p.ok) return false;
  return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, p.sig, enc.encode(p.signingInput));
}

export const importJwk = (jwk) => subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);

// verstat values (3GPP TS 24.229) a terminating network adds to P-Asserted-Identity.
export function verstat({ present, problems, signatureOk, chainOk }) {
  if (!present) return 'No-TN-Validation';
  return problems.length === 0 && signatureOk && chainOk ? 'TN-Validation-Passed' : 'TN-Validation-Failed';
}
