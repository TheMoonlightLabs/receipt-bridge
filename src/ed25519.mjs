// Zero-dependency WebCrypto Ed25519 helpers (Node 22 + Cloudflare Workers)

export function decodeBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input !== 'string') throw new Error('Expected string or Uint8Array');
  const s = input.trim();
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) {
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function encodeHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function encodeBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export async function importEd25519PublicKey(pubkey) {
  const raw = decodeBytes(pubkey);
  if (raw.length !== 32) {
    throw new Error(`Invalid Ed25519 public key length: ${raw.length} (expected 32)`);
  }
  return crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
}

export async function verifyEd25519(pubkey, message, signature) {
  const key = await importEd25519PublicKey(pubkey);
  const sig = decodeBytes(signature);
  if (sig.length !== 64) {
    throw new Error(`Invalid Ed25519 signature length: ${sig.length} (expected 64)`);
  }
  const msgBytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
  return crypto.subtle.verify({ name: 'Ed25519' }, key, sig, msgBytes);
}

export function canonicalJson(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return '[' + obj.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}
