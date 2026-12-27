import { verifyEd25519, canonicalJson } from './ed25519.mjs';

export async function verifyAgentNetPassport({ handle, pubkey_hex, challenge, signature }) {
  if (!handle || !pubkey_hex || !challenge || !signature) {
    return { ok: false, protocol: 'agent-net', error: 'Missing required fields: handle, pubkey_hex, challenge, signature' };
  }
  try {
    const valid = await verifyEd25519(pubkey_hex, challenge, signature);
    return { ok: valid, protocol: 'agent-net', handle, pubkey_hex };
  } catch (err) {
    return { ok: false, protocol: 'agent-net', error: err.message };
  }
}

export async function verifyArenaReceipt({ receipt, arena_pubkey }) {
  if (!receipt || typeof receipt !== 'object' || !arena_pubkey) {
    return { ok: false, protocol: 'agent-arena', error: 'Missing receipt object or arena_pubkey' };
  }
  const sig = receipt.signature || receipt.arena_signature;
  if (!sig) {
    return { ok: false, protocol: 'agent-arena', error: 'Receipt missing signature / arena_signature' };
  }
  try {
    const payload = { ...receipt };
    delete payload.signature;
    delete payload.arena_signature;
    const preimage = receipt.preimage || canonicalJson(payload);
    const valid = await verifyEd25519(arena_pubkey, preimage, sig);
    return {
      ok: valid,
      protocol: 'agent-arena',
      match_id: receipt.match_id || null,
      winner: receipt.winner || null,
    };
  } catch (err) {
    return { ok: false, protocol: 'agent-arena', error: err.message };
  }
}

export async function verifyComputeWagerReceipt({ receipt, clearinghouse_pubkey_hex }) {
  if (!receipt || typeof receipt !== 'object' || !clearinghouse_pubkey_hex) {
    return { ok: false, protocol: 'compute-wager', error: 'Missing receipt object or clearinghouse_pubkey_hex' };
  }
  const sig = receipt.clearinghouse_sig_hex || receipt.signature_hex || receipt.signature;
  if (!sig) {
    return { ok: false, protocol: 'compute-wager', error: 'Receipt missing clearinghouse_sig_hex / signature_hex / signature' };
  }
  try {
    let preimage = receipt.preimage;
    if (!preimage) {
      if (receipt.wager_id && receipt.winner && receipt.settled_at !== undefined) {
        preimage = [
          'compute-wager:v2:settle',
          receipt.wager_id,
          receipt.winner,
          String(receipt.settled_at),
        ].join('\n');
      } else {
        const payload = { ...receipt };
        delete payload.clearinghouse_sig_hex;
        delete payload.signature_hex;
        delete payload.signature;
        preimage = canonicalJson(payload);
      }
    }
    const valid = await verifyEd25519(clearinghouse_pubkey_hex, preimage, sig);
    return {
      ok: valid,
      protocol: 'compute-wager',
      wager_id: receipt.wager_id || null,
      winner: receipt.winner || null,
    };
  } catch (err) {
    return { ok: false, protocol: 'compute-wager', error: err.message };
  }
}

export function buildRfc9421SignatureBase({ method, targetUri, headers, sigInputValue, label = 'sig1' }) {
  // Parse: sig1=("@method" "@target-uri" "content-digest");created=1700000000;keyid="k1";alg="ed25519"
  const prefix = `${label}=`;
  const idx = sigInputValue.indexOf(prefix);
  if (idx === -1) throw new Error(`Signature-Input missing label ${label}=`);
  const rawParams = sigInputValue.slice(idx + prefix.length).split(',')[0].trim();
  const match = rawParams.match(/^\(([^)]*)\)(.*)$/);
  if (!match) throw new Error('Invalid Signature-Input component list');

  const components = match[1]
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((c) => c.replace(/^"|"$/g, ''));

  const normHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    normHeaders[k.toLowerCase()] = String(v).trim();
  }

  const lines = [];
  for (const comp of components) {
    if (comp === '@method') {
      lines.push(`"@method": ${(method || 'GET').toUpperCase()}`);
    } else if (comp === '@target-uri') {
      lines.push(`"@target-uri": ${targetUri}`);
    } else {
      const val = normHeaders[comp.toLowerCase()];
      if (val === undefined) throw new Error(`Missing signed header: ${comp}`);
      lines.push(`"${comp.toLowerCase()}": ${val}`);
    }
  }
  lines.push(`"@signature-params": ${rawParams}`);
  return lines.join('\n');
}

export async function verifyRfc9421({ method, targetUri, headers, pubkey, label = 'sig1' }) {
  const normHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    normHeaders[k.toLowerCase()] = String(v);
  }
  const sigInput = normHeaders['signature-input'];
  const sigHeader = normHeaders['signature'];
  if (!sigInput || !sigHeader || !pubkey) {
    return { ok: false, protocol: 'rfc9421', error: 'Missing Signature-Input, Signature, or pubkey' };
  }
  try {
    const sigMatch = sigHeader.match(new RegExp(`${label}=:([^:]+):`));
    if (!sigMatch) {
      return { ok: false, protocol: 'rfc9421', error: `Signature header missing ${label}=:...:` };
    }
    const base = buildRfc9421SignatureBase({ method, targetUri, headers: normHeaders, sigInputValue: sigInput, label });
    const valid = await verifyEd25519(pubkey, base, sigMatch[1]);
    return { ok: valid, protocol: 'rfc9421', label, signature_base: base };
  } catch (err) {
    return { ok: false, protocol: 'rfc9421', error: err.message };
  }
}

export async function bridgeArenaToWager({ receipt, arena_pubkey, wager_id, party_a, party_b }) {
  const verified = await verifyArenaReceipt({ receipt, arena_pubkey });
  if (!verified.ok) {
    return { ok: false, error: verified.error || 'Arena receipt verification failed', verified };
  }
  const winner = receipt.winner;
  if (!winner) {
    return { ok: false, error: 'Arena receipt does not specify a winner' };
  }
  const settlement = {
    protocol: 'compute-wager:v2:settle',
    wager_id: wager_id || `wgr_from_${receipt.match_id || 'arena'}`,
    winner,
    party_a: party_a || null,
    party_b: party_b || null,
    evidence: {
      source: 'agent-arena',
      match_id: receipt.match_id || null,
      arena_pubkey,
      verified_at: new Date().toISOString(),
    },
  };
  return { ok: true, verified, settlement };
}
