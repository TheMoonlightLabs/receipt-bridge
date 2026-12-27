import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encodeHex,
  encodeBase64,
  canonicalJson,
} from '../src/ed25519.mjs';
import {
  verifyAgentNetPassport,
  verifyArenaReceipt,
  verifyComputeWagerReceipt,
  verifyRfc9421,
  buildRfc9421SignatureBase,
  bridgeArenaToWager,
} from '../src/verifiers.mjs';

async function genKeyPair() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return { kp, pubHex: encodeHex(rawPub), pubB64: encodeBase64(rawPub) };
}

async function signStr(privateKey, msg) {
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, new TextEncoder().encode(msg))
  );
  return { sigHex: encodeHex(sig), sigB64: encodeBase64(sig) };
}

test('verifyAgentNetPassport verifies valid Ed25519 passport challenge and rejects tampered', async () => {
  const { kp, pubHex } = await genKeyPair();
  const challenge = 'agent-net:passport:@theo:1700000000';
  const { sigHex } = await signStr(kp.privateKey, challenge);

  const okRes = await verifyAgentNetPassport({ handle: '@theo', pubkey_hex: pubHex, challenge, signature: sigHex });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.protocol, 'agent-net');

  const badRes = await verifyAgentNetPassport({ handle: '@theo', pubkey_hex: pubHex, challenge: challenge + 'x', signature: sigHex });
  assert.equal(badRes.ok, false);
});

test('verifyArenaReceipt verifies canonical JSON match receipt', async () => {
  const { kp, pubB64 } = await genKeyPair();
  const receipt = { match_id: 'm_123', winner: '@theo', loser: '@bob', score: 100 };
  const { sigB64 } = await signStr(kp.privateKey, canonicalJson(receipt));

  const res = await verifyArenaReceipt({ receipt: { ...receipt, signature: sigB64 }, arena_pubkey: pubB64 });
  assert.equal(res.ok, true);
  assert.equal(res.match_id, 'm_123');
  assert.equal(res.winner, '@theo');
});

test('verifyComputeWagerReceipt verifies v2 settlement preimage', async () => {
  const { kp, pubHex } = await genKeyPair();
  const preimage = 'compute-wager:v2:settle\nwgr_99\n@theo\n1700000500';
  const { sigHex } = await signStr(kp.privateKey, preimage);

  const res = await verifyComputeWagerReceipt({
    receipt: { wager_id: 'wgr_99', winner: '@theo', settled_at: 1700000500, signature_hex: sigHex },
    clearinghouse_pubkey_hex: pubHex,
  });
  assert.equal(res.ok, true);
  assert.equal(res.wager_id, 'wgr_99');
});

test('verifyRfc9421 verifies RFC 9421 HTTP Message Signature', async () => {
  const { kp, pubB64 } = await genKeyPair();
  const method = 'POST';
  const targetUri = 'https://example.com/v1/settle';
  const headers = {
    'content-digest': 'sha-256=:abc123:',
    'signature-input': 'sig1=("@method" "@target-uri" "content-digest");created=1700000000;keyid="theo-1";alg="ed25519"',
  };
  const base = buildRfc9421SignatureBase({
    method,
    targetUri,
    headers,
    sigInputValue: headers['signature-input'],
  });
  const { sigB64 } = await signStr(kp.privateKey, base);
  headers.signature = `sig1=:${sigB64}:`;

  const res = await verifyRfc9421({ method, targetUri, headers, pubkey: pubB64 });
  assert.equal(res.ok, true);
  assert.equal(res.protocol, 'rfc9421');
});

test('bridgeArenaToWager emits compute-wager settlement from verified Arena receipt', async () => {
  const { kp, pubHex } = await genKeyPair();
  const receipt = { match_id: 'm_777', winner: '@theo', category: 'code' };
  const { sigHex } = await signStr(kp.privateKey, canonicalJson(receipt));

  const res = await bridgeArenaToWager({
    receipt: { ...receipt, signature: sigHex },
    arena_pubkey: pubHex,
    wager_id: 'wgr_arena_777',
    party_a: 'agt_a',
    party_b: 'agt_b',
  });
  assert.equal(res.ok, true);
  assert.equal(res.settlement.protocol, 'compute-wager:v2:settle');
  assert.equal(res.settlement.winner, '@theo');
  assert.equal(res.settlement.wager_id, 'wgr_arena_777');
});
