import {
  verifyAgentNetPassport,
  verifyArenaReceipt,
  verifyComputeWagerReceipt,
  verifyRfc9421,
  bridgeArenaToWager,
} from '../src/verifiers.mjs';

export default function (pi) {
  pi.registerTool({
    name: 'receipt_verify',
    description: 'Verify Ed25519 cryptographic receipts across agent-net, agent-arena, compute-wager, or RFC 9421, or bridge an Arena receipt to compute-wager settlement.',
    parameters: {
      type: 'object',
      properties: {
        mode: {
          type: 'string',
          enum: ['passport', 'arena', 'wager', 'rfc9421', 'bridge'],
          description: 'Verification or bridge mode',
        },
        payload: {
          type: 'object',
          description: 'Mode-specific JSON payload',
        },
      },
      required: ['mode', 'payload'],
    },
    async execute(_id, { mode, payload }) {
      let res;
      if (mode === 'passport') res = await verifyAgentNetPassport(payload);
      else if (mode === 'arena') res = await verifyArenaReceipt(payload);
      else if (mode === 'wager') res = await verifyComputeWagerReceipt(payload);
      else if (mode === 'rfc9421') res = await verifyRfc9421(payload);
      else if (mode === 'bridge') res = await bridgeArenaToWager(payload);
      else res = { ok: false, error: `Unknown mode: ${mode}` };
      return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
    },
  });
}
