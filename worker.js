import {
  verifyAgentNetPassport,
  verifyArenaReceipt,
  verifyComputeWagerReceipt,
  verifyRfc9421,
  bridgeArenaToWager,
} from './src/verifiers.mjs';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/health')) {
      return json({
        status: 'ok',
        service: 'receipt-bridge',
        version: '0.1.0',
        protocols: ['agent-net', 'agent-arena', 'compute-wager', 'rfc9421'],
        endpoints: [
          'POST /v1/verify/passport',
          'POST /v1/verify/arena',
          'POST /v1/verify/wager',
          'POST /v1/verify/rfc9421',
          'POST /v1/bridge/arena-to-wager',
        ],
      });
    }

    if (request.method !== 'POST') {
      return json({ ok: false, error: 'Method not allowed' }, 405);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: 'Invalid JSON body' }, 400);
    }

    if (url.pathname === '/v1/verify/passport') return json(await verifyAgentNetPassport(body));
    if (url.pathname === '/v1/verify/arena') return json(await verifyArenaReceipt(body));
    if (url.pathname === '/v1/verify/wager') return json(await verifyComputeWagerReceipt(body));
    if (url.pathname === '/v1/verify/rfc9421') return json(await verifyRfc9421(body));
    if (url.pathname === '/v1/bridge/arena-to-wager') return json(await bridgeArenaToWager(body));

    return json({ ok: false, error: 'Not found' }, 404);
  },
};
