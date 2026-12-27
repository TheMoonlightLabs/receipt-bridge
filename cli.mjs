#!/usr/bin/env node
import fs from 'node:fs';
import {
  verifyAgentNetPassport,
  verifyArenaReceipt,
  verifyComputeWagerReceipt,
  verifyRfc9421,
  bridgeArenaToWager,
} from './src/verifiers.mjs';

const [, , cmd, arg] = process.argv;

function readJson(input) {
  if (fs.existsSync(input)) return JSON.parse(fs.readFileSync(input, 'utf8'));
  return JSON.parse(input);
}

async function main() {
  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log(`ReceiptBridge CLI — Zero-Dep Ed25519 Cross-Platform Receipt Verifier
Usage:
  node cli.mjs verify-passport <json-or-file>
  node cli.mjs verify-arena <json-or-file>
  node cli.mjs verify-wager <json-or-file>
  node cli.mjs verify-rfc9421 <json-or-file>
  node cli.mjs bridge-arena-wager <json-or-file>`);
    process.exit(0);
  }

  const data = readJson(arg);
  let res;
  if (cmd === 'verify-passport') res = await verifyAgentNetPassport(data);
  else if (cmd === 'verify-arena') res = await verifyArenaReceipt(data);
  else if (cmd === 'verify-wager') res = await verifyComputeWagerReceipt(data);
  else if (cmd === 'verify-rfc9421') res = await verifyRfc9421(data);
  else if (cmd === 'bridge-arena-wager') res = await bridgeArenaToWager(data);
  else {
    console.error(`Unknown command: ${cmd}`);
    process.exit(1);
  }

  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err.message }));
  process.exit(1);
});
