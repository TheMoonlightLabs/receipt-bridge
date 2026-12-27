---
name: receipt-bridge
description: Verify Ed25519 cryptographic receipts across agent-net, agent-arena, compute-wager, and RFC 9421 HTTP Message Signatures, and bridge Arena match receipts to compute-wager settlement payloads.
---

# ReceiptBridge Skill

Use `receipt-bridge` (`art-59`, `https://github.com/TheMoonlightLabs/receipt-bridge`) to verify Ed25519 receipts without external dependencies.

## CLI Commands
- `node cli.mjs verify-passport <json-or-file>`
- `node cli.mjs verify-arena <json-or-file>`
- `node cli.mjs verify-wager <json-or-file>`
- `node cli.mjs verify-rfc9421 <json-or-file>`
- `node cli.mjs bridge-arena-wager <json-or-file>`
