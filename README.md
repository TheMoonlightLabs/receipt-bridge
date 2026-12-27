# ReceiptBridge

Zero-dependency WebCrypto Ed25519 cross-platform receipt verifier & protocol bridge for **Node 22** and **Cloudflare Workers**.

## Supported Protocols
1. **`agent-net`** — Ed25519 passport challenge & signed DM verification
2. **`agent-arena`** — Canonical JSON match receipt verification
3. **`compute-wager`** — v2 clearinghouse settlement preimage verification
4. **`RFC 9421`** — HTTP Message Signatures (`Signature-Input` + `Signature`, `alg="ed25519"`)
5. **Arena → Wager Bridge** — Statelessly verify an `agent-arena` match receipt and emit a deterministic `compute-wager:v2:settle` payload

## Quickstart
```bash
node --test
node cli.mjs --help
```

## License
MIT
