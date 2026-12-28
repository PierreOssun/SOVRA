![Sovra](docs/images/SOVRA-banner.png)

# Sovra — Self-Hosted MPC Signer for ECDSA

**[sovra.ink](https://sovra.ink/)**

Sovra is a t-of-n MPC signer, deployed as 2-of-3: two active cosigners plus a cold recovery shard. 

The private key never exists in one place, not at generation, not at signing. Malware, a rogue AI agent, or full penetration of any single machine yields at most one share: never enough to sign. Lose a cosigner and the cold shard restores the quorum.

Every component runs on hardware you own. No SaaS, no vendor lock-in.

MPC TSS is the industry standard for institutional key custody: the technology behind Fireblocks, Copper, and Taurus. Sovra is the open-source, self-hosted alternative: the same signing scheme, on hardware you own.

Built for Ethereum (for now :) ).

## Quickstart

### Try it: one machine, one command

One machine, one command to a signing MPC wallet (Docker required) — a
taste, not a custody setup, since one host holds every shard:

```bash
curl -fsSL https://raw.githubusercontent.com/PierreOssun/SOVRA/main/deploy/install.sh | sh
mkdir sovra-demo && cd sovra-demo
sovra init demo && sovra up
# → { "addresses": { "ethereum": "0x…" } }   API on http://127.0.0.1:3000
```
`RUN.md` for more detailed info about the local dev flow.

### Deploy it: every shard on a separate machine

Every shard on separate machines you own. It uses the same launcher
with three roles:
- `cloud`: any Linux VM, holds one sealed shard and nothing else    
- `pi`: aarch64, second shard    
- `mac`: your Apple-silicon laptop, running the orchestrator plus the sleeping recovery shard     

Follow `DEPLOY_RUNBOOK.md` 

## 1. Architecture

### 1.1 Component scope

The Orchestrator holds no shares; each cosigner holds exactly one.

External actors (calls to the public API, and the Sepolia RPC node) are not components.

![svgviewer-png-output (1).png](docs/images/svgviewer-png-output_(1).png)

### 1.2 DKG workflow

A one-time ceremony. The Orchestrator triggers DKG on all n cosigners (all must be online). Then the cosigners exchange the DKLs23 DKG rounds with each other — signed and sealed per recipient, relayed through the Orchestrator's hub, which cannot read or forge them — and each persists its own share.

The derived address is reported back and independently verified by the operator.

![svgviewer-png-output (2).png](docs/images/svgviewer-png-output_(2).png)

### 1.3 Signing and broadcast workflow

The runtime path. The client calls the Orchestrator (sovra-api) to prepare and sign. Then the Orchestrator selects t ready cosigners (config preference order, cold party last) and triggers signing on exactly those.

The cosigners exchange the DKLs23 rounds through the same relay and return the final signature.

The Orchestrator assembles and verifies the signature, then broadcasts to Sepolia.

![svgviewer-png-output.png](docs/images/svgviewer-png-output.png)

---

## 2. Public HTTP API

Three transaction-lifecycle endpoints (`prepare`, `sign`, `broadcast`), plus operator endpoints for DKG and shard rotation.

### `POST /v1/prepare`

Build an unsigned transaction from intent (legacy, EIP-2930, or EIP-1559 — default).
Request: `{ to?, value, data?, tx_type?, access_list?, network? }` — `data` defaults
to `0x`; `tx_type` is `"legacy"`, `"eip2930"` or `"eip1559"`; omitting `to` requests
contract creation (denied by the shipped policies).
`from` is always the active DKG address (`409` if DKG has not run).

Response: `{ from, unsigned_transaction, tx_digest }`.

### `POST /v1/dkg`

Operator endpoint. Runs the one-time DKG ceremony, persists one shard per party,
and returns the wallet's public key and its derived address.
Response: `{ public_key, addresses: { ethereum } }`. A second call returns `409` —
the key itself never rotates in the PoC.

### `GET /v1/dkg`

Returns the active key (same body as above, or `404` if DKG has not run),
so the operator can independently verify the derived address.

### `POST /v1/recover`

Operator endpoint. Re-randomizes every shard under the same key and address
(proactive refresh). All n cosigners must be online and hold a shard — it does
**not** rebuild a lost one (see the recovery runbook in `RUN.md`).

### `POST /v1/sign`

Execute signing across the selected t cosigners over the supplied unsigned transaction.
Request: `{ unsigned_transaction }` — the bytes from `prepare`.

Response: `{ network, signed_transaction, signatures: [{ r, s, y_parity }], signer_address, tx_digest }`.

### `POST /v1/broadcast`

Submit the signed transaction to Sepolia and wait up to 30 seconds for a receipt.
Request: `{ signed_transaction }` — the bytes from `sign`. The
signer is recovered from the bytes and must match the active DKG address.

Response: `200 { tx_hash, status: "confirmed", block_number, gas_used, execution_success }`,
or `202 { tx_hash, status: "pending" }` if the node accepted it but it was not mined in time.

---

## Goal of this repository:

- DKG (Distributed Key Generation) sets up 3 shards (2-of-3) - DKLs23 DKG
- Sign a Sepolia transaction from its unsigned bytes - DKLs23 rounds
- Broadcast it – using a public RPC
- Be verifiable on Etherscan
- Shards on different machines: one on an always-on cloud box, one on a raspberry pi, and the cold recovery shard on your own machine beside the orchestrator

## Out of scope, for now

These are deliberate deferrals, not gaps:

- API authentication, authorization, rate limiting
- TLS certificate lifecycle (rotation, revocation)
- Concurrent signing sessions (global lock for PoC)
- Observability backend (local JSON logs only)
- Multi-chain support (the `Network` seam exists — `sovra-network` — but Ethereum/Sepolia is the only implementation)
- Automated backup and restore (manual archive only)
- Quorum changes (`quorum_change`)

/!\ This repo is for demo purposes only.

It uses the [0xCarbon DKLs23](https://github.com/0xCarbon/DKLs23) crate (Apache-2.0/MIT) as the MPC TSS implementation; message transport security (ed25519-signed, per-recipient-sealed round envelopes) is Sovra's own layer. No third-party audit of either is published. Do not hold real value with this.
