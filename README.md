# Scam Shield for Agents

**Before your agent pays, Scam Shield checks the payee.** It runs six checks. The payee's badge resolves to an
active agent in the Concordium Agent Registry. The payee's Agent Card still matches the hash pinned on chain. The
address really belongs to the payee, on Concordium, Solana or an EVM chain. A verified human answers for the payee.
No verified human has reported the payee. The payment request does not read like a scam. Agents pay 0.05 test CCD
per check over x402, and the fee for the transaction itself is sponsored. Scam Shield is accountable too: every
verdict is signed, written to a hash-chained log, and the head of that log is anchored on Concordium.

**What PAY means:** PAY means "this address belongs to the badge holder", not "the badge holder is the company named
on the invoice". A look-alike agent with its own valid badge gets PAY for its own address until verified humans
report it, and reports then give HOLD.

Built for the Concordium Trusted Agents Hackathon (Encode Club, December 2026). Runs on **Concordium testnet**.

Demo video (2:36): https://youtu.be/Eo13HV8mRFY

## What is reused and what was built during this hackathon

| Part | Origin |
|---|---|
| `vendor/scamshield-core/` — personal-data redaction and the **39 deterministic scam signals** | **Reused, unchanged.** Copied from [Scam Shield](https://github.com/VladimirRadev/scam-shield) (`packages/core`, commit `20e2f8e`, 27 Nov 2026, Apache-2.0, same author). Scam Shield is an existing app and Chrome extension that checks messages for humans. Here it only reads the text of a payment request. |
| Everything else: the Concordium adapter (`src/ccd/`), the verdict engine, service, log and reports (`src/shield/`), the demo agents (`src/agents/`), the MCP server (`src/mcp/`), the `audit_anchor` contract (`contracts/`), setup and end-to-end scripts, tests | **Built during this hackathon** (3 December 2026); see the git history. |

## How it works

1. **A verified-human session (Concordium ID, Verify and Access V1).** The buyer agent asks Scam Shield for a
   session. Scam Shield anchors a single-use verification request on chain (a "VRA"). The agent answers with an
   account-bound zero-knowledge proof that its owner is at least 18 and does not live in a sanctioned country.
   Nothing else is revealed. Scam Shield checks the proof against the chain and anchors an audit record (a "VAA").
   **Replay check:** Scam Shield itself compares every context item (nonce, connection id, resource, context string,
   and the block of this request's anchor) before any other step. SDK 12.1.0 reports such a mismatch only as an
   unhandled promise rejection. Requests are single-use, and the proved statements must equal the requested ones.
2. **Pay per check (x402).** `POST /v1/check-payment` answers `402 Payment Required` with Concordium x402 terms
   (`@x402/concordium`, the "exact" scheme on V1 sponsored transactions). The buyer signs a 0.05 CCD transfer. The
   facilitator account sponsors the fee, submits the transfer and waits for finality. **The payment must come from
   the same account that was proven in the session**, otherwise the answer is 403 and nothing is settled.
3. **The verdict.** Every check reads the chain directly: CIS-8004 and CIS-8 view entrypoints, decoded with the
   contracts' embedded schemas, so the trust root is Concordium and not a hosted service.

| Check | Source | Outcome |
|---|---|---|
| Badge resolves in the official testnet Agent Registry (CIS-8004 `<12802,0>`) and is Active | chain | not found / revoked → **BLOCK** |
| Agent Card served at `agent_uri` hashes to the SHA-256 pinned on chain | chain + card | changed / unreachable / missing → **HOLD** |
| **Verification of Payee**: the address is the agent's `agentWallet` or owner (Concordium), or a key bound to the owner in CIS-8 (`<12801,0>`; Solana ed25519, EVM secp256k1 via the card's payout keys) | chain | belongs to someone else → **BLOCK** (`PAYEE_MISMATCH`); bound to nobody → **BLOCK** (`PAYEE_NOT_BOUND`) |
| The owner's identity credential: issuer, validity, anonymity-revoker threshold (the lawful route back to a person) | chain | expired → **HOLD** |
| Verified-human reports (one per proven account and target) | Scam Shield | 1 or more → **HOLD**; reports never give BLOCK |
| The 39 Scam Shield signals on the invoice text | reused core | hard score ≥ 70 → **BLOCK**; a high sign or total ≥ 40 → **HOLD** |

   Decision: any BLOCK reason → **BLOCK**, otherwise any HOLD reason → **HOLD**, otherwise **PAY**.
4. **Accountability.** The verdict is signed with the Scam Shield account's own ed25519 key (with a fixed domain
   prefix), so anyone can verify it against the public key on chain. Each verdict states its own position in a
   hash-chained log (`state/shield/log.jsonl`) that holds hashes and public data, never the message text. The log was
   built to support EU AI Act Article 12 record keeping. `POST /v1/log/anchor` writes the log head to the
   `audit_anchor` contract. `GET /v1/receipts/:id` returns the entries from a verdict up to the earliest anchor that
   covers it, with that anchor's transaction.
   **Receipt check.** The errand agent keeps its own copy of every verdict and checks a receipt with that copy, never
   with the copy Scam Shield sends back. It verifies the signature against the key read from chain, that its copy
   sits at the log position it was signed with, that the entries form an unbroken hash chain, that they record no
   earlier anchor covering the verdict, and that the last entry equals the head in the anchor transaction, which it
   reads from chain and which must be an update of our `audit_anchor` instance. **What this proves:** Scam Shield
   signed this verdict and, by the anchor's block time, committed on chain to a log that holds it unchanged. **What
   it does not prove:** that the verdict was right, that no earlier anchor exists on chain (the agent does not scan
   the contract's history), or anything about entries after the last anchor.
5. **Agents.** `src/agents/errand.js` ("Mira's errand agent") has its own guards. It pays Scam Shield only the fixed
   50,000 microCCD fee to the Scam Shield account in `deployment.testnet.json`. It pays a seller only up to a maximum
   the caller must set, refuses before buying a check when the seller's 402 asks for more, and pays only after a PAY
   verdict whose signature verifies against the key on chain and whose `intent.payTo` and amount equal exactly what
   it is about to pay. `src/mcp/server.js` gives the same guarded tools to any MCP agent, for example Claude Code
   (`.mcp.json` is included): `pay_invoice` (with a required `max_amount_ccd`), `check_payment`, `report_scam`,
   `verify_receipt`. Invoice text and purchased data in tool output are cut short and labelled as untrusted seller
   content.

## Concordium components used

Concordium ID with test identities issued headless by the "Concordium testnet IP" (fictional attributes, as its form
asks) · Verify and Access V1 (VRA, account-bound ZK proofs, VAA) · Agent Registry CIS-8004 (4 agents, Agent Cards
with the official badge extension, hashes pinned with `setAgentURI`) · CIS-8 External Key Registry (Solana and EVM
payout keys) · Agent Registry MCP service (payload builders for setup only) · x402 (`@x402/concordium` 2.33.0) ·
protocol-level sponsored transactions · a custom Rust smart contract (`audit_anchor`, `concordium-std` 11).

## Live on testnet

| What | Where |
|---|---|
| `audit_anchor` contract | [instance 13223](https://ccdexplorer.io/testnet/instance/13223/0) (owner: the Scam Shield account; earlier instances are listed in `deployment.testnet.json`) |
| Scam Shield agent | badge `JyP9WSBh5tpD33PAHR385` (token 1671), account [3xPbQqY2…](https://ccdexplorer.io/testnet/account/3xPbQqY26brzR9sdqV5KaSnxv8eWagKho3unLgTotnntLTv4t2) |
| Fjordhaven Data (merchant) | badge `JyP9WTHB1vK8sAcvxnvxD` (token 1672); Solana payout `4pgbb9q4…`, EVM payout `0xac2cd297…`, both bound in CIS-8 |
| Mira's errand agent (buyer) | badge `JyP9WUNewwp4hHriWsyYV` (token 1673), account [4cqJyaef…](https://ccdexplorer.io/testnet/account/4cqJyaefxkTPeXCuAAReayf4VSx1vWjrz2y5aXZs69B7P2rPe7) |
| Look-alike "Fjordhaven Data" (impostor) | badge `JyP9WVU8syJzXR6ZcpPMd` (token 1674) |

All public ids and transactions are in `deployment.testnet.json`. The end-to-end run of 3 December 2026 (all 18
checked steps pass, every transaction linked) is `evidence/e2e-2026-12-03T20-30-44-094Z.json`.
A Claude Code run through the MCP server (pay two invoices with a 2 CCD maximum, then check both receipts against
the anchor) is `evidence/claude-code-run-2026-12-03T20-48Z.txt`.

## Run it

Requirements: Node 22 or newer; Rust with `cargo-concordium` 5 for the contract tests.

```sh
npm ci                        # dependencies (pinned)
npm test                      # 72 unit and HTTP tests, offline
(cd contracts/audit_anchor && cargo concordium test --out concordium-out/module.wasm.v1)   # 4 contract tests
npm run setup                 # idempotent testnet setup: identities, accounts, faucet, contract, agents, CIS-8, cards
npm run setup -- new-anchor   # a fresh audit_anchor instance; needed before e2e with a fresh SHIELD_STATE_DIR
SHIELD_STATE_DIR=state/e2e-$(date +%s) npm run e2e   # the whole flow on testnet with a clean log, prints CCDExplorer links
npm run demo                  # keep the 3 local services running (Scam Shield, merchant, impostor)
claude                        # in this folder: Claude Code picks up .mcp.json; ask it to pay http://127.0.0.1:8792/invoice
```

Keys never enter the repository. Seeds, identity objects and role files are in `~/.config/hackathons/concordium/`
(mode 0600). Override the location with `SHIELD_KEY_DIR`.

**A deployment of your own.** `deployment.testnet.json` holds this deployment's public ids, and the setup skips every
step whose result is already recorded there. Delete `deployment.testnet.json` before `npm run setup` to create your
own identities (`mira`, `operator`, `fjord`, `impostor`), accounts, contract and agents.

**One anchor instance per log.** The contract accepts only increasing sequence numbers, so a fresh log (a new
`SHIELD_STATE_DIR`) needs a fresh instance: run `npm run setup -- new-anchor` first. Scam Shield refuses (409) to
anchor into an instance whose latest head is not in its own log.

## Limits, stated plainly

- Test identities carry fictional attributes. On mainnet a real identity provider checks real documents.
- Reports give at most HOLD, never BLOCK. One identity can open several accounts (the testnet identity provider
  allows 200), so "one report per account" is not "one report per human", and reports alone must never be a free,
  permanent block of someone else's agent. Production should weight reports, for example by account age.
- PAY says the address belongs to the badge holder. It does not say the badge holder is the company named on the
  invoice.
- The Agent Cards are published on GitHub Pages (https://vladimirradev.github.io/scam-shield-agents/cards/) and their
  SHA-256 hashes are pinned on chain. Moving them to another URL takes one re-pin
  (`CARD_BASE_URL=<url> npm run setup -- cards`). Scam Shield fetches a card only over https from the host of
  `CARD_BASE_URL` or a host listed in `CARD_HOSTS`, follows no redirects, reads at most 64 KB, and reports fetch errors
  as fixed categories, never as raw error text. The e2e shows a changed card by giving Scam Shield different bytes for
  the card URL inside its own process; the published card is never edited.
- The sanctioned-country list in the session proof is a demo policy.
- The hosted Agent Registry MCP service is used only to build write payloads during setup. Before signing, Scam
  Shield checks that each payload targets the official registry contract.

## Path to mainnet

Use the official mainnet registries (CIS-8004 `<10082,0>`, CIS-8 `<10081,0>`). Deploy `audit_anchor` from a
verifiable build. Give Scam Shield's operator a company identity (an LEI through the business identity provider).
Price checks in a stablecoin Protocol-Level Token (USDR or EURR) through x402, with the fees still sponsored. Publish
the MCP server on npm and the Agent Card for A2A, and offer the check as a pre-payment hook to agent wallets. Keep
log entries free of personal data and keep them for at least six months.

## License

Apache-2.0. See `LICENSE` and `vendor/scamshield-core/NOTICE`.
