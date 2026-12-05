# 402 Guard

A payment layer for Stoa agent services that cannot be tricked.

Stoa lists paid HTTP services for AI agents on Robinhood Chain, paid per
call in USDG via x402 / EIP-3009 (`TransferWithAuthorization`). The seller
answers an unpaid call with HTTP 402 carrying payment terms, the buyer
signs the authorization, anyone submits it on-chain, and the buyer calls
again with the `X-Stoa-Pay` header as proof of payment.

Stoa's own docs warn that seller responses must be treated as untrusted
data. An agent that signs an authorization straight from a 402 response
can be tricked into paying the wrong wallet, the wrong token, too much,
on the wrong chain, or with an authorization that stays valid far too long.

`402 Guard` is the check that runs **before any signing**. It validates
the 402 terms against an independent source of truth — the Stoa service
directory (`GET https://stoadex.com/api/v1/services`) — and against
hardcoded, verified constants. It signs nothing, sends nothing, and holds
no keys.

## What it checks

- `payTo` equals the wallet in the directory (not the seller's claim)
- `network` is `eip155:4663` (Robinhood Chain)
- `asset` is the hardcoded USDG address
- EIP-712 domain is `Global Dollar` v1, chainId 4663, verifyingContract = USDG
- Authorization `to` matches `payTo` and the directory wallet
- Amount equals the terms amount, does not exceed the directory price,
  and does not exceed the per-call budget
- `validAfter` is 0, `validBefore` is in the future and at most 1 hour ahead
- Nonce is the exact nonce Stoa issued, well-formed and non-zero
- `resource` (when present) matches the directory endpoint

Every rejection carries a machine-readable reason code, e.g.
`payto-mismatch`, `asset-mismatch`, `amount-over-budget`,
`valid-before-too-long`, `nonce-mismatch`.

## Verified facts (live Stoa API)

- One service listed: `ed1bd215` "Stoa trade brief (example)", 0.01 USDG,
  wallet `0x198c5C93259BEacd55862B8bEA0474a78441f995`.
- Its `/call` answer: network `eip155:4663`, asset
  `0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168` (USDG),
  `maxAmountRequired` `10000` (0.01 USDG, 6 decimals), domain
  Global Dollar v1 chainId 4663, `validBefore` at most 1 hour ahead.
- Robinhood Chain RPC default `https://rpc.mainnet.chain.robinhood.com`
  (chainId 4663, verified live).

## Usage

```ts
import { validatePayment } from "./src/guard";

const result = validatePayment(
  { service, terms, domain, authorization, nowUnixSeconds: Math.floor(Date.now() / 1000) },
  { maxBudgetAtomic: 10_000n }, // 0.01 USDG per call
);
if (!result.ok) {
  // Do NOT sign. Log result.reasons.
  throw new Error(`refused to sign: ${result.reasons.map((r) => r.code).join(", ")}`);
}
// Only now may the caller sign.
```

## Tests

```sh
npm install
npm test
```

Tests cover the happy path plus every rejection, including a fully
weaponised 402 from a malicious seller (wrong wallet, fake token,
100x price, 1-day validity) that must be refused with several reasons.

## payFetch

`payFetch(url, init, deps)` is a drop-in `fetch`: a non-402 response
passes through untouched; a 402 is paid gaslessly and retried with the
`X-Stoa-Pay` header. The signer and submitter are injected by the
caller — this library never holds a key. If the guard refuses, nothing
is signed and nothing is submitted. `payFetchWithReceipt` also returns
a receipt (serviceId, paymentId, block, payer, payTo, amount, txHash,
header, terms) to store as proof.

```ts
const res = await payFetch(url, undefined, {
  service, // directory entry, or () => fetch it from /api/v1/services
  signer, // (auth, domain) => ({ v, r, s }) — caller's wallet
  submitter, // (auth, domain, sig) => ({ txHash, blockNumber })
  config: { maxBudgetAtomic: 10_000n, payerAddress },
});
```

## Receipt + replay proof

After a successful call, store the receipt and prove the same payment
cannot buy a second call:

```ts
import { saveReceipt, proveReplay } from "./src/receipt";

const path = await saveReceipt("receipts", {
  version: 1,
  savedAt: new Date().toISOString(),
  receipt,
  resultSummary: "200, brief returned",
});
const proof = await proveReplay(receipt); // checks Stoa /verify
// proof.replayed === true when verify answers used=true, accept=false
```

`proveReplay` checks read-only (`consume=0`) first, so it never burns
a payment the seller already consumed. Only an unconsumed paid payment
is consumed once, then re-checked. An unpaid payment can never produce
a replay proof.

## Optional relayer

The payer only signs; anyone may submit. `Relayer` is the optional
submitter with strict limits, so an open relayer cannot drain the
operator's ETH: per-call value cap, allowlisted `payTo`, 1-hour
validity, per-payer rate limit, and an in-memory nonce guard (a failed
submission releases its nonce for retry). The actual chain submission
is injected, so the operator uses viem, ethers, or any RPC client.

```ts
const relayer = new Relayer(
  { maxValueAtomic: 10_000n, maxPerPayerPerWindow: 10, allowPayTo: [service.wallet] },
  chainSubmitter, // (auth, domain, sig) => ({ txHash })
);
const submission = await relayer.relay(authorization, domain, signature);
```

`createRelayServer({ relayer, relayKey })` exposes `POST /relay` on
localhost, protected by `X-Relay-Key`. Self-relay (the payer
submitting with its own ETH) works in the library, but a payment the
payer submits itself does not count as gasless — use a separate
relayer wallet for that (see "Two wallets" below).

## MCP wrapper

Any agent (including Claude) can use 402 Guard over MCP stdio:

```bash
npm run mcp
```

Tools: `list_stoa_services`, `prepare_guarded_payment` (guard-checked
authorization to sign — signs nothing), `pay_stoa_service` (full flow,
needs a locally configured signer), `check_payment_used` (replay
check via Stoa /verify). No private key ever travels over MCP; the
server signs only from a key in its own local env
(`PAYER_PRIVATE_KEY`, `ROBINHOOD_RPC_URL`, optional `RELAY_URL` /
`RELAY_KEY`). Without a key, `pay_stoa_service` errors and
`prepare_guarded_payment` still works. Embedding the server as a
library: set your own `maxBudgetAtomic`, `sessionBudgetAtomic`, and
`allowedServiceIds` — the safe defaults (0.10 USDG per call,
allowlist of the one verified service) live only in the `npm run mcp`
launcher.

## Two wallets, on purpose

The payer must not be the account that submits the transaction. The
bounty asks for gasless payment, so the payer only signs the EIP-3009
authorization and a separate relayer wallet submits it and pays gas.
The demo refuses to run live without `RELAYER_PRIVATE_KEY`, and
refuses a relayer equal to the payer. The submitter also runs
pre-flight checks before broadcasting (nonce unused, payer balance
covers the price — both free reads) and requires the USDG
`AuthorizationUsed` event in the receipt.

Fund the payer by swapping a sliver of ETH to USDG through the Stoa
router, delivered straight to the payer (about 0.00005 ETH covers the
whole flow).

## Verified live execution (Robinhood Chain, 5 Dec 2026)

Three real 0.01 USDG payments, all submitted by the relayer wallet
(`0xdB5f…`, never the payer):

- **First payment** [`0x22bc…`](https://robinhoodchain.blockscout.com/tx/0x22bc193df6f4f9f94ef598e006bdb834b9a9846b3ad9eca2199935a6cb61afe7) (block 130533618): on-chain success (`AuthorizationUsed` + `Transfer` events, 85,395 gas). The service result was not retrieved in this run; the payment itself is a valid gasless proof.
- **Second payment** [`0x2750…`](https://robinhoodchain.blockscout.com/tx/0x27506b4b7a646bc03909c0d3047326ccb7ed92a7e3426b8751c070766ed8f3ab) (block 130535153): **HTTP 200**, replay re-call refused (HTTP 409).
- **Third payment** [`0x5c32…`](https://robinhoodchain.blockscout.com/tx/0x5c329bb6cfdfb771abe46a495e5425b0b7e4e543d018944fd09c7a2b3b60b66e) (block 130535542): **HTTP 200** for the $STOA brief — safety verdict `ok`, simulated buy/sell ok, 0% tax, CoinMarketCap data. Receipt in [`examples/receipt.json`](examples/receipt.json), replay re-call refused (HTTP 409). This is the submission's payment proof.

Total spend: 0.03 USDG + ~0.000005 ETH gas across the three runs.

## Live demo

Run a real 0.01 USDG payment through the guard — dry-run preview
first, then the live run. Full instructions: [`docs/live-demo.md`](docs/live-demo.md).

```sh
DRY_RUN=1 PAYER_ADDRESS=0x... npm run demo   # preview, signs nothing
PAYER_PRIVATE_KEY=0x... RELAYER_PRIVATE_KEY=0x... npm run demo
```

## Status

Two-wallet hardening, pre-flight checks, 123 tests, build clean,
and three verified live payments on Robinhood Chain (see above).

## Safety

No private keys, seed phrases, or wallet credentials in this repo —
ever. The guard is pure validation; signing and submitting live on
the caller's side, with their own wallet.

Thanks to the Stoa docs and other builders' public READMEs.
