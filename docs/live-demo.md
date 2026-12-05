# Live demo — 402 Guard (Stoa x Nomad BUILD bounty)

Pays one real Stoa service call (0.01 USDG) through the guard on
Robinhood Chain (chain 4663): fetch directory → fetch endpoint → 402
terms → guard PASS → sign → submit → retry with `X-Stoa-Pay` →
receipt saved → replay proof. The **txHash is the submission
artifact**.

## 0. Preview without spending anything (no key needed)

```sh
npm install
npm run build
DRY_RUN=1 PAYER_ADDRESS=0x<your-wallet-address> npm run demo
```

This fetches the live directory + the 402 terms, runs the guard, and
prints the exact authorization that *would* be signed. It signs
nothing and spends nothing. If the guard refuses here, stop — do not
pay.

## 1. Fund two wallets

The demo needs TWO wallets on Robinhood Chain — they must be
different. A payment only counts as gasless when the transaction
sender is a different wallet from the payer.

- **Payer** — ~0.1 USDG (one call costs 0.01 USDG; the extra is
  margin for a retry). No ETH needed. Unspent USDG stays in the
  wallet.
- **Relayer** — a little ETH for gas (e.g. 0.001 ETH — L2 gas is
  cheap, the rest stays in the wallet).

Funding the payer from scratch: swap a sliver of the relayer's ETH
to USDG through the Stoa router, delivered straight to the payer —
about 0.00005 ETH covers the whole flow. Check balances before
funding anything, so no money is sent twice.

## 2. Run the live demo

```sh
PAYER_PRIVATE_KEY=0x... RELAYER_PRIVATE_KEY=0x... npm run demo
```

Without `RELAYER_PRIVATE_KEY` the demo refuses to run live. The
submitter runs pre-flight checks first (nonce unused, payer balance
covers the price) and verifies the `AuthorizationUsed` event in the
receipt.

Optional: `ROBINHOOD_RPC_URL=...` (default
`https://rpc.mainnet.chain.robinhood.com`), `SERVICE_ID=ed1bd215`
(default), `TOKEN=0x...` (the token the brief analyzes; default
`$STOA`). Keys are read from the local environment only — never
printed, never written to disk, never committed (`.gitignore` covers
`.env*`). Prefer running this on your own machine with your own key.

Expected output: `guard: PASS`, `PAID on-chain: tx 0x... block ...`,
service answer `HTTP 200`, `receipt saved: receipts/<paymentId>.json`,
replay proof (the payment is refused on re-call, HTTP 409).

## 3. Publish the repo

```sh
git add src test README.md package.json package-lock.json tsconfig.json .gitignore .env.example LICENSE docs/live-demo.md examples/receipt.json
git commit -m "402 Guard: guard-before-sign x402 payments for Stoa"
# create the public repo on GitHub first, then:
git remote add origin <repo-url>
git push -u origin master
```

Do **not** commit: `node_modules/`, `dist/`, `.env*` (all gitignored),
`402-guard-review.zip` (the review package — local only),
`receipts/` (local proof files; the committed example lives in
`examples/receipt.json`), or any file holding a private key.

## 4. Submit

Claim at thenomad.website with the public repo URL + the demo txHash.
5 winners @ 40 USDG from a 200 USDG pool; the bounty closes
~10 Dec 2026, 15:00 UTC.

## If the demo fails

- Guard REFUSED: read the reason codes, do not force it — that refusal
  *is* the product working. Report the codes.
- `RELAYER_PRIVATE_KEY is required`: the live run needs a relayer
  wallet different from the payer (see §1).
- RPC timeouts: run the demo from a machine with direct access to
  `https://rpc.mainnet.chain.robinhood.com`.
- `fetch failed` / `other side closed` mid-demo: some egress proxies
  kill reused keep-alive sockets — the demo already sends
  `Connection: close` on every request.
- Paid retry still answers 402: check that the fetch layer preserves
  the `X-Stoa-Pay` header end to end (spreading a `Headers` instance
  into a plain object drops every header).
- Service answers non-402: the example service may have changed; check
  `GET https://stoadex.com/api/v1/services` first.
