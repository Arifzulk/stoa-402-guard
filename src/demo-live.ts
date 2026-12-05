/**
 * Live demo for the Stoa x Nomad BUILD bounty: pay one Stoa service
 * for real (0.01 USDG) through the 402 Guard and print the proof.
 *
 *   DRY_RUN=1  npm run demo   — fetch the directory + the 402 terms,
 *                                run the guard, print the exact
 *                                authorization that WOULD be signed.
 *                                Signs nothing, spends nothing.
 *
 *   PAYER_PRIVATE_KEY=0x... RELAYER_PRIVATE_KEY=0x... [ROBINHOOD_RPC_URL=...]
 *   [SERVICE_ID=...] npm run demo
 *                            — guard, sign with the PAYER wallet, submit
 *                                on Robinhood Chain with the RELAYER
 *                                wallet (a DIFFERENT wallet that pays
 *                                the gas), retry with X-Stoa-Pay, save
 *                                the receipt to receipts/ and prove the
 *                                payment cannot buy a second call.
 *
 * The two wallets MUST be different: the payer must not be the
 * account that submits the transaction. The payer only signs the
 * EIP-3009 authorization; the relayer submits it and pays gas. The
 * payer holds ~0.1 USDG and no ETH; the relayer holds a little ETH
 * for gas. The one call costs 0.01 USDG.
 * Keys are read from the local environment only — never printed,
 * never written to disk, never committed. Keep the printed txHash:
 * it is the submission artifact.
 */

import { STOA_SERVICES_URL } from "./mcp.js";
import { createFreshFetch } from "./freshFetch.js";
import { validatePayment, usdgToAtomic, type DirectoryService } from "./guard.js";
import { fetchPaymentTerms, payFetchWithReceipt } from "./payFetch.js";
import { createViemWallet } from "./viem.js";
import { saveReceipt, proveReplay, proveReplayAtService } from "./receipt.js";
import type { Hex } from "viem";

const SERVICE_ID = process.env.SERVICE_ID ?? "ed1bd215";
const DRY_RUN = process.env.DRY_RUN === "1";

/**
 * Fresh connection per request: some egress proxies close reused
 * keep-alive sockets ("other side closed"), so a second fetch in one
 * process fails unless each request sends `Connection: close`.
 * Verified live 1 Dec 2026: directory 200 + endpoint 402 only pass
 * in sequence with this header; without it the endpoint fetch dies.
 *
 * This used to be an inline spread (`{...(init?.headers ?? {}),
 * connection: "close"}`) — which silently dropped every header when
 * `init.headers` was a `Headers` instance (spread of Headers is `{}`).
 * That cost the first live payment its service result on 5 Dec 2026:
 * the paid retry arrived without `X-Stoa-Pay` and the service
 * answered a fresh 402. See `src/freshFetch.ts`.
 */
const freshFetch = createFreshFetch(fetch);

async function main(): Promise<void> {
  const dirRes = await freshFetch(STOA_SERVICES_URL, { method: "GET" });
  if (!dirRes.ok) throw new Error(`directory fetch failed: HTTP ${dirRes.status}`);
  const dir = (await dirRes.json()) as { services: DirectoryService[] };
  const service = (dir.services ?? []).find((s) => s.id === SERVICE_ID);
  if (!service) throw new Error(`service ${SERVICE_ID} not in directory`);
  if (service.active !== true) throw new Error(`service ${SERVICE_ID} is not active`);
  console.log(`service: ${service.id} — price ${service.price} USDG`);
  console.log(`endpoint: ${service.endpoint}`);
  console.log(`payTo (directory): ${service.wallet}`);

  // The brief endpoint needs ?token=<Robinhood Chain token address>
  // — the token the brief analyzes. It is NOT the payer: an earlier
  // run passed the payer address and got a useless brief ("TOKEN",
  // verdict "unknown", no market data) for a real 0.01 USDG. Default
  // is $STOA itself; override with TOKEN=0x... for another token.
  // Dry-run takes the address only — no key is needed to preview.
  const payerAddress = DRY_RUN
    ? process.env.PAYER_ADDRESS ??
      (() => {
        throw new Error(
          "DRY_RUN needs PAYER_ADDRESS=0x... (your wallet address, no key) so the endpoint accepts the call",
        );
      })()
    : createViemWallet(mustKey()).address;
  const token = process.env.TOKEN ?? "0x13E6993417616De724F2b337D65063f229e96718"; // $STOA
  const url = `${service.endpoint}?token=${token}`;

  // Shared terms path: endpoint binding, no redirects, 30s timeout —
  // the same code payFetch and the MCP prepare tool use.
  const terms = await fetchPaymentTerms(url, service, freshFetch);
  if (!terms.accept) {
    console.log(`service answered HTTP ${terms.response.status} (expected 402 with payment terms):`);
    console.log((await terms.response.text()).slice(0, 500));
    return;
  }
  const accept = terms.accept;

  const payer = payerAddress;
  const now = Math.floor(Date.now() / 1000);
  const authorization = {
    from: payer,
    to: accept.payTo,
    value: accept.maxAmountRequired,
    validAfter: "0",
    validBefore: String(now + 900),
    nonce: accept.nonce,
  };
  const guard = validatePayment(
    {
      service,
      terms: {
        network: accept.network,
        asset: accept.asset,
        payTo: accept.payTo,
        maxAmountRequired: accept.maxAmountRequired,
        nonce: accept.nonce,
        resource: accept.resource,
        scheme: accept.scheme,
        x402Version: accept.x402Version,
      },
      domain: accept.sign.domain,
      authorization,
      nowUnixSeconds: now,
    },
    { maxBudgetAtomic: usdgToAtomic(service.price) },
  );
  console.log(`guard: ${guard.ok ? "PASS" : "REFUSED"}`);
  if (!guard.ok) {
    for (const r of guard.reasons) console.log(`  - ${r.code}: ${r.message}`);
    throw new Error("402 Guard refused these terms — nothing signed, nothing spent.");
  }
  // Sign exactly what the guard validated (canonical spelling), never
  // the seller's raw object.
  console.log(`authorization to sign: ${JSON.stringify(guard.canonicalAuthorization ?? authorization)}`);
  console.log(`domain: ${JSON.stringify(accept.sign.domain)}`);
  console.log(`header template: ${accept.header?.["X-Stoa-Pay"] ?? "(none)"}`);

  if (DRY_RUN) {
    console.log("DRY RUN — stopping before signing. Re-run without DRY_RUN=1 to pay for real.");
    return;
  }

  const wallet = createViemWallet(mustKey(), process.env.ROBINHOOD_RPC_URL);
  // The submitter MUST be a different wallet from the payer: a
  // payment only counts as gasless when the submitter differs from
  // the payer. Refuse rather than produce a useless tx hash.
  const relayerKey = process.env.RELAYER_PRIVATE_KEY as Hex | undefined;
  if (!relayerKey) {
    throw new Error(
      "RELAYER_PRIVATE_KEY is required for a live run (a wallet different from the payer, holding a little ETH for gas). Without it the payment would be submitted by the payer and would not count as gasless.",
    );
  }
  const relayer = createViemWallet(relayerKey, process.env.ROBINHOOD_RPC_URL);
  if (relayer.address.toLowerCase() === wallet.address.toLowerCase()) {
    throw new Error("RELAYER_PRIVATE_KEY must be a different wallet from PAYER_PRIVATE_KEY.");
  }
  console.log(`payer: ${wallet.address} (signs, holds USDG, no ETH)`);
  console.log(`relayer: ${relayer.address} (submits, pays gas)`);
  const { response, receipt } = await payFetchWithReceipt(url, undefined, {
    fetchImpl: freshFetch,
    service,
    signer: wallet.signer,
    submitter: relayer.submitter,
    config: { maxBudgetAtomic: usdgToAtomic(service.price), payerAddress: wallet.address },
    onPayment: (r) => console.log(`PAID on-chain: tx ${r.txHash} block ${r.block}`),
  });
  console.log(`service answered HTTP ${response.status}`);
  console.log((await response.text()).slice(0, 1000));
  if (!receipt) throw new Error("no receipt — payment status unknown, check the tx manually");
  console.log(`\n=== PROOF ===`);
  console.log(`txHash: ${receipt.txHash}`);
  console.log(`explorer: https://robinhoodchain.blockscout.com/tx/${receipt.txHash}`);
  console.log(`paymentId: ${receipt.paymentId}  amount: ${receipt.amountAtomic} atomic USDG`);
  const path = await saveReceipt("receipts", {
    version: 1,
    savedAt: new Date().toISOString(),
    receipt,
    resultSummary: `HTTP ${response.status} from ${service.id}`,
  });
  console.log(`receipt saved: ${path}`);
  const proof = await proveReplay(receipt);
  console.log(`replay proof: ${proof.summary}`);
  const serviceProof = await proveReplayAtService(receipt, url, freshFetch);
  console.log(
    `replay proof (service re-call): ${serviceProof.replayed ? `refused (HTTP ${serviceProof.status})` : `NOT refused (HTTP ${serviceProof.status})`}`,
  );
  console.log(`\nSubmit with: public repo + txHash ${receipt.txHash}`);
}

function mustKey(): Hex {
  const key = process.env.PAYER_PRIVATE_KEY;
  if (!key) throw new Error("PAYER_PRIVATE_KEY is not set (set DRY_RUN=1 to preview without a key)");
  return key as Hex;
}

const isMain = process.argv[1]?.endsWith("demo-live.js");
if (isMain) {
  main().catch((e: unknown) => {
    console.error(`demo-live failed: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  });
}
