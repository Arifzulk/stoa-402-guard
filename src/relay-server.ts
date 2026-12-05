/**
 * Relay worker launcher: `npm run relay`
 *
 * Env (local only, see .env.example):
 * - RELAY_KEY — REQUIRED shared secret for X-Relay-Key.
 * - RELAY_PRIVATE_KEY — REQUIRED wallet that pays the gas for relayed
 *   submissions. Keep its ETH balance small: this is the blast radius.
 * - ROBINHOOD_RPC_URL — Robinhood Chain RPC.
 * - ALLOW_PAYTO — REQUIRED comma-separated wallets that may be paid.
 * - HOST — default 127.0.0.1. PORT — default 3000.
 * - MAX_VALUE_ATOMIC — per-call cap, default 10000 (0.01 USDG).
 * - MAX_PER_PAYER — per-payer submissions per minute, default 10.
 * - MAX_GLOBAL — submissions per minute across all payers, default 60.
 */
import { Relayer, startRelayServer } from "./relayer.js";
import { createViemWallet } from "./viem.js";
import type { Hex } from "viem";

async function main(): Promise<void> {
  const relayKey = process.env.RELAY_KEY;
  if (!relayKey) {
    console.error("RELAY_KEY is required.");
    process.exit(1);
  }
  const relayerWalletKey = process.env.RELAY_PRIVATE_KEY as Hex | undefined;
  if (!relayerWalletKey) {
    console.error("RELAY_PRIVATE_KEY is required (the gas-paying wallet).");
    process.exit(1);
  }
  const allowPayTo = (process.env.ALLOW_PAYTO ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (allowPayTo.length === 0) {
    console.error("ALLOW_PAYTO is required (comma-separated wallets).");
    process.exit(1);
  }
  const rpcUrl = process.env.ROBINHOOD_RPC_URL;
  const wallet = createViemWallet(relayerWalletKey, rpcUrl);
  console.log(`relayer wallet: ${wallet.address}`);
  console.log(`allowPayTo: ${allowPayTo.join(", ")}`);

  const relayer = new Relayer(
    {
      maxValueAtomic: process.env.MAX_VALUE_ATOMIC ? BigInt(process.env.MAX_VALUE_ATOMIC) : 10_000n,
      maxPerPayerPerWindow: process.env.MAX_PER_PAYER ? Number(process.env.MAX_PER_PAYER) : 10,
      maxPerWindowGlobal: process.env.MAX_GLOBAL ? Number(process.env.MAX_GLOBAL) : 60,
      allowPayTo,
    },
    wallet.submitter,
  );
  const host = process.env.HOST ?? "127.0.0.1";
  const port = process.env.PORT ? Number(process.env.PORT) : 3000;
  const server = await startRelayServer({ relayer, relayKey, host, port });
  const address = server.address();
  console.log(
    `relay worker listening on ${typeof address === "object" && address ? `${address.address}:${address.port}` : `${host}:${port}`}`,
  );
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});
