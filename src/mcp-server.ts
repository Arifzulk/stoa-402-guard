/**
 * MCP server entry point (stdio). Run: `npm run mcp`
 *
 * Env (all local-only, never committed):
 * - PAYER_PRIVATE_KEY — 0x... key that signs authorizations. Without it,
 *   `pay_stoa_service` errors and `prepare_guarded_payment` still works.
 * - ROBINHOOD_RPC_URL — Robinhood Chain RPC for self-relay submission.
 * - RELAY_URL / RELAY_KEY — optional relayer worker instead of self-relay.
 * - MAX_BUDGET_ATOMIC — hard per-call cap (atomic USDG) the operator sets;
 *   the agent's budget argument can never exceed it (or the directory price).
 * - SESSION_BUDGET_ATOMIC — cumulative spending cap for this process.
 * - ALLOWED_SERVICE_IDS — comma-separated serviceIds that may be paid.
 *
 * Stdout is the MCP protocol; log to stderr only.
 */
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createMcpServer } from "./mcp.js";
import { createRelayerSubmitter, createViemWallet } from "./viem.js";
import type { Hex } from "viem";

async function main(): Promise<void> {
  const payerKey = process.env.PAYER_PRIVATE_KEY as Hex | undefined;
  const rpcUrl = process.env.ROBINHOOD_RPC_URL;
  const relayUrl = process.env.RELAY_URL;
  const relayKey = process.env.RELAY_KEY;

  let signer;
  let submitter;
  let payerAddress: string | undefined;
  if (payerKey) {
    const wallet = createViemWallet(payerKey, rpcUrl);
    signer = wallet.signer;
    submitter = relayUrl
      ? createRelayerSubmitter(relayUrl, relayKey)
      : wallet.submitter;
    payerAddress = wallet.address;
    console.error(`402-guard MCP: signer ready for ${wallet.address}`);
  } else {
    console.error("402-guard MCP: no PAYER_PRIVATE_KEY; pay_stoa_service is disabled, prepare_guarded_payment still works");
  }

  // Operator caps have SAFE defaults: a per-call cap of 0.10 USDG and
  // an allowlist of the one verified example service. The agent's
  // budget argument can never raise them; the operator raises them
  // explicitly via env when they mean to.
  const server = createMcpServer({
    signer,
    submitter,
    payerAddress,
    maxBudgetAtomic: process.env.MAX_BUDGET_ATOMIC
      ? BigInt(process.env.MAX_BUDGET_ATOMIC)
      : 100_000n,
    sessionBudgetAtomic: process.env.SESSION_BUDGET_ATOMIC
      ? BigInt(process.env.SESSION_BUDGET_ATOMIC)
      : undefined,
    allowedServiceIds: process.env.ALLOWED_SERVICE_IDS
      ? process.env.ALLOWED_SERVICE_IDS.split(",").map((s) => s.trim()).filter(Boolean)
      : ["ed1bd215"],
  });
  await server.connect(new StdioServerTransport());
  console.error("402-guard MCP: connected (stdio)");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
