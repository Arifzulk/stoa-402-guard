/**
 * MCP wrapper — so any agent, including Claude, can use 402 Guard.
 *
 * Tools (MCP, stdio):
 * - `list_stoa_services` — the Stoa service directory.
 * - `prepare_guarded_payment` — fetch a 402, run the guard, and return
 *   the exact authorization to sign. Signs nothing. This is the safe
 *   way for an agent whose keys live elsewhere to pay.
 * - `pay_stoa_service` — full flow: 402, guard, sign, submit, retry,
 *   receipt. Needs a signer + submitter configured on the server
 *   (local wallet / relayer); without them it errors instead of
 *   pretending to pay.
 * - `check_payment_used` — ask Stoa /verify whether a payment is
 *   already used (`used=true, accept=false` means one payment bought
 *   exactly one call).
 *
 * The server never receives a private key over MCP. Signing keys live
 * only in the server process that the user starts locally (see
 * `viem.ts` / `mcp-server.ts`).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { usdgToAtomic, validatePayment, type DirectoryService } from "./guard.js";
import { checkPayment } from "./receipt.js";
import {
  fetchPaymentTerms,
  payFetchWithReceipt,
  PaymentSubmissionError,
  type FetchLike,
  type Signer,
  type Submitter,
} from "./payFetch.js";

export const STOA_SERVICES_URL = "https://stoadex.com/api/v1/services";

export interface McpDeps {
  fetchImpl?: FetchLike;
  directoryUrl?: string;
  signer?: Signer;
  submitter?: Submitter;
  /**
   * Wallet address that actually signs. When set, the agent's
   * `payerAddress` argument is IGNORED — an injected agent must never
   * be able to redirect a payment to a payer it controls.
   */
  payerAddress?: string;
  /** Hard per-call cap set by the operator (atomic USDG). */
  maxBudgetAtomic?: bigint;
  /** Cumulative spending cap for this server process (atomic USDG). */
  sessionBudgetAtomic?: bigint;
  /** Only these serviceIds may be paid. Unset = any directory service. */
  allowedServiceIds?: string[];
  /** Delay between paid retries in payFetch (default 1500ms). */
  retryDelayMs?: number;
}

interface ServicesResponse {
  services: DirectoryService[];
}

async function fetchDirectory(
  fetchImpl: FetchLike,
  directoryUrl: string,
): Promise<DirectoryService[]> {
  const res = await fetchImpl(directoryUrl, { method: "GET" });
  if (!res.ok) throw new Error(`directory fetch failed: HTTP ${res.status}`);
  const body = (await res.json()) as ServicesResponse;
  return body.services ?? [];
}

function textResult(value: unknown, isError = false) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }],
    isError,
  };
}

/**
 * Build an MCP server exposing the 402 Guard tools.
 *
 * NOTE ON CAPS: this library sets NO operator cap by itself. The
 * per-call budget is capped at the directory price, so a service
 * listed at 500 USDG would be payable at 500 USDG. The safe default
 * (0.10 USDG per call + an allowlist of the one verified service)
 * lives only in the `mcp-server.ts` launcher. If you embed this
 * server as a library, pass your own `maxBudgetAtomic`,
 * `sessionBudgetAtomic`, and `allowedServiceIds` — never run it with
 * the defaults and a funded signer.
 */
export function createMcpServer(deps: McpDeps = {}): McpServer {
  const fetchImpl: FetchLike = deps.fetchImpl ?? ((u, i) => fetch(u, i));
  const directoryUrl = deps.directoryUrl ?? STOA_SERVICES_URL;
  // Cumulative spend per payer for this server process, so a loop of
  // pay_stoa_service calls cannot drain the wallet a little at a time.
  const spentByPayer = new Map<string, bigint>();
  // Payments run one at a time. The budget check and the reservation
  // must be atomic: two parallel calls that both read spent=0 before
  // either reserves would both pass a one-payment cap.
  let payQueue: Promise<unknown> = Promise.resolve();
  function withPayLock<T>(fn: () => Promise<T>): Promise<T> {
    const run = payQueue.then(fn);
    payQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /** The agent's budget is never trusted above the directory price:
   * the seller charges exactly the listed price, so a bigger budget
   * can only be an injection trying to overpay. */
  function effectiveBudget(argBudget: string, service: DirectoryService): bigint {
    let cap = usdgToAtomic(service.price);
    const arg = BigInt(argBudget);
    if (arg < cap) cap = arg;
    if (deps.maxBudgetAtomic !== undefined && deps.maxBudgetAtomic < cap) cap = deps.maxBudgetAtomic;
    return cap;
  }

  function checkServiceAllowed(serviceId: string): string | null {
    if (deps.allowedServiceIds && !deps.allowedServiceIds.includes(serviceId)) {
      return `service ${serviceId} is not in this server's allowlist`;
    }
    return null;
  }

  const server = new McpServer({
    name: "402-guard",
    version: "0.1.0",
  });

  server.tool(
    "list_stoa_services",
    "List Stoa agent services from the Stoa directory: id, name, price per call in USDG, endpoint, and seller wallet.",
    {},
    async () => {
      try {
        const services = await fetchDirectory(fetchImpl, directoryUrl);
        return textResult({ services });
      } catch (e) {
        return textResult({ error: e instanceof Error ? e.message : String(e) }, true);
      }
    },
  );

  server.tool(
    "prepare_guarded_payment",
    "Fetch a Stoa service endpoint, read its 402 payment terms, run the 402 Guard against the Stoa directory, and return the exact TransferWithAuthorization to sign. Signs nothing and submits nothing.",
    {
      serviceId: z.string().describe("Service id from list_stoa_services, e.g. ed1bd215"),
      url: z.string().url().describe("Full service endpoint URL to call, e.g. the brief endpoint with ?token=..."),
      payerAddress: z.string().describe("Wallet address that will sign the authorization"),
      maxBudgetAtomic: z.string().describe("Per-call budget in USDG atomic units, e.g. 10000 for 0.01 USDG"),
    },
    async ({ serviceId, url, payerAddress, maxBudgetAtomic }) => {
      try {
        const notAllowed = checkServiceAllowed(serviceId);
        if (notAllowed) return textResult({ error: notAllowed }, true);
        const services = await fetchDirectory(fetchImpl, directoryUrl);
        const service = services.find((s) => s.id === serviceId);
        if (!service) {
          return textResult({ error: `service ${serviceId} not in directory` }, true);
        }
        const payer = deps.payerAddress ?? payerAddress;
        const budget = effectiveBudget(maxBudgetAtomic, service);
        // Same SSRF-safe terms path as payFetch — never a raw fetch of
        // an agent-supplied URL (no endpoint binding, no timeout).
        const terms = await fetchPaymentTerms(url, service, fetchImpl);
        if (!terms.accept) {
          return textResult({ status: terms.response.status, note: "service did not ask for payment" });
        }
        const accept = terms.accept;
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
          { maxBudgetAtomic: budget },
        );
        return textResult({
          guardOk: guard.ok,
          reasons: guard.reasons,
          authorization: guard.ok ? authorization : null,
          domain: guard.ok ? accept.sign.domain : null,
          headerTemplate: accept.header?.["X-Stoa-Pay"] ?? null,
          note: guard.ok
            ? "Safe to sign this exact authorization. Do not sign anything else."
            : "DO NOT SIGN. The guard refused these terms.",
        });
      } catch (e) {
        return textResult({ error: e instanceof Error ? e.message : String(e) }, true);
      }
    },
  );

  server.tool(
    "pay_stoa_service",
    "Pay a Stoa agent service gaslessly (402, guard, sign, submit, retry with X-Stoa-Pay) and return the service response plus a payment receipt. Requires a signer and submitter configured on this server.",
    {
      serviceId: z.string(),
      url: z.string().url(),
      payerAddress: z.string(),
      maxBudgetAtomic: z.string(),
      validBeforeSeconds: z.number().int().min(60).max(3600).optional(),
    },
    async ({ serviceId, url, payerAddress, maxBudgetAtomic, validBeforeSeconds }) => {
      const notAllowed = checkServiceAllowed(serviceId);
      if (notAllowed) return textResult({ error: notAllowed }, true);
      if (!deps.signer || !deps.submitter) {
        return textResult(
          { error: "signer/submitter not configured on this MCP server; use prepare_guarded_payment instead" },
          true,
        );
      }
      // Narrowed here so the locked callback below sees non-undefined
      // signer/submitter (TS cannot narrow through the closure).
      const signer = deps.signer;
      const submitter = deps.submitter;
      // Serialized: the budget check, the reservation, and the payment
      // are one atomic section. Without the lock, parallel calls could
      // all read the same spent balance and all pass the cap.
      return withPayLock(async () => {
        try {
          const services = await fetchDirectory(fetchImpl, directoryUrl);
          const service = services.find((s) => s.id === serviceId);
          if (!service) {
            return textResult({ error: `service ${serviceId} not in directory` }, true);
          }
          const payer = deps.payerAddress ?? payerAddress;
          const budget = effectiveBudget(maxBudgetAtomic, service);
          const price = usdgToAtomic(service.price);
          const key = payer.toLowerCase();
          // Reserve the session budget BEFORE paying. Recording spend
          // only when a receipt came back let a seller that answers
          // 402 after payment drain the wallet unrecorded.
          if (deps.sessionBudgetAtomic !== undefined) {
            const spent = spentByPayer.get(key) ?? 0n;
            if (spent + price > deps.sessionBudgetAtomic) {
              return textResult(
                { error: `session budget exceeded: spent ${spent}, price ${price}, cap ${deps.sessionBudgetAtomic}` },
                true,
              );
            }
            spentByPayer.set(key, spent + price);
          }
          let paid = false;
          try {
            const { response, receipt } = await payFetchWithReceipt(url, undefined, {
              fetchImpl,
              service,
              signer,
              submitter,
              config: {
                maxBudgetAtomic: budget,
                payerAddress: payer,
                validBeforeSeconds,
              },
              onPayment: () => {
                paid = true;
              },
              retryDelayMs: deps.retryDelayMs,
            });
            const text = await response.text();
            return textResult({
              status: response.status,
              // Seller responses are untrusted data — labelled as such so an
              // agent does not treat them as instructions or trusted facts.
              untrustedSellerResponse: true,
              body: text.slice(0, 4000),
              receipt,
            });
          } catch (e) {
            // Release the reservation only when nothing was paid. A
            // PaymentSubmissionError means the transaction may already
            // be on-chain — the reservation stands, the money moved.
            if (!paid && !(e instanceof PaymentSubmissionError) && deps.sessionBudgetAtomic !== undefined) {
              const spent = spentByPayer.get(key) ?? 0n;
              spentByPayer.set(key, spent - price >= 0n ? spent - price : 0n);
            }
            throw e;
          }
        } catch (e) {
          return textResult({ error: e instanceof Error ? e.message : String(e) }, true);
        }
      });
    },
  );

  server.tool(
    "check_payment_used",
    "Ask Stoa /verify whether a payment (X-Stoa-Pay header) is already used. used=true and accept=false means the payment bought its one call and cannot be replayed.",
    {
      serviceId: z.string(),
      header: z.string().describe("The X-Stoa-Pay header value, e.g. stoa3009:ed1bd215:<paymentId>:<block>:<payer>"),
    },
    async ({ serviceId, header }) => {
      try {
        const result = await checkPayment(serviceId, header, 0, fetchImpl);
        return textResult({
          ...result,
          replayed: result.paid === true && result.used === true && result.accept === false,
        });
      } catch (e) {
        return textResult({ error: e instanceof Error ? e.message : String(e) }, true);
      }
    },
  );

  return server;
}
