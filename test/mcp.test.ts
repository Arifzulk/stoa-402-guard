import { describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer, STOA_SERVICES_URL } from "../src/mcp.js";
import { STOA_NETWORK, USDG_ADDRESS } from "../src/guard.js";
import type { FetchLike } from "../src/payFetch.js";

const NONCE = "0x3a11f0a7ab274de14fe635bb9fb23808e284cc4875d577b004c0ad4304d76ae0";
const SERVICE_WALLET = "0x198c5C93259BEacd55862B8bEA0474a78441f995";
const PAYER = "0x1111111111111111111111111111111111111111";
const URL = "https://stoadex.com/api/v1/services/example/brief?token=0x13E6993417616De724F2b337D65063f229e96718";

const service = {
  id: "ed1bd215",
  wallet: SERVICE_WALLET,
  price: "0.01",
  endpoint: "https://stoadex.com/api/v1/services/example/brief",
  active: true,
};

function fourOhTwoBody(payTo = SERVICE_WALLET) {
  return {
    x402Version: 1,
    error: "payment required",
    accepts: [
      {
        x402Version: 1,
        scheme: "exact",
        network: STOA_NETWORK,
        asset: USDG_ADDRESS,
        payTo,
        maxAmountRequired: "10000",
        resource: service.endpoint,
        maxTimeoutSeconds: 3600,
        extra: { name: "Global Dollar", version: "1" },
        nonce: NONCE,
        sign: {
          domain: { name: "Global Dollar", version: "1", chainId: 4663, verifyingContract: USDG_ADDRESS },
          primaryType: "TransferWithAuthorization",
          message: {
            from: "<payer>",
            to: payTo,
            value: "10000",
            validAfter: "0",
            validBefore: "<unix time, at most 1 hour ahead>",
            nonce: NONCE,
          },
        },
        header: { "X-Stoa-Pay": "stoa3009:ed1bd215:e005c124379f3234:126729623:<payer address>" },
      },
    ],
    price: "0.01 USDG",
    buy: "https://stoadex.com/api/v1/services/ed1bd215/call",
    header: "X-Stoa-Pay",
  };
}

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

async function connect(deps: Parameters<typeof createMcpServer>[0]) {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const server = createMcpServer(deps);
  await server.connect(serverTransport);
  const client = new Client({ name: "402-guard-test", version: "0.1.0" }, { capabilities: {} });
  await client.connect(clientTransport);
  return client;
}

function textOf(result: unknown): string {
  const r = result as { content: { type: string; text: string }[] };
  return r.content.map((c) => c.text).join("\n");
}

describe("MCP server", () => {
  it("lists the four tools", async () => {
    const client = await connect({});
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name).sort();
    expect(names).toEqual([
      "check_payment_used",
      "list_stoa_services",
      "pay_stoa_service",
      "prepare_guarded_payment",
    ]);
    await client.close();
  });

  it("list_stoa_services returns the directory", async () => {
    const fetchImpl: FetchLike = vi.fn(async (url) => {
      if (url === STOA_SERVICES_URL) return jsonResponse({ services: [service] }, 200);
      throw new Error(`unexpected fetch ${url}`);
    });
    const client = await connect({ fetchImpl });
    const result = await client.callTool({ name: "list_stoa_services", arguments: {} });
    const body = JSON.parse(textOf(result)) as { services: { id: string }[] };
    expect(body.services[0]?.id).toBe("ed1bd215");
    await client.close();
  });

  it("prepare_guarded_payment returns a safe authorization and signs nothing", async () => {
    const signer = vi.fn();
    const fetchImpl: FetchLike = vi.fn(async (url) => {
      if (url === STOA_SERVICES_URL) return jsonResponse({ services: [service] }, 200);
      return jsonResponse(fourOhTwoBody(), 402);
    });
    const client = await connect({ fetchImpl, signer: signer as never });
    const result = await client.callTool({
      name: "prepare_guarded_payment",
      arguments: { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "10000" },
    });
    const body = JSON.parse(textOf(result)) as { guardOk: boolean; authorization: { to: string; value: string } | null };
    expect(body.guardOk).toBe(true);
    expect(body.authorization?.to).toBe(SERVICE_WALLET);
    expect(body.authorization?.value).toBe("10000");
    expect(signer).not.toHaveBeenCalled();
    await client.close();
  });

  it("prepare_guarded_payment refuses an attacker payTo", async () => {
    const fetchImpl: FetchLike = vi.fn(async (url) => {
      if (url === STOA_SERVICES_URL) return jsonResponse({ services: [service] }, 200);
      return jsonResponse(
        fourOhTwoBody("0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEadbeEF"),
        402,
      );
    });
    const client = await connect({ fetchImpl });
    const result = await client.callTool({
      name: "prepare_guarded_payment",
      arguments: { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "10000" },
    });
    const body = JSON.parse(textOf(result)) as { guardOk: boolean; authorization: unknown };
    expect(body.guardOk).toBe(false);
    expect(body.authorization).toBeNull();
    await client.close();
  });

  it("pay_stoa_service pays end to end and returns a receipt", async () => {
    const calls: string[] = [];
    const fetchImpl: FetchLike = vi.fn(async (url) => {
      calls.push(url);
      if (url === STOA_SERVICES_URL) return jsonResponse({ services: [service] }, 200);
      if (calls.filter((u) => u === URL).length === 1) return jsonResponse(fourOhTwoBody(), 402);
      return jsonResponse({ brief: "token brief here" }, 200);
    });
    const signer = vi.fn(async () => ({ v: 27, r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32) }));
    const submitter = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32), blockNumber: 126729623 }));
    const client = await connect({ fetchImpl, signer: signer as never, submitter: submitter as never });
    const result = await client.callTool({
      name: "pay_stoa_service",
      arguments: { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "10000" },
    });
    const body = JSON.parse(textOf(result)) as {
      status: number;
      receipt: { txHash: string; serviceId: string } | null;
    };
    expect(body.status).toBe(200);
    expect(body.receipt?.txHash).toBe("0x" + "ab".repeat(32));
    expect(body.receipt?.serviceId).toBe("ed1bd215");
    await client.close();
  });

  it("pay_stoa_service errors when no signer is configured", async () => {
    const client = await connect({});
    const result = await client.callTool({
      name: "pay_stoa_service",
      arguments: { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "10000" },
    });
    expect((result as { isError?: boolean }).isError).toBe(true);
    expect(textOf(result)).toContain("signer/submitter not configured");
    await client.close();
  });

  it("caps the session budget: a second payment in the same process is refused", async () => {
    const fetchImpl: FetchLike = vi.fn(async (url) => {
      if (url === STOA_SERVICES_URL) return jsonResponse({ services: [service] }, 200);
      // Count only calls to the service URL: first call 402, retry 200.
      const n = (fetchImpl as unknown as { mock: { calls: unknown[][] } }).mock.calls.filter(
        (c) => c[0] === URL,
      ).length;
      return n === 1 ? jsonResponse(fourOhTwoBody(), 402) : jsonResponse({ brief: "ok" }, 200);
    });
    const signer = vi.fn(async () => ({ v: 27, r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32) }));
    const submitter = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32), blockNumber: 126729623 }));
    const client = await connect({
      fetchImpl,
      signer: signer as never,
      submitter: submitter as never,
      sessionBudgetAtomic: 10_000n, // exactly one 0.01 USDG call
    });
    const args = { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "999999999" };
    const first = await client.callTool({ name: "pay_stoa_service", arguments: args });
    expect(JSON.parse(textOf(first)).status).toBe(200);
    const second = await client.callTool({ name: "pay_stoa_service", arguments: args });
    expect((second as { isError?: boolean }).isError).toBe(true);
    expect(textOf(second)).toContain("session budget exceeded");
    expect(submitter).toHaveBeenCalledTimes(1);
    await client.close();
  });

  it("ignores the agent's payerAddress when the server has its own wallet", async () => {
    const fetchImpl: FetchLike = vi.fn(async (url) => {
      if (url === STOA_SERVICES_URL) return jsonResponse({ services: [service] }, 200);
      const n = (fetchImpl as unknown as { mock: { calls: unknown[][] } }).mock.calls.filter(
        (c) => c[0] === URL,
      ).length;
      return n === 1 ? jsonResponse(fourOhTwoBody(), 402) : jsonResponse({ brief: "ok" }, 200);
    });
    const signer = vi.fn(async (auth: { from: string }) => {
      expect(auth.from).toBe("0x2222222222222222222222222222222222222222");
      return { v: 27, r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32) };
    });
    const submitter = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32), blockNumber: 126729623 }));
    const client = await connect({
      fetchImpl,
      signer: signer as never,
      submitter: submitter as never,
      payerAddress: "0x2222222222222222222222222222222222222222",
    });
    const result = await client.callTool({
      name: "pay_stoa_service",
      // Agent tries to redirect the payment to its own payer.
      arguments: { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "10000" },
    });
    expect(JSON.parse(textOf(result)).status).toBe(200);
    await client.close();
  });

  it("refuses a service outside the allowlist", async () => {
    const client = await connect({ allowedServiceIds: ["other-service"] });
    const result = await client.callTool({
      name: "pay_stoa_service",
      arguments: { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "10000" },
    });
    expect((result as { isError?: boolean }).isError).toBe(true);
    expect(textOf(result)).toContain("allowlist");
    await client.close();
  });

  it("check_payment_used reports a replayed payment", async () => {
    const fetchImpl: FetchLike = vi.fn(async (url) => {
      expect(url).toContain("/verify?");
      return jsonResponse({ paid: true, used: true, accept: false }, 200);
    });
    const client = await connect({ fetchImpl });
    const result = await client.callTool({
      name: "check_payment_used",
      arguments: {
        serviceId: "ed1bd215",
        header: `stoa3009:ed1bd215:e005c124379f3234:126729623:${PAYER}`,
      },
    });
    const body = JSON.parse(textOf(result)) as { replayed: boolean; used: boolean; accept: boolean };
    expect(body.replayed).toBe(true);
    expect(body.used).toBe(true);
    expect(body.accept).toBe(false);
    await client.close();
  });
});

describe("MCP server — Claude round 2 regressions", () => {
  function headerBasedFetch(always402 = false): FetchLike {
    return vi.fn(async (url, init) => {
      if (url === STOA_SERVICES_URL) return jsonResponse({ services: [service] }, 200);
      const headers = init?.headers as Headers | undefined;
      const paid = headers instanceof Headers && headers.has("X-Stoa-Pay");
      if (paid && !always402) return jsonResponse({ brief: "ok" }, 200);
      return jsonResponse(fourOhTwoBody(), 402);
    }) as FetchLike;
  }
  const sig = { v: 27, r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32) };

  it("parallel calls cannot both pass a one-payment cap", async () => {
    const fetchImpl = headerBasedFetch();
    const submitter = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32), blockNumber: 126729623 }));
    const client = await connect({
      fetchImpl,
      signer: vi.fn(async () => sig) as never,
      submitter: submitter as never,
      sessionBudgetAtomic: 10_000n,
      retryDelayMs: 0,
    });
    const args = { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "999999999" };
    const [a, b] = await Promise.all([
      client.callTool({ name: "pay_stoa_service", arguments: args }),
      client.callTool({ name: "pay_stoa_service", arguments: args }),
    ]);
    const ok = [a, b].filter((r) => !(r as { isError?: boolean }).isError);
    const refused = [a, b].filter((r) => (r as { isError?: boolean }).isError);
    expect(ok).toHaveLength(1);
    expect(refused).toHaveLength(1);
    expect(textOf(refused[0])).toContain("session budget exceeded");
    expect(submitter).toHaveBeenCalledTimes(1);
    await client.close();
  });

  it("records spend even when the seller answers 402 after payment", async () => {
    const fetchImpl = headerBasedFetch(true); // retry also answers 402
    const submitter = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32), blockNumber: 126729623 }));
    const client = await connect({
      fetchImpl,
      signer: vi.fn(async () => sig) as never,
      submitter: submitter as never,
      sessionBudgetAtomic: 10_000n,
      retryDelayMs: 0,
    });
    const args = { serviceId: "ed1bd215", url: URL, payerAddress: PAYER, maxBudgetAtomic: "999999999" };
    const first = await client.callTool({ name: "pay_stoa_service", arguments: args });
    expect((first as { isError?: boolean }).isError).toBe(true);
    expect(textOf(first)).toContain("0x" + "ab".repeat(32));
    const second = await client.callTool({ name: "pay_stoa_service", arguments: args });
    expect((second as { isError?: boolean }).isError).toBe(true);
    expect(textOf(second)).toContain("session budget exceeded");
    expect(submitter).toHaveBeenCalledTimes(1);
    await client.close();
  });

  it("prepare_guarded_payment never fetches a non-endpoint URL", async () => {
    const fetchImpl = vi.fn(async (url: string) => {
      if (url === STOA_SERVICES_URL) return jsonResponse({ services: [service] }, 200);
      throw new Error("fetch must not reach a seller URL");
    }) as FetchLike;
    const client = await connect({ fetchImpl });
    const result = await client.callTool({
      name: "prepare_guarded_payment",
      arguments: { serviceId: "ed1bd215", url: "http://169.254.169.254/latest/meta-data/", payerAddress: PAYER, maxBudgetAtomic: "10000" },
    });
    expect((result as { isError?: boolean }).isError).toBe(true);
    expect(textOf(result)).toMatch(/https|private\/loopback|endpoint/);
    // Only the directory was fetched; the SSRF URL never was.
    expect((fetchImpl as unknown as { mock: { calls: unknown[][] } }).mock.calls).toHaveLength(1);
    await client.close();
  });
});
