import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  checkPayment,
  loadReceipt,
  proveReplay,
  proveReplayAtService,
  saveReceipt,
  type StoredReceipt,
} from "../src/receipt.js";
import type { PaymentReceipt } from "../src/payFetch.js";
import { STOA_NETWORK, USDG_ADDRESS } from "../src/guard.js";

const receipt: PaymentReceipt = {
  serviceId: "ed1bd215",
  paymentId: "e005c124379f3234",
  block: 126729623,
  payer: "0x1111111111111111111111111111111111111111",
  payTo: "0x198c5C93259BEacd55862B8bEA0474a78441f995",
  amountAtomic: "10000",
  txHash: "0x" + "ab".repeat(32),
  header: "stoa3009:ed1bd215:e005c124379f3234:126729623:0x1111111111111111111111111111111111111111",
  terms: {
    network: STOA_NETWORK,
    asset: USDG_ADDRESS,
    payTo: "0x198c5C93259BEacd55862B8bEA0474a78441f995",
    maxAmountRequired: "10000",
    nonce: "0x3a11f0a7ab274de14fe635bb9fb23808e284cc4875d577b004c0ad4304d76ae0",
  },
};

function mockFetch(results: unknown[]) {
  const calls: string[] = [];
  const fetchImpl = vi.fn(async (url: string) => {
    calls.push(url);
    const body = results[Math.min(calls.length - 1, results.length - 1)];
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  });
  return { fetchImpl, calls };
}

describe("checkPayment", () => {
  it("parses an unpaid answer", async () => {
    const { fetchImpl, calls } = mockFetch([{ paid: false, why: "not paid yet" }]);
    const result = await checkPayment(receipt.serviceId, receipt.header, 0, fetchImpl);
    expect(result).toEqual({ paid: false, why: "not paid yet" });
    expect(calls[0]).toContain("service=ed1bd215");
    expect(calls[0]).toContain("consume=0");
    expect(calls[0]).toContain(encodeURIComponent(receipt.header).slice(0, 20));
  });

  it("throws on a Stoa verify error", async () => {
    const { fetchImpl } = mockFetch([{ error: "pay: not a Stoa Pay link with a request id" }]);
    await expect(checkPayment(receipt.serviceId, "bogus", 0, fetchImpl)).rejects.toThrow(
      "Stoa verify error",
    );
  });
});

describe("proveReplay", () => {
  it("proves replay with one read-only check when already used", async () => {
    const { fetchImpl, calls } = mockFetch([{ paid: true, used: true, accept: false }]);
    const proof = await proveReplay(receipt, fetchImpl);
    expect(proof.replayed).toBe(true);
    expect(proof.checks).toHaveLength(1);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toContain("consume=0");
    expect(proof.summary).toContain("already used");
  });

  it("does NOT consume by default for an unconsumed payment", async () => {
    const { fetchImpl, calls } = mockFetch([{ paid: true, accept: true }]);
    const proof = await proveReplay(receipt, fetchImpl);
    expect(proof.replayed).toBe(false);
    expect(calls).toHaveLength(1);
    expect(calls[0]).not.toContain("consume=1");
    expect(proof.summary).toContain("allowConsume");
  });

  it("consumes once then proves replay only with an explicit opt-in", async () => {
    const { fetchImpl, calls } = mockFetch([
      { paid: true, accept: true },
      { paid: true, accept: true },
      { paid: true, used: true, accept: false },
    ]);
    const proof = await proveReplay(receipt, fetchImpl, { allowConsume: true });
    expect(proof.replayed).toBe(true);
    expect(proof.checks).toHaveLength(3);
    expect(calls[1]).toContain("consume=1");
    expect(calls[2]).toContain("consume=0");
  });

  it("refuses to prove replay for an unpaid payment", async () => {
    const { fetchImpl } = mockFetch([{ paid: false, why: "not paid yet" }]);
    await expect(proveReplay(receipt, fetchImpl)).rejects.toThrow("not paid");
  });

  it("refuses {paid:false, used:true} as a replay proof", async () => {
    const { fetchImpl } = mockFetch([{ paid: false, used: true, accept: false }]);
    await expect(proveReplay(receipt, fetchImpl)).rejects.toThrow("not paid");
  });

  it("refuses a header naming a different service or payment", async () => {
    const { fetchImpl } = mockFetch([{ paid: true, used: true, accept: false }]);
    const spoofed = { ...receipt, header: receipt.header.replace("ed1bd215", "other999") };
    await expect(proveReplay(spoofed, fetchImpl)).rejects.toThrow("header names");
  });
});

describe("save/load receipt", () => {
  it("round-trips a receipt through JSON", async () => {
    const dir = await mkdtemp(join(tmpdir(), "402-guard-receipt-"));
    const stored: StoredReceipt = {
      version: 1,
      savedAt: new Date(1_796_083_200_000).toISOString(),
      receipt,
      replayProof: {
        replayed: true,
        checks: [{ paid: true, used: true, accept: false }],
        summary: "payment already used, second use refused",
      },
      resultSummary: "200, brief returned",
    };
    const path = await saveReceipt(dir, stored);
    expect(path).toBe(join(dir, "e005c124379f3234.json"));
    const raw = await readFile(path, "utf8");
    expect(raw).toContain("e005c124379f3234");
    const loaded = await loadReceipt(dir, "e005c124379f3234");
    expect(loaded.receipt.txHash).toBe(receipt.txHash);
    expect(loaded.replayProof?.replayed).toBe(true);
  });

  it("refuses a paymentId that could escape the receipts directory", async () => {
    const dir = await mkdtemp(join(tmpdir(), "402-guard-receipt-"));
    const bad = { ...receipt, paymentId: "../escape" };
    await expect(
      saveReceipt(dir, { version: 1, savedAt: "x", receipt: bad }),
    ).rejects.toThrow("refusing to save");
    await expect(loadReceipt(dir, "../escape")).rejects.toThrow("refusing to load");
  });

  it("refuses to overwrite a receipt with a different txHash", async () => {
    const dir = await mkdtemp(join(tmpdir(), "402-guard-receipt-"));
    await saveReceipt(dir, { version: 1, savedAt: "x", receipt });
    const other = { ...receipt, txHash: "0x" + "cd".repeat(32) };
    await expect(
      saveReceipt(dir, { version: 1, savedAt: "x", receipt: other }),
    ).rejects.toThrow("refusing to overwrite");
    // Same txHash is an update (e.g. adding the replay proof).
    const updated = await saveReceipt(dir, {
      version: 1,
      savedAt: "x",
      receipt,
      replayProof: { replayed: true, checks: [], summary: "ok" },
    });
    expect(updated).toContain("e005c124379f3234.json");
  });

  it("rejects a receipt file with an unsupported version", async () => {
    const dir = await mkdtemp(join(tmpdir(), "402-guard-receipt-"));
    await saveReceipt(dir, { version: 1, savedAt: "x", receipt });
    const { writeFile } = await import("node:fs/promises");
    await writeFile(
      join(dir, "e005c124379f3234.json"),
      JSON.stringify({ version: 99, savedAt: "x", receipt }),
    );
    await expect(loadReceipt(dir, "e005c124379f3234")).rejects.toThrow("unsupported version");
  });
});

describe("proveReplayAtService", () => {
  it("proves replay when the service refuses the reused header", async () => {
    const fetchImpl = (async () => new Response(JSON.stringify({ error: "payment required" }), { status: 402 })) as typeof fetch;
    const proof = await proveReplayAtService(receipt, "https://stoadex.com/api/v1/services/example/brief", fetchImpl);
    expect(proof.replayed).toBe(true);
    expect(proof.status).toBe(402);
  });

  it("does not claim replay when the service serves the reused header again", async () => {
    const fetchImpl = (async () => new Response(JSON.stringify({ ok: true }), { status: 200 })) as typeof fetch;
    const proof = await proveReplayAtService(receipt, "https://stoadex.com/api/v1/services/example/brief", fetchImpl);
    expect(proof.replayed).toBe(false);
    expect(proof.status).toBe(200);
  });
});
