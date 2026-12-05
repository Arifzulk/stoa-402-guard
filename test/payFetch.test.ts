import { describe, expect, it, vi } from "vitest";
import {
  GuardRefusedError,
  PaymentNotAcceptedError,
  PaymentSubmissionError,
  assertSafeUrl,
  payFetch,
  payFetchWithReceipt,
  type FetchLike,
} from "../src/payFetch.js";
import { STOA_NETWORK, USDG_ADDRESS } from "../src/guard.js";

const NOW = 1_796_083_200;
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

// The live 402 shape from Stoa, with a fixed nonce for determinism.
function fourOhTwoBody(overrides: Record<string, unknown> = {}) {
  return {
    x402Version: 1,
    error: "payment required",
    accepts: [
      {
        x402Version: 1,
        scheme: "exact",
        network: STOA_NETWORK,
        asset: USDG_ADDRESS,
        payTo: SERVICE_WALLET,
        maxAmountRequired: "10000",
        resource: service.endpoint,
        maxTimeoutSeconds: 3600,
        extra: { name: "Global Dollar", version: "1" },
        nonce: NONCE,
        sign: {
          domain: {
            name: "Global Dollar",
            version: "1",
            chainId: 4663,
            verifyingContract: USDG_ADDRESS,
          },
          primaryType: "TransferWithAuthorization",
          message: {
            from: "<payer>",
            to: SERVICE_WALLET,
            value: "10000",
            validAfter: "0",
            validBefore: "<unix time, at most 1 hour ahead>",
            nonce: NONCE,
          },
        },
        submit: "Submit USDG.transferWithAuthorization(...) on Robinhood Chain",
        header: {
          "X-Stoa-Pay": "stoa3009:ed1bd215:e005c124379f3234:126729623:<payer address>",
        },
        ...overrides,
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

function makeDeps(fetchImpl: FetchLike) {
  const signed: import("../src/guard.js").TransferAuthorization[] = [];
  const signer = vi.fn(async (auth: import("../src/guard.js").TransferAuthorization) => {
    signed.push(auth);
    return { v: 27, r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32) };
  });
  const submitter = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32), blockNumber: 126729623 }));
  return {
    signer,
    submitter,
    signed,
    deps: {
      fetchImpl,
      service,
      signer,
      submitter,
      config: { maxBudgetAtomic: 10_000n, payerAddress: PAYER },
      nowUnixSeconds: NOW,
      retryDelayMs: 0,
    },
  };
}

describe("payFetch — passthrough", () => {
  it("returns a non-402 response untouched and signs nothing", async () => {
    const fetchImpl: FetchLike = vi.fn(async () => jsonResponse({ ok: true }, 200));
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    const res = await payFetch(URL, undefined, deps);
    expect(res.status).toBe(200);
    expect(signer).not.toHaveBeenCalled();
    expect(submitter).not.toHaveBeenCalled();
  });
});

describe("payFetch — happy path", () => {
  it("pays once and retries with the X-Stoa-Pay header", async () => {
    const calls: { url: string; headers: Record<string, string> }[] = [];
    const fetchImpl: FetchLike = vi.fn(async (url, init) => {
      calls.push({ url, headers: (init?.headers ?? {}) as Record<string, string> });
      if (calls.length === 1) return jsonResponse(fourOhTwoBody(), 402);
      return jsonResponse({ brief: "token brief here" }, 200);
    });
    const { signer, submitter, signed, deps } = makeDeps(fetchImpl);
    const { response, receipt } = await payFetchWithReceipt(URL, undefined, deps);

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ brief: "token brief here" });
    expect(signer).toHaveBeenCalledTimes(1);
    expect(submitter).toHaveBeenCalledTimes(1);
    // The signed authorization uses the guard-approved values
    // (canonical spelling: lowercase addresses).
    const auth = signed[0]!;
    expect(auth.to).toBe(SERVICE_WALLET.toLowerCase());
    expect(auth.value).toBe("10000");
    expect(auth.nonce).toBe(NONCE);
    expect(Number(auth.validBefore) - NOW).toBeLessThanOrEqual(3600);
    // The retry carries the proof-of-payment header, payer filled in.
    const retryHeaders = calls[1].headers;
    const sentHeader =
      retryHeaders instanceof Headers ? retryHeaders.get("X-Stoa-Pay") : retryHeaders["X-Stoa-Pay"];
    expect(sentHeader).toBe(
      `stoa3009:ed1bd215:e005c124379f3234:126729623:${PAYER}`,
    );
    expect(receipt).toMatchObject({
      serviceId: "ed1bd215",
      paymentId: "e005c124379f3234",
      block: 126729623,
      payer: PAYER,
      payTo: SERVICE_WALLET,
      amountAtomic: "10000",
      txHash: "0x" + "ab".repeat(32),
    });
  });
});

describe("payFetch — guard refusal", () => {
  it("refuses a weaponised 402 and never signs or submits", async () => {
    const attacker = "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEadbeEF";
    const fetchImpl: FetchLike = vi.fn(async () =>
      jsonResponse(
        fourOhTwoBody({ payTo: attacker, maxAmountRequired: "1000000" }),
        402,
      ),
    );
    // The retry must never happen, so the mock only ever returns 402.
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    await expect(payFetch(URL, undefined, deps)).rejects.toBeInstanceOf(GuardRefusedError);
    expect(signer).not.toHaveBeenCalled();
    expect(submitter).not.toHaveBeenCalled();
    try {
      await payFetch(URL, undefined, deps);
    } catch (e) {
      expect(e).toBeInstanceOf(GuardRefusedError);
      const codes = (e as GuardRefusedError).reasons.map((r) => r.code);
      expect(codes).toContain("payto-mismatch");
      expect(codes).toContain("amount-over-budget");
    }
  });

  it("accepts a different valid nonce (fresh payment, same guard rules)", async () => {
    // payFetch copies terms.nonce into the authorization, so a fresh
    // nonce still passes; the nonce-mismatch case lives in guard.test.ts.
    const fetchImpl: FetchLike = vi.fn(async () => {
      const n = (fetchImpl as unknown as { mock: { calls: unknown[] } }).mock.calls.length;
      return n === 1
        ? jsonResponse(
            fourOhTwoBody({
              nonce: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            }),
            402,
          )
        : jsonResponse({ brief: "token brief here" }, 200);
    });
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    const res = await payFetch(URL, undefined, deps);
    expect(res.status).toBe(200);
    expect(signer).toHaveBeenCalledTimes(1);
    expect(submitter).toHaveBeenCalledTimes(1);
  });
});

describe("payFetch — failures", () => {
  it("throws when the retry is still 402 and does not loop", async () => {
    const fetchImpl: FetchLike = vi.fn(async () => jsonResponse(fourOhTwoBody(), 402));
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    const receipts: import("../src/payFetch.js").PaymentReceipt[] = [];
    const depsWithCallback = {
      ...deps,
      onPayment: (r: import("../src/payFetch.js").PaymentReceipt) => receipts.push(r),
    };
    let caught: unknown;
    try {
      await payFetch(URL, undefined, depsWithCallback);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(PaymentNotAcceptedError);
    // The error carries the txHash, and onPayment already handed the
    // caller the receipt — money spent is never lost to a 402.
    expect((caught as PaymentNotAcceptedError).txHash).toBe("0x" + "ab".repeat(32));
    expect(receipts).toHaveLength(1);
    expect(receipts[0]!.txHash).toBe("0x" + "ab".repeat(32));
    expect(signer).toHaveBeenCalledTimes(1);
    expect(submitter).toHaveBeenCalledTimes(1);
    // first + 3 polling retries with the SAME header, never a re-pay
    expect(fetchImpl).toHaveBeenCalledTimes(4);
  });

  it("propagates a submitter failure without retrying", async () => {
    const fetchImpl: FetchLike = vi.fn(async (url, init) => {
      const count = (fetchImpl as unknown as { mock: { calls: unknown[] } }).mock.calls.length;
      return count === 1
        ? jsonResponse(fourOhTwoBody(), 402)
        : jsonResponse({ brief: "x" }, 200);
    });
    const { signer, deps } = makeDeps(fetchImpl);
    deps.submitter = vi.fn(async () => {
      throw new Error("relayer out of gas funds");
    });
    await expect(payFetch(URL, undefined, deps)).rejects.toThrow("relayer out of gas funds");
    expect(signer).toHaveBeenCalledTimes(1);
    expect(fetchImpl).toHaveBeenCalledTimes(1); // no retry after a failed submit
  });

  it("throws when the 402 carries no payment terms", async () => {
    const fetchImpl: FetchLike = vi.fn(async () => jsonResponse({ error: "payment required" }, 402));
    const { deps } = makeDeps(fetchImpl);
    await expect(payFetch(URL, undefined, deps)).rejects.toThrow("no x402 payment terms");
  });
});

describe("payFetch — hardening regressions", () => {
  it("refuses a seller URL that is not the directory endpoint", async () => {
    const fetchImpl: FetchLike = vi.fn(async () => jsonResponse(fourOhTwoBody(), 402));
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    await expect(
      payFetch("https://evil.example/services/example/brief?token=x", undefined, deps),
    ).rejects.toThrow("not the directory endpoint");
    expect(signer).not.toHaveBeenCalled();
    expect(submitter).not.toHaveBeenCalled();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("refuses a private/loopback URL outright", async () => {
    const fetchImpl: FetchLike = vi.fn(async () => jsonResponse({ ok: true }, 200));
    const { signer, deps } = makeDeps(fetchImpl);
    // Cloud metadata over https hits the private-host check.
    await expect(
      payFetch("https://169.254.169.254/latest/meta-data/", undefined, deps),
    ).rejects.toThrow("private/loopback");
    expect(signer).not.toHaveBeenCalled();
    // Plain http is refused too, by the https-only rule.
    await expect(
      payFetch("http://169.254.169.254/latest/meta-data/", undefined, deps),
    ).rejects.toThrow("must be https");
  });

  it("never follows a seller buy URL (no SSRF fallback)", async () => {
    // 402 with no accepts but a buy URL pointing at cloud metadata.
    const fetchImpl: FetchLike = vi.fn(async () =>
      jsonResponse({ error: "payment required", buy: "http://169.254.169.254/x" }, 402),
    );
    const { deps } = makeDeps(fetchImpl);
    await expect(payFetch(URL, undefined, deps)).rejects.toThrow("no x402 payment terms");
    expect(fetchImpl).toHaveBeenCalledTimes(1); // only the first fetch, never buy
  });

  it("validates the header template before signing", async () => {
    const spoofed = fourOhTwoBody({
      header: { "X-Stoa-Pay": "stoa3009:OTHER-SERVICE:e005c124379f3234:126729623:<payer address>" },
    });
    const fetchImpl: FetchLike = vi.fn(async () => jsonResponse(spoofed, 402));
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    await expect(payFetch(URL, undefined, deps)).rejects.toThrow("header template names service");
    expect(signer).not.toHaveBeenCalled();
    expect(submitter).not.toHaveBeenCalled();
  });

  it("keeps a Headers instance intact on the paid retry", async () => {
    const fetchImpl: FetchLike = vi.fn(async (url, init) => {
      const count = (fetchImpl as unknown as { mock: { calls: unknown[] } }).mock.calls.length;
      if (count === 1) return jsonResponse(fourOhTwoBody(), 402);
      const headers = init?.headers as Headers;
      return jsonResponse(
        { auth: headers.get("Authorization"), pay: headers.get("X-Stoa-Pay") },
        200,
      );
    });
    const { deps } = makeDeps(fetchImpl);
    const res = await payFetch(URL, { headers: new Headers({ Authorization: "Bearer x" }) }, deps);
    const body = (await res.json()) as { auth: string; pay: string };
    expect(body.auth).toBe("Bearer x");
    expect(body.pay).toBe(`stoa3009:ed1bd215:e005c124379f3234:126729623:${PAYER}`);
  });

  it("picks the accepts entry for this network, not accepts[0]", async () => {
    const body = fourOhTwoBody();
    const wrong = {
      ...body.accepts[0],
      network: "eip155:1",
      asset: "0x0000000000000000000000000000000000000000",
      maxAmountRequired: "999999",
      sign: {
        ...body.accepts[0].sign,
        domain: { ...body.accepts[0].sign.domain, chainId: 1, verifyingContract: "0x0000000000000000000000000000000000000000" },
      },
    };
    body.accepts = [wrong, body.accepts[0]];
    const fetchImpl: FetchLike = vi.fn(async () => {
      const count = (fetchImpl as unknown as { mock: { calls: unknown[] } }).mock.calls.length;
      return count === 1 ? jsonResponse(body, 402) : jsonResponse({ ok: true }, 200);
    });
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    await payFetch(URL, undefined, deps);
    const signed = signer.mock.calls[0][0];
    expect(signed.value).toBe("10000");
    expect(signed.nonce).toBe(NONCE);
    expect(submitter).toHaveBeenCalledTimes(1);
  });

  it("carries the txHash when confirmation fails after broadcast", async () => {
    const fetchImpl: FetchLike = vi.fn(async () => jsonResponse(fourOhTwoBody(), 402));
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    submitter.mockImplementation(async () => {
      throw new PaymentSubmissionError("confirmation failed", "0xdeadbeef");
    });
    const onPayment = vi.fn();
    await expect(payFetch(URL, undefined, { ...deps, onPayment })).rejects.toMatchObject({
      name: "PaymentSubmissionError",
      txHash: "0xdeadbeef",
    });
    expect(signer).toHaveBeenCalledTimes(1);
    expect(submitter).toHaveBeenCalledTimes(1);
    expect(onPayment).not.toHaveBeenCalled();
  });

  it("polls the paid call without paying again", async () => {
    let calls = 0;
    const fetchImpl: FetchLike = vi.fn(async () => {
      calls += 1;
      if (calls === 1) return jsonResponse(fourOhTwoBody(), 402);
      if (calls <= 3) return jsonResponse({ error: "not yet" }, 402);
      return jsonResponse({ ok: true }, 200);
    });
    const { signer, submitter, deps } = makeDeps(fetchImpl);
    const res = await payFetch(URL, undefined, deps);
    expect(res.status).toBe(200);
    expect(signer).toHaveBeenCalledTimes(1);
    expect(submitter).toHaveBeenCalledTimes(1);
    expect(fetchImpl).toHaveBeenCalledTimes(4);
  });
});

describe("assertSafeUrl", () => {
  it("blocks bracketed IPv6 private addresses", () => {
    expect(() => assertSafeUrl("https://[fc00::1]/x")).toThrow(/private\/loopback/);
    expect(() => assertSafeUrl("https://[fe80::1]/x")).toThrow(/private\/loopback/);
    expect(() => assertSafeUrl("https://[::ffff:127.0.0.1]/x")).toThrow(/private\/loopback/);
    expect(() => assertSafeUrl("https://[::]/x")).toThrow(/private\/loopback/);
    expect(() => assertSafeUrl("https://[::1]/x")).toThrow(/private\/loopback/);
  });

  it("blocks CGNAT addresses", () => {
    expect(() => assertSafeUrl("https://100.64.0.1/x")).toThrow(/private\/loopback/);
    expect(() => assertSafeUrl("https://100.127.255.255/x")).toThrow(/private\/loopback/);
    expect(assertSafeUrl("https://100.128.0.1/x").hostname).toBe("100.128.0.1");
  });

  it("does not block real domains that start with fc/fd", () => {
    expect(assertSafeUrl("https://fdic.gov/x").hostname).toBe("fdic.gov");
    expect(assertSafeUrl("https://fcbarcelona.com/x").hostname).toBe("fcbarcelona.com");
  });

  it("blocks http and localhost", () => {
    expect(() => assertSafeUrl("http://stoadex.com/x")).toThrow(/https/);
    expect(() => assertSafeUrl("https://localhost/x")).toThrow(/private\/loopback/);
    expect(() => assertSafeUrl("https://169.254.169.254/x")).toThrow(/private\/loopback/);
  });
});
