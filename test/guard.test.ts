import { describe, expect, it } from "vitest";
import {
  ROBINHOOD_CHAIN_ID,
  STOA_NETWORK,
  USDG_ADDRESS,
  usdgToAtomic,
  validatePayment,
  type DirectoryService,
  type Eip712Domain,
  type GuardInput,
  type TransferAuthorization,
  type GuardResult,
  type X402Terms,
} from "../src/guard.js";

// Fixed "now" so expiry tests are deterministic.
const NOW = 1_796_083_200; // 1 Dec 2026
const NONCE = "0xbe60b6ee31e299484279b9f27f6caaac706924c6be93371355ddaa8c2c9732ae";
const SERVICE_WALLET = "0x198c5C93259BEacd55862B8bEA0474a78441f995";
const ATTACKER_WALLET = "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEadbeEF";

const service: DirectoryService = {
  id: "ed1bd215",
  wallet: SERVICE_WALLET,
  price: "0.01",
  endpoint: "https://stoadex.com/api/v1/services/example/brief",
  active: true,
};

const terms: X402Terms = {
  network: STOA_NETWORK,
  asset: USDG_ADDRESS,
  payTo: SERVICE_WALLET,
  maxAmountRequired: "10000",
  nonce: NONCE,
  resource: service.endpoint,
  scheme: "exact",
  x402Version: 1,
};

const domain: Eip712Domain = {
  name: "Global Dollar",
  version: "1",
  chainId: ROBINHOOD_CHAIN_ID,
  verifyingContract: USDG_ADDRESS,
};

const authorization: TransferAuthorization = {
  from: "0x1111111111111111111111111111111111111111",
  to: SERVICE_WALLET,
  value: "10000",
  validAfter: "0",
  validBefore: String(NOW + 1800), // 30 minutes, inside the 1-hour limit
  nonce: NONCE,
};

function validInput(): GuardInput {
  return {
    service: { ...service },
    terms: { ...terms },
    domain: { ...domain },
    authorization: { ...authorization },
    nowUnixSeconds: NOW,
  };
}

const config = { maxBudgetAtomic: 10_000n };

function codes(result: GuardResult): string[] {
  return result.reasons.map((r) => r.code);
}

describe("402 Guard — happy path", () => {
  it("accepts genuine Stoa terms for the example service", () => {
    const result = validatePayment(validInput(), config);
    expect(result.ok).toBe(true);
    expect(result.reasons).toEqual([]);
  });

  it("accepts checksummed vs lowercase addresses (case-insensitive)", () => {
    const input = validInput();
    input.terms.payTo = SERVICE_WALLET.toLowerCase();
    input.authorization.to = SERVICE_WALLET.toLowerCase();
    expect(validatePayment(input, config).ok).toBe(true);
  });
});

describe("402 Guard — payTo / wallet", () => {
  it("rejects payTo pointing at an attacker wallet", () => {
    const input = validInput();
    input.terms.payTo = ATTACKER_WALLET;
    input.authorization.to = ATTACKER_WALLET;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("payto-mismatch");
  });

  it("rejects authorization to a different wallet than payTo", () => {
    const input = validInput();
    input.authorization.to = ATTACKER_WALLET;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("authorization-to-mismatch");
  });

  it("rejects an inactive directory listing", () => {
    const input = validInput();
    input.service.active = false;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("service-inactive");
  });
});

describe("402 Guard — chain / token / domain", () => {
  it("rejects a different network", () => {
    const input = validInput();
    input.terms.network = "eip155:1";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("network-mismatch");
  });

  it("rejects a fake asset token", () => {
    const input = validInput();
    // A lookalike "USDG" deployed by an attacker.
    input.terms.asset = "0x1111111111111111111111111111111111111111";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("asset-mismatch");
  });

  it("rejects an EIP-712 domain pointing at a different contract", () => {
    const input = validInput();
    input.domain.verifyingContract = "0x1111111111111111111111111111111111111111";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("domain-contract-mismatch");
  });

  it("rejects an EIP-712 domain on a different chain", () => {
    const input = validInput();
    input.domain.chainId = 1;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("domain-chain-mismatch");
  });
});

describe("402 Guard — amount", () => {
  it("rejects an amount above the per-call budget", () => {
    const input = validInput();
    input.terms.maxAmountRequired = "20000";
    input.authorization.value = "20000";
    const result = validatePayment(input, { maxBudgetAtomic: 10_000n });
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("amount-over-budget");
    expect(codes(result)).toContain("amount-over-directory-price");
  });

  it("rejects an authorization value that differs from the terms", () => {
    const input = validInput();
    input.authorization.value = "9999";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("amount-mismatch");
  });

  it("rejects a zero amount", () => {
    const input = validInput();
    input.terms.maxAmountRequired = "0";
    input.authorization.value = "0";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("amount-invalid");
  });
});

describe("402 Guard — time window", () => {
  it("rejects validAfter that is not zero", () => {
    const input = validInput();
    input.authorization.validAfter = String(NOW + 60);
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("valid-after-not-zero");
  });

  it("rejects validBefore more than 1 hour ahead", () => {
    const input = validInput();
    input.authorization.validBefore = String(NOW + 86_400); // 1 day
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("valid-before-too-long");
  });

  it("rejects an already-expired validBefore", () => {
    const input = validInput();
    input.authorization.validBefore = String(NOW - 10);
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("valid-before-expired");
  });
});

describe("402 Guard — nonce", () => {
  it("rejects an authorization nonce that differs from Stoa's nonce", () => {
    const input = validInput();
    input.authorization.nonce =
      "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("nonce-mismatch");
  });

  it("rejects a zero nonce", () => {
    const input = validInput();
    const zero = "0x" + "0".repeat(64);
    input.terms.nonce = zero;
    input.authorization.nonce = zero;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("nonce-invalid");
  });
});

describe("402 Guard — resource / scheme", () => {
  it("rejects terms for a different endpoint than the directory lists", () => {
    const input = validInput();
    input.terms.resource = "https://evil.example/steal";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("resource-mismatch");
  });

  it("rejects a non-exact x402 scheme", () => {
    const input = validInput();
    input.terms.scheme = "up-to";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("scheme-mismatch");
  });
});

describe("402 Guard — malicious seller, combined", () => {
  it("rejects a fully weaponised 402 with several reasons at once", () => {
    const input = validInput();
    // Attacker swaps the wallet, the token, inflates the price 100x,
    // and stretches validity to a day — a classic blind-signing trap.
    input.terms.payTo = ATTACKER_WALLET;
    input.terms.asset = "0x1111111111111111111111111111111111111111";
    input.terms.maxAmountRequired = "1000000";
    input.authorization.to = ATTACKER_WALLET;
    input.authorization.value = "1000000";
    input.authorization.validBefore = String(NOW + 86_400);
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    const found = codes(result);
    expect(found).toContain("payto-mismatch");
    expect(found).toContain("asset-mismatch");
    expect(found).toContain("amount-over-budget");
    expect(found).toContain("valid-before-too-long");
    expect(found.length).toBeGreaterThanOrEqual(4);
  });
});

describe("402 Guard — hardening regressions", () => {
  it("rejects a listing with active missing (not explicitly true)", () => {
    const input = validInput();
    delete (input.service as Partial<DirectoryService>).active;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("service-inactive");
  });

  it("rejects terms with a missing resource (no longer fail-open)", () => {
    const input = validInput();
    delete input.terms.resource;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("resource-mismatch");
  });

  it("rejects a hex chainId and an array chainId", () => {
    const hex = validInput();
    hex.domain.chainId = "0x1237";
    expect(validatePayment(hex, config).ok).toBe(false);
    expect(codes(validatePayment(hex, config))).toContain("domain-chain-mismatch");
    const arr = validInput();
    (arr.domain as unknown as { chainId: unknown }).chainId = [4663];
    expect(validatePayment(arr, config).ok).toBe(false);
  });

  it("rejects a domain name/version mismatch", () => {
    const name = validInput();
    name.domain.name = "USDG";
    expect(codes(validatePayment(name, config))).toContain("domain-name-mismatch");
    const version = validInput();
    version.domain.version = "2";
    expect(codes(validatePayment(version, config))).toContain("domain-version-mismatch");
  });

  it("rejects a self-payment (from equals to)", () => {
    const input = validInput();
    input.authorization.from = SERVICE_WALLET;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("authorization-from-invalid");
  });

  it("accepts validBefore exactly at the 1-hour boundary", () => {
    const input = validInput();
    input.authorization.validBefore = String(NOW + 3600);
    expect(validatePayment(input, config).ok).toBe(true);
  });

  it("returns ok:false instead of throwing on wrongly typed input", () => {
    const bad = validInput();
    (bad.terms as unknown as { maxAmountRequired: unknown }).maxAmountRequired = 10000;
    const result = validatePayment(bad, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("invalid-input");
    const arr = validInput();
    expect(validatePayment(arr as unknown as GuardInput, config).ok).toBe(true);
    const notObject = validatePayment(
      { ...validInput(), terms: [] as unknown as X402Terms },
      config,
    );
    expect(notObject.ok).toBe(false);
    expect(codes(notObject)).toContain("invalid-input");
  });
});

describe("usdgToAtomic", () => {
  it("converts 0.01 USDG to 10000 atomic units", () => {
    expect(usdgToAtomic("0.01")).toBe(10_000n);
  });

  it("converts 1 USDG to 1000000 atomic units", () => {
    expect(usdgToAtomic("1")).toBe(1_000_000n);
  });

  it("rejects more than 6 decimals", () => {
    expect(() => usdgToAtomic("0.0000001")).toThrow();
  });
});

describe("402 Guard — strict time parsing (Claude round 2)", () => {
  const junk = ["", " ", "0x0", "0e0", [], ["1760000000"], null, undefined, 1.5, {}];
  it.each(junk)("rejects validAfter=%s", (v) => {
    const input = validInput();
    (input.authorization as unknown as Record<string, unknown>).validAfter = v;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("valid-after-not-zero");
  });
  it.each(junk)("rejects validBefore=%s", (v) => {
    const input = validInput();
    (input.authorization as unknown as Record<string, unknown>).validBefore = v;
    const result = validatePayment(input, config);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain("valid-before-invalid");
  });
  it("accepts a numeric validBefore and a plain decimal string", () => {
    const a = validInput();
    (a.authorization as unknown as Record<string, unknown>).validBefore = NOW + 900;
    expect(validatePayment(a, config).ok).toBe(true);
    const b = validInput();
    (b.authorization as unknown as Record<string, unknown>).validBefore = String(NOW + 900);
    expect(validatePayment(b, config).ok).toBe(true);
  });
  it("returns the canonical authorization that must be signed", () => {
    const input = validInput();
    (input.authorization as unknown as Record<string, unknown>).from =
      "0x1111111111111111111111111111111111111111";
    const result = validatePayment(input, config);
    expect(result.ok).toBe(true);
    expect(result.canonicalAuthorization).toEqual({
      from: "0x1111111111111111111111111111111111111111",
      to: "0x198c5c93259beacd55862b8bea0474a78441f995",
      value: "10000",
      validAfter: "0",
      validBefore: String(NOW + 1800),
      nonce: NONCE.toLowerCase(),
    });
  });
});

describe("402 Guard — live Stoa fixture", () => {
  it("passes the real directory entry and /call response", async () => {
    const { readFileSync } = await import("node:fs");
    const services = JSON.parse(
      readFileSync(new URL("./fixtures/stoa-services.json", import.meta.url), "utf8"),
    ) as { services: DirectoryService[] };
    const call = JSON.parse(
      readFileSync(new URL("./fixtures/stoa-call-ed1bd215.json", import.meta.url), "utf8"),
    ) as { service: DirectoryService; x402: Record<string, unknown> };
    const service = services.services[0];
    expect(service.active).toBe(true);
    const x = call.x402;
    const sign = x.sign as {
      domain: { name: string; version: string; chainId: number; verifyingContract: string };
    };
    const now = Math.floor(Date.now() / 1000);
    const result = validatePayment(
      {
        service,
        terms: {
          network: x.network as string,
          asset: x.asset as string,
          payTo: x.payTo as string,
          maxAmountRequired: x.maxAmountRequired as string,
          nonce: x.nonce as string,
          resource: x.resource as string,
          scheme: x.scheme as string,
          x402Version: x.x402Version as number,
        },
        domain: sign.domain,
        authorization: {
          from: "0x1111111111111111111111111111111111111111",
          to: x.payTo as string,
          value: x.maxAmountRequired as string,
          validAfter: "0",
          validBefore: String(now + 900),
          nonce: x.nonce as string,
        },
        nowUnixSeconds: now,
      },
      { maxBudgetAtomic: usdgToAtomic(service.price) },
    );
    expect(result.ok).toBe(true);
    expect(result.reasons).toEqual([]);
  });
});
