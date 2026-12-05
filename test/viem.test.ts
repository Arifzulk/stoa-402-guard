import { describe, expect, it } from "vitest";
import {
  AUTHORIZATION_USED_TOPIC,
  checkAuthorizationPreflight,
  createViemWallet,
  hasAuthorizationUsedEvent,
} from "../src/viem.js";
import { createFreshFetch } from "../src/freshFetch.js";
import { ROBINHOOD_CHAIN_ID, USDG_ADDRESS } from "../src/guard.js";
import { generatePrivateKey } from "viem/accounts";
import type { Hex } from "viem";

// Fresh throwaway key per test run — no committed key material, not
// even a well-known test key (scanners flag those the same as real
// ones). The tests only need a valid signer, never a fixed address.
const TEST_KEY = generatePrivateKey() as Hex;

const domain = {
  name: "Global Dollar",
  version: "1",
  chainId: ROBINHOOD_CHAIN_ID,
  verifyingContract: USDG_ADDRESS,
};

function auth(from: string) {
  return {
    from,
    to: "0x198c5C93259BEacd55862B8bEA0474a78441f995",
    value: "10000",
    validAfter: "0",
    validBefore: String(Math.floor(Date.now() / 1000) + 900),
    nonce: "0x3a11f0a7ab274de14fe635bb9fb23808e284cc4875d577b004c0ad4304d76ae0",
  };
}

describe("viem signer — own checks", () => {
  it("signs an authorization for its own address", async () => {
    const wallet = createViemWallet(TEST_KEY);
    expect(wallet.address).toMatch(/^0x[0-9a-fA-F]{40}$/);
    const sig = await wallet.signer(auth(wallet.address), domain);
    expect([27, 28]).toContain(sig.v);
    expect(sig.r).toMatch(/^0x[0-9a-f]{64}$/);
    expect(sig.s).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("refuses to sign for a different from address", async () => {
    const wallet = createViemWallet(TEST_KEY);
    await expect(
      wallet.signer(auth("0x1111111111111111111111111111111111111111"), domain),
    ).rejects.toThrow(/not this wallet/);
  });

  it("refuses a foreign EIP-712 domain", async () => {
    const wallet = createViemWallet(TEST_KEY);
    await expect(
      wallet.signer(auth(wallet.address), { ...domain, chainId: 1 }),
    ).rejects.toThrow(/not USDG on Robinhood Chain/);
    await expect(
      wallet.signer(auth(wallet.address), { ...domain, name: "Fake Dollar" }),
    ).rejects.toThrow(/not USDG on Robinhood Chain/);
  });
});

describe("viem relayer submitter — transport", () => {
  it("refuses a plain-http relayer URL", async () => {
    const { createRelayerSubmitter } = await import("../src/viem.js");
    expect(() => createRelayerSubmitter("http://relay.example.com")).toThrow(/must be https/);
    expect(() => createRelayerSubmitter("https://relay.example.com")).not.toThrow();
    expect(() => createRelayerSubmitter("http://127.0.0.1:3000")).not.toThrow();
  });
});

describe("pre-flight checks", () => {
  const authz = {
    from: "0x1111111111111111111111111111111111111111",
    to: "0x198c5C93259BEacd55862B8bEA0474a78441f995",
    value: "10000",
    validAfter: "0",
    validBefore: "1796085000",
    nonce: "0x3a11f0a7ab274de14fe635bb9fb23808e284cc4875d577b004c0ad4304d76ae0",
  };
  function fakeClient(used: boolean, balance: bigint) {
    return {
      readContract: async ({ functionName }: { functionName: string }) =>
        functionName === "authorizationState" ? used : balance,
    };
  }

  it("passes when the nonce is fresh and the balance covers the price", async () => {
    await expect(
      checkAuthorizationPreflight(fakeClient(false, 50_000n), USDG_ADDRESS, authz),
    ).resolves.toBeUndefined();
  });

  it("refuses a nonce that was already used", async () => {
    await expect(
      checkAuthorizationPreflight(fakeClient(true, 50_000n), USDG_ADDRESS, authz),
    ).rejects.toThrow(/already used/);
  });

  it("refuses when the payer is short on USDG", async () => {
    await expect(
      checkAuthorizationPreflight(fakeClient(false, 9_999n), USDG_ADDRESS, authz),
    ).rejects.toThrow(/holds 9999/);
  });
});

describe("AuthorizationUsed event check", () => {
  it("matches the known event topic", () => {
    expect(AUTHORIZATION_USED_TOPIC).toBe(
      "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5",
    );
  });

  it("finds the event in receipt logs", () => {
    const logs = [
      { address: USDG_ADDRESS, topics: [AUTHORIZATION_USED_TOPIC, "0xabc"] },
      { address: "0x0000000000000000000000000000000000000000", topics: [AUTHORIZATION_USED_TOPIC] },
    ];
    expect(hasAuthorizationUsedEvent(logs, USDG_ADDRESS)).toBe(true);
  });

  it("rejects logs from another contract or with another topic", () => {
    expect(
      hasAuthorizationUsedEvent(
        [{ address: "0x1111111111111111111111111111111111111111", topics: [AUTHORIZATION_USED_TOPIC] }],
        USDG_ADDRESS,
      ),
    ).toBe(false);
    expect(
      hasAuthorizationUsedEvent(
        [{ address: USDG_ADDRESS, topics: ["0x" + "00".repeat(32)] }],
        USDG_ADDRESS,
      ),
    ).toBe(false);
    expect(hasAuthorizationUsedEvent([], USDG_ADDRESS)).toBe(false);
  });
});

describe("createFreshFetch (regression: 5 Dec 2026 header loss)", () => {
  it("keeps a Headers instance's entries on the request", async () => {
    let seen: Record<string, string> | null = null;
    const inner = async (_input: unknown, init?: RequestInit) => {
      const h = new Headers(init?.headers);
      seen = Object.fromEntries(h.entries());
      return new Response("{}", { status: 200 });
    };
    const fresh = createFreshFetch(inner as unknown as typeof fetch);
    const headers = new Headers();
    headers.set("X-Stoa-Pay", "stoa3009:ed1bd215:0123456789abcdef:123:0x123");
    await fresh("https://example.com/x", { headers });
    expect(seen).toMatchObject({
      "x-stoa-pay": "stoa3009:ed1bd215:0123456789abcdef:123:0x123",
      connection: "close",
    });
  });
});
