import { describe, expect, it, vi } from "vitest";
import { createRelayServer, Relayer, RelayerRefusedError } from "../src/relayer.js";
import { USDG_ADDRESS } from "../src/guard.js";

const NOW = 1_796_083_200;
const NONCE = "0x3a11f0a7ab274de14fe635bb9fb23808e284cc4875d577b004c0ad4304d76ae0";
const SERVICE_WALLET = "0x198c5C93259BEacd55862B8bEA0474a78441f995";
const PAYER = "0x1111111111111111111111111111111111111111";

const domain = {
  name: "Global Dollar",
  version: "1",
  chainId: 4663,
  verifyingContract: USDG_ADDRESS,
};

function auth(overrides: Record<string, unknown> = {}) {
  return {
    from: PAYER,
    to: SERVICE_WALLET,
    value: "10000",
    validAfter: "0",
    validBefore: String(NOW + 900),
    nonce: NONCE,
    ...overrides,
  };
}

const signature = { v: 27, r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32) };

function makeRelayer() {
  const submit = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32), blockNumber: 126729623 }));
  const relayer = new Relayer(
    {
      maxValueAtomic: 10_000n,
      maxPerPayerPerWindow: 3,
      windowSeconds: 60,
      allowPayTo: [SERVICE_WALLET],
      // Mock signatures are not real EIP-712 signatures; the real
      // verification path is covered by the dedicated test below.
      verifySignature: false,
    },
    submit,
  );
  return { relayer, submit };
}

describe("Relayer — happy path", () => {
  it("submits a valid authorization once", async () => {
    const { relayer, submit } = makeRelayer();
    const out = await relayer.relay(auth(), domain, signature, NOW);
    expect(out.txHash).toBe("0x" + "ab".repeat(32));
    expect(submit).toHaveBeenCalledTimes(1);
  });
});

describe("Relayer — refusals", () => {
  it("refuses a replayed nonce without submitting again", async () => {
    const { relayer, submit } = makeRelayer();
    await relayer.relay(auth(), domain, signature, NOW);
    await expect(relayer.relay(auth(), domain, signature, NOW)).rejects.toBeInstanceOf(
      RelayerRefusedError,
    );
    expect(submit).toHaveBeenCalledTimes(1);
    try {
      await relayer.relay(auth(), domain, signature, NOW);
    } catch (e) {
      expect((e as RelayerRefusedError).code).toBe("nonce-replayed");
    }
  });

  it("refuses a value over the cap", async () => {
    const { relayer, submit } = makeRelayer();
    await expect(relayer.relay(auth({ value: "1000000" }), domain, signature, NOW)).rejects.toThrow();
    expect(submit).not.toHaveBeenCalled();
  });

  it("refuses an expired authorization", async () => {
    const { relayer, submit } = makeRelayer();
    await expect(
      relayer.relay(auth({ validBefore: String(NOW - 10) }), domain, signature, NOW),
    ).rejects.toThrow();
    expect(submit).not.toHaveBeenCalled();
  });

  it("refuses a payTo outside the allowlist", async () => {
    const { relayer, submit } = makeRelayer();
    await expect(
      relayer.relay(
        auth({ to: "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEadbeEF" }),
        domain,
        signature,
        NOW,
      ),
    ).rejects.toThrow();
    expect(submit).not.toHaveBeenCalled();
  });

  it("refuses a domain on the wrong chain", async () => {
    const { relayer, submit } = makeRelayer();
    await expect(
      relayer.relay(auth(), { ...domain, chainId: 1 }, signature, NOW),
    ).rejects.toThrow();
    expect(submit).not.toHaveBeenCalled();
  });

  it("rate-limits a payer after the cap, then allows again later", async () => {
    const { relayer, submit } = makeRelayer();
    // 3 submissions in the window (different nonces each time).
    for (let i = 0; i < 3; i++) {
      await relayer.relay(
        auth({ nonce: `0x${String(i + 1).padStart(64, "0")}` }),
        domain,
        signature,
        NOW,
      );
    }
    await expect(
      relayer.relay(auth({ nonce: `0x${"9".repeat(64)}` }), domain, signature, NOW),
    ).rejects.toThrow();
    expect(submit).toHaveBeenCalledTimes(3);
    // After the window passes, the same payer may submit again.
    const out = await relayer.relay(
      auth({ nonce: `0x${"8".repeat(64)}` }),
      domain,
      signature,
      NOW + 61,
    );
    expect(out.txHash).toBe("0x" + "ab".repeat(32));
  });

  it("does not burn a nonce when submission fails, so it can be retried", async () => {
    const submit = vi
      .fn()
      .mockRejectedValueOnce(new Error("rpc down"))
      .mockResolvedValue({ txHash: "0x" + "cd".repeat(32) });
    const relayer = new Relayer(
      { maxValueAtomic: 10_000n, allowPayTo: [SERVICE_WALLET], verifySignature: false },
      submit,
    );
    await expect(relayer.relay(auth(), domain, signature, NOW)).rejects.toThrow("rpc down");
    const out = await relayer.relay(auth(), domain, signature, NOW);
    expect(out.txHash).toBe("0x" + "cd".repeat(32));
    expect(submit).toHaveBeenCalledTimes(2);
  });
});

describe("Relayer — hardening regressions", () => {
  it("refuses to construct without an allowPayTo list", () => {
    const submit = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32) }));
    expect(() => new Relayer({ maxValueAtomic: 10_000n, allowPayTo: [] }, submit)).toThrow(
      "allowPayTo",
    );
    expect(
      () => new Relayer({ maxValueAtomic: 10_000n } as never, submit),
    ).toThrow("allowPayTo");
  });

  it("verifies a real EIP-712 signature and rejects a forged from", async () => {
    const { privateKeyToAccount } = await import("viem/accounts");
    const { parseSignature } = await import("viem");
    const account = privateKeyToAccount(
      ("0x" + "aa".repeat(32)) as `0x${string}`,
    );
    const submit = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32) }));
    const relayer = new Relayer(
      { maxValueAtomic: 10_000n, allowPayTo: [SERVICE_WALLET] },
      submit,
    );
    const realAuth = auth({ from: account.address });
    const types = {
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    } as const;
    const hex = await account.signTypedData({
      domain: {
        name: "Global Dollar",
        version: "1",
        chainId: 4663,
        verifyingContract: USDG_ADDRESS as `0x${string}`,
      },
      types,
      primaryType: "TransferWithAuthorization",
      message: {
        from: account.address,
        to: SERVICE_WALLET as `0x${string}`,
        value: 10_000n,
        validAfter: 0n,
        validBefore: BigInt(NOW + 900),
        nonce: NONCE as `0x${string}`,
      },
    });
    const { v, r, s } = parseSignature(hex);
    const realSig = { v: Number(v), r, s };
    const out = await relayer.relay(realAuth, domain, realSig, NOW);
    expect(out.txHash).toBe("0x" + "ab".repeat(32));

    // Same signature, different claimed payer: must not verify.
    const forged = auth({ from: PAYER });
    await expect(relayer.relay(forged, domain, realSig, NOW)).rejects.toThrow();
    expect(submit).toHaveBeenCalledTimes(1);
  });
});

describe("Relay HTTP server", () => {
  it("refuses to start without a relay key", () => {
    const { relayer } = makeRelayer();
    expect(() => createRelayServer({ relayer } as never)).toThrow("relayKey");
  });
  it("relays with the right key and refuses without it", async () => {
    const { relayer } = makeRelayer();
    const server = createRelayServer({ relayer, relayKey: "test-secret" });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : 0;
    // The HTTP worker uses real time, so the authorization must be
    // valid relative to now (the other tests use a fixed NOW).
    const liveAuth = auth({ validBefore: String(Math.floor(Date.now() / 1000) + 900) });
    try {
      const noKey = await fetch(`http://127.0.0.1:${port}/relay`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ authorization: liveAuth, domain, signature }),
      });
      expect(noKey.status).toBe(401);

      const ok = await fetch(`http://127.0.0.1:${port}/relay`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-relay-key": "test-secret" },
        body: JSON.stringify({ authorization: liveAuth, domain, signature }),
      });
      expect(ok.status).toBe(200);
      const body = (await ok.json()) as { txHash: string };
      expect(body.txHash).toBe("0x" + "ab".repeat(32));
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("Relayer — global rate limit", () => {
  it("caps submissions across all payers, not just per payer", async () => {
    const submit = vi.fn(async () => ({ txHash: "0x" + "ab".repeat(32), blockNumber: 1 }));
    const relayer = new Relayer(
      {
        maxValueAtomic: 10_000n,
        maxPerPayerPerWindow: 10,
        maxPerWindowGlobal: 2,
        windowSeconds: 60,
        allowPayTo: [SERVICE_WALLET],
        verifySignature: false,
      },
      submit,
    );
    const a = "0x1111111111111111111111111111111111111111";
    const b = "0x2222222222222222222222222222222222222222";
    const c = "0x3333333333333333333333333333333333333333";
    await relayer.relay(auth({ from: a, nonce: NONCE }), domain, signature, NOW);
    await relayer.relay(auth({ from: b, nonce: NONCE }), domain, signature, NOW);
    await expect(relayer.relay(auth({ from: c, nonce: NONCE }), domain, signature, NOW)).rejects.toThrow(
      /global cap/,
    );
    expect(submit).toHaveBeenCalledTimes(2);
  });
});
