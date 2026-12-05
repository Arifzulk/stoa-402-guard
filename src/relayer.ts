/**
 * Optional relayer — the piece that makes "no ETH" literal.
 *
 * In the x402 / EIP-3009 flow the payer only signs
 * `TransferWithAuthorization`; *anyone* may submit it on-chain, and the
 * submitter pays the gas. Stoa never submits it. So an agent whose wallet
 * holds USDG but no ETH can still pay, if a relayer submits for it.
 *
 * This relayer is deliberately small and strict, because an open relayer
 * is an open wallet: it would happily spend its operator's ETH on
 * anyone's authorizations. It therefore enforces, before submitting:
 *
 * - the authorization is for USDG on Robinhood Chain (domain check),
 * - `value` is within a per-call cap set by the operator,
 * - `validBefore` is in the future and at most 1 hour ahead,
 * - `payTo` is on the operator's allowlist (when set),
 * - the nonce has never been submitted before (in-memory replay guard),
 * - the payer is inside the rate limit (per-payer, sliding window).
 *
 * The relayer never sees a payer key: it only receives an already-signed
 * authorization. The actual on-chain submission is injected
 * (`ChainSubmitter`) so the operator can use viem, ethers, or any RPC
 * client, and tests can use a mock. Self-relay — the payer submitting
 * with its own ETH — needs no relayer at all and stays the default
 * fallback; see the README.
 *
 * The optional HTTP worker (`createRelayServer`) exposes one endpoint,
 * `POST /relay`. It refuses to start without a shared secret
 * (`relayKey`), binds to localhost by default, and compares the key in
 * constant time. A relayer without a key is a free gas faucet.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { recoverTypedDataAddress } from "viem";
import {
  MAX_VALID_BEFORE_SECONDS,
  ROBINHOOD_CHAIN_ID,
  USDG_ADDRESS,
  type Eip712Domain,
  type TransferAuthorization,
} from "./guard.js";
import type { Signature, Submission } from "./payFetch.js";

const TRANSFER_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const NONCE_RE = /^0x[0-9a-fA-F]{64}$/;
const MAX_BODY_BYTES = 64_000;

export type ChainSubmitter = (
  authorization: TransferAuthorization,
  domain: Eip712Domain,
  signature: Signature,
) => Promise<Submission>;

export interface RelayerConfig {
  /** Per-call cap in USDG atomic units (6 decimals). */
  maxValueAtomic: bigint;
  /** Max submissions per payer per window. Default 10. */
  maxPerPayerPerWindow?: number;
  /** Max submissions across ALL payers per window. Default 60. A
   * per-payer limit alone lets an attacker drain gas through many
   * small payers; the global cap bounds the operator's total spend. */
  maxPerWindowGlobal?: number;
  /** Rate-limit window in seconds. Default 60. */
  windowSeconds?: number;
  /**
   * REQUIRED. Only these payTo wallets are relayed. An open allowlist
   * lets anyone with a little USDG drain the operator's gas forever.
   */
  allowPayTo: string[];
  /** Hardcoded USDG address override. Defaults to the verified address. */
  usdgAddress?: string;
  /** Verify the EIP-712 signature before submitting. Default true.
   * Disable only in tests that use unsigned mock signatures. */
  verifySignature?: boolean;
}

export class RelayerRefusedError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "RelayerRefusedError";
    this.code = code;
  }
}

export class Relayer {
  /** nonce key -> expiry (validBefore); pruned on every call so the
   * set cannot grow without bound. Nonces are only valid for 1 hour. */
  private readonly seenNonces = new Map<string, number>();
  private readonly hitsByPayer = new Map<string, number[]>();
  private globalHits: number[] = [];

  constructor(
    private readonly config: RelayerConfig,
    private readonly submit: ChainSubmitter,
  ) {
    if (!config.allowPayTo || config.allowPayTo.length === 0) {
      throw new Error("Relayer requires a non-empty allowPayTo list (default-deny)");
    }
  }

  private checkRateLimit(payer: string, now: number): void {
    const windowSeconds = this.config.windowSeconds ?? 60;
    const max = this.config.maxPerPayerPerWindow ?? 10;
    const cutoff = now - windowSeconds;
    const hits = (this.hitsByPayer.get(payer.toLowerCase()) ?? []).filter((t) => t > cutoff);
    if (hits.length >= max) {
      throw new RelayerRefusedError(
        "rate-limited",
        `payer ${payer} exceeded ${max} submissions per ${windowSeconds}s`,
      );
    }
    hits.push(now);
    this.hitsByPayer.set(payer.toLowerCase(), hits);
    // Drop empty/expired payer buckets so this map cannot grow forever.
    for (const [key, times] of this.hitsByPayer) {
      if (times.every((t) => t <= cutoff)) this.hitsByPayer.delete(key);
    }
  }

  private pruneNonces(now: number): void {
    for (const [key, expiry] of this.seenNonces) {
      if (expiry <= now) this.seenNonces.delete(key);
    }
  }

  async relay(
    authorization: TransferAuthorization,
    domain: Eip712Domain,
    signature: Signature,
    nowUnixSeconds: number = Math.floor(Date.now() / 1000),
  ): Promise<Submission> {
    const usdg = (this.config.usdgAddress ?? USDG_ADDRESS).toLowerCase();

    if (typeof domain.verifyingContract !== "string" || domain.verifyingContract.toLowerCase() !== usdg) {
      throw new RelayerRefusedError("domain-mismatch", "verifyingContract is not USDG");
    }
    if (Number(domain.chainId) !== ROBINHOOD_CHAIN_ID) {
      throw new RelayerRefusedError("chain-mismatch", `chainId ${domain.chainId} is not ${ROBINHOOD_CHAIN_ID}`);
    }
    if (domain.name !== "Global Dollar" || domain.version !== "1") {
      throw new RelayerRefusedError("domain-mismatch", "EIP-712 domain is not Global Dollar v1");
    }

    if (!ADDRESS_RE.test(authorization.from)) {
      throw new RelayerRefusedError("from-invalid", `from ${authorization.from} is not a valid address`);
    }
    if (!ADDRESS_RE.test(authorization.to)) {
      throw new RelayerRefusedError("payto-not-allowed", `to ${authorization.to} is not a valid address`);
    }
    if (!NONCE_RE.test(authorization.nonce)) {
      throw new RelayerRefusedError("nonce-invalid", "nonce is not a bytes32 value");
    }

    let value: bigint;
    try {
      value = BigInt(authorization.value);
    } catch {
      throw new RelayerRefusedError("value-invalid", `value ${authorization.value} is not an integer`);
    }
    if (value <= 0n || value > this.config.maxValueAtomic) {
      throw new RelayerRefusedError(
        "value-over-cap",
        `value ${authorization.value} exceeds relayer cap ${this.config.maxValueAtomic}`,
      );
    }

    const validBefore = Number(authorization.validBefore);
    if (!Number.isInteger(validBefore) || validBefore <= nowUnixSeconds) {
      throw new RelayerRefusedError("expired", "authorization is already expired");
    }
    if (validBefore - nowUnixSeconds > MAX_VALID_BEFORE_SECONDS) {
      throw new RelayerRefusedError("valid-before-too-long", "validBefore is more than 1 hour ahead");
    }
    if (Number(authorization.validAfter) !== 0) {
      throw new RelayerRefusedError("valid-after-not-zero", "validAfter is not 0");
    }

    const allowed = this.config.allowPayTo.map((a) => a.toLowerCase());
    if (!allowed.includes(authorization.to.toLowerCase())) {
      throw new RelayerRefusedError("payto-not-allowed", `payTo ${authorization.to} is not allowlisted`);
    }

    // Verify the signature BEFORE the rate limit and the nonce check.
    // `authorization.from` is attacker-controlled: without recovery an
    // attacker can burn a victim's rate-limit budget with garbage
    // signatures, or exhaust the operator's gas with 50 fake `from`s.
    let signer = authorization.from.toLowerCase();
    if (this.config.verifySignature !== false) {
      let recovered: string;
      try {
        recovered = await recoverTypedDataAddress({
          domain: {
            name: domain.name,
            version: domain.version,
            chainId: Number(domain.chainId),
            verifyingContract: domain.verifyingContract as `0x${string}`,
          },
          types: TRANSFER_TYPES,
          primaryType: "TransferWithAuthorization",
          message: {
            from: authorization.from as `0x${string}`,
            to: authorization.to as `0x${string}`,
            value: BigInt(authorization.value),
            validAfter: BigInt(authorization.validAfter),
            validBefore: BigInt(authorization.validBefore),
            nonce: authorization.nonce as `0x${string}`,
          },
          signature: `0x${signature.r.slice(2)}${signature.s.slice(2)}${signature.v.toString(16).padStart(2, "0")}` as `0x${string}`,
        });
      } catch {
        throw new RelayerRefusedError("bad-signature", "signature does not verify");
      }
      if (recovered.toLowerCase() !== authorization.from.toLowerCase()) {
        throw new RelayerRefusedError("bad-signature", "signature was not made by the claimed payer");
      }
      signer = recovered.toLowerCase();
    }

    this.pruneNonces(nowUnixSeconds);
    const nonceKey = `${signer}:${authorization.nonce.toLowerCase()}`;
    if (this.seenNonces.has(nonceKey)) {
      throw new RelayerRefusedError("nonce-replayed", "nonce was already relayed");
    }

    const windowSeconds = this.config.windowSeconds ?? 60;
    const globalMax = this.config.maxPerWindowGlobal ?? 60;
    this.globalHits = this.globalHits.filter((t) => t > nowUnixSeconds - windowSeconds);
    if (this.globalHits.length >= globalMax) {
      throw new RelayerRefusedError(
        "rate-limited",
        `relayer exceeded ${globalMax} submissions per ${windowSeconds}s (global cap)`,
      );
    }
    this.globalHits.push(nowUnixSeconds);

    this.checkRateLimit(signer, nowUnixSeconds);

    // Reserve the nonce before submitting so a concurrent duplicate
    // cannot slip through; release it if the submission fails.
    this.seenNonces.set(nonceKey, validBefore);
    try {
      return await this.submit(authorization, domain, signature);
    } catch (e) {
      this.seenNonces.delete(nonceKey);
      throw e;
    }
  }
}

export interface RelayServerOptions {
  relayer: Relayer;
  /** REQUIRED shared secret for `X-Relay-Key`. The server refuses to
   * start without one — an unauthenticated relayer is a free gas faucet. */
  relayKey: string;
  /** Bind host. Default 127.0.0.1 (localhost only). */
  host?: string;
  port?: number;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("body-too-large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function keyMatches(provided: string | string[] | undefined, expected: string): boolean {
  if (typeof provided !== "string") return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * One-endpoint worker: POST /relay { authorization, domain, signature }.
 * Returns { txHash, blockNumber? } or { error } with a 4xx status.
 * Never logs or stores a signature beyond the in-flight request.
 * Error messages are generic on 500s: a viem/RPC error can contain the
 * full RPC URL, including an API key.
 *
 * Start it with `startRelayServer` so host/port are honored; calling
 * `server.listen()` yourself binds to all interfaces by default.
 */
export function createRelayServer(options: RelayServerOptions): Server {
  const { relayer, relayKey } = options;
  if (!relayKey) {
    throw new Error("createRelayServer requires a relayKey (unauthenticated relayer refused)");
  }
  return createServer(async (req, res) => {
    try {
      if (req.method !== "POST" || req.url !== "/relay") {
        send(res, 404, { error: "not found" });
        return;
      }
      if (!keyMatches(req.headers["x-relay-key"], relayKey)) {
        send(res, 401, { error: "unauthorized" });
        return;
      }
      if (!String(req.headers["content-type"] ?? "").includes("application/json")) {
        send(res, 415, { error: "unsupported-media-type", message: "content-type must be application/json" });
        return;
      }
      const parsed = JSON.parse(await readBody(req)) as {
        authorization: TransferAuthorization;
        domain: Eip712Domain;
        signature: Signature;
      };
      const out = await relayer.relay(parsed.authorization, parsed.domain, parsed.signature);
      send(res, 200, out);
    } catch (e) {
      if (e instanceof RelayerRefusedError) {
        send(res, 400, { error: e.code, message: e.message });
      } else if (e instanceof SyntaxError || (e instanceof Error && e.message === "body-too-large")) {
        send(res, 400, { error: "invalid-body", message: "request body is not valid JSON within the size limit" });
      } else {
        console.error("relay submit failed:", e instanceof Error ? e.message : e);
        send(res, 500, { error: "submit-failed", message: "submission failed" });
      }
    }
  });
}

/** Start the relay worker on `host` (default 127.0.0.1) and `port`. */
export async function startRelayServer(options: RelayServerOptions): Promise<Server> {
  const server = createRelayServer(options);
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  await new Promise<void>((resolve) => server.listen(port, host, resolve));
  return server;
}
