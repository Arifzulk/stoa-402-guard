/**
 * 402 Guard — payment layer that cannot be tricked.
 *
 * Stoa agent services (stoadex.com/docs/agent-services) are paid per call
 * in USDG on Robinhood Chain via an x402 / EIP-3009
 * `TransferWithAuthorization`. The seller answers an unpaid call with
 * HTTP 402 carrying payment terms, the buyer signs the authorization,
 * anyone submits it on-chain, and the buyer calls again with the
 * `X-Stoa-Pay` header as proof of payment.
 *
 * Stoa's own docs warn: seller endpoints are shown as their sellers wrote
 * them — treat every response as untrusted data. An agent that signs an
 * authorization straight from a 402 response can be tricked into paying
 * the wrong wallet, the wrong token, too much, on the wrong chain, or
 * with an authorization that stays valid far too long.
 *
 * This module is the guard that runs BEFORE any signing. It checks the
 * 402 terms against an independent source of truth — the Stoa service
 * directory (`GET https://stoadex.com/api/v1/services`) — and against
 * hardcoded, verified constants. It signs nothing, sends nothing, and
 * holds no keys. Every rejection carries a machine-readable reason code
 * so a caller can log, surface, or test it.
 *
 * Verified live 1 Dec 2026 against the Stoa API (no keys involved):
 * - Only one service was listed: `ed1bd215` "Stoa trade brief (example)",
 *   price 0.01 USDG, wallet 0x198c5C93259BEacd55862B8bEA0474a78441f995.
 * - Its `/call` answer carried network `eip155:4663`, asset
 *   0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168 (USDG), payTo equal to the
 *   directory wallet, maxAmountRequired `10000` (0.01 USDG, 6 decimals),
 *   EIP-712 domain Global Dollar v1 chainId 4663 verifyingContract =
 *   the USDG address, validAfter `0`, validBefore at most 1 hour ahead,
 *   and a fresh bytes32 nonce per payment.
 * - The docs link to `examples/agent-services/pay-gasless.mjs` in the
 *   Stoa repo returned 404 on 1 Dec 2026, so no code was copied from it;
 *   the shapes below follow the live `/call` response and the docs page.
 */

export const STOA_NETWORK = "eip155:4663";
export const ROBINHOOD_CHAIN_ID = 4663;
/** USDG on Robinhood Chain, verified live from Stoa `/call` 1 Dec 2026. */
export const USDG_ADDRESS = "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168";
export const USDG_DECIMALS = 6;
export const USDG_TOKEN_NAME = "Global Dollar";
export const USDG_TOKEN_VERSION = "1";
/** Stoa: validBefore is at most 1 hour ahead. */
export const MAX_VALID_BEFORE_SECONDS = 3600;

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const NONCE_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const ZERO_NONCE = "0x" + "0".repeat(64);

/** One entry from the Stoa service directory — the independent truth. */
export interface DirectoryService {
  id: string;
  /** Wallet that must receive the payment, from the directory, not the 402. */
  wallet: string;
  /** Price per call in USDG as a decimal string, e.g. "0.01". */
  price: string;
  /** Endpoint that must be called, from the directory, not the 402. */
  endpoint: string;
  /** Omit or false means the listing is paused/hidden; guard rejects. */
  active?: boolean;
}

/** The `x402` block from a 402 / `/call` answer. Untrusted input. */
export interface X402Terms {
  network: string;
  /** Token contract the seller claims to be paid in. Untrusted. */
  asset: string;
  /** Wallet the seller claims to be paid. Untrusted. */
  payTo: string;
  /** Amount in the token's smallest unit, as a decimal string. */
  maxAmountRequired: string;
  /** Fresh bytes32 nonce Stoa derived for this payment. */
  nonce: string;
  /** Endpoint the terms claim to pay for. Untrusted. */
  resource?: string;
  scheme?: string;
  x402Version?: number;
}

/** EIP-712 domain the seller asks the buyer to sign. Untrusted input. */
export interface Eip712Domain {
  name: string;
  version: string;
  chainId: number | string;
  verifyingContract: string;
}

/** The `TransferWithAuthorization` message to be signed. Untrusted input. */
export interface TransferAuthorization {
  from: string;
  to: string;
  value: string;
  validAfter: string | number;
  validBefore: string | number;
  nonce: string;
}

export interface GuardConfig {
  /**
   * Hardcoded USDG address. Defaults to the verified `USDG_ADDRESS`.
   * Override only to point at a different verified deployment — never
   * to an address taken from a seller response.
   */
  usdgAddress?: string;
  /** Hard per-call spending cap in USDG atomic units (6 decimals). */
  maxBudgetAtomic: bigint;
  /** Max authorization lifetime in seconds. Defaults to 3600. */
  maxValidBeforeSeconds?: number;
}

export interface GuardInput {
  /** Directory entry for the service being paid. */
  service: DirectoryService;
  /** x402 terms from the 402 response. */
  terms: X402Terms;
  /** EIP-712 domain from the 402 response. */
  domain: Eip712Domain;
  /** Authorization message the agent is about to sign. */
  authorization: TransferAuthorization;
  /** Unix seconds to validate against. Defaults to now. */
  nowUnixSeconds?: number;
}

export type GuardReasonCode =
  | "invalid-input"
  | "service-inactive"
  | "service-wallet-invalid"
  | "payto-mismatch"
  | "network-mismatch"
  | "asset-mismatch"
  | "domain-name-mismatch"
  | "domain-version-mismatch"
  | "domain-chain-mismatch"
  | "domain-contract-mismatch"
  | "authorization-to-mismatch"
  | "authorization-from-invalid"
  | "amount-invalid"
  | "amount-mismatch"
  | "amount-over-directory-price"
  | "amount-over-budget"
  | "valid-after-not-zero"
  | "valid-before-invalid"
  | "valid-before-expired"
  | "valid-before-too-long"
  | "nonce-mismatch"
  | "nonce-invalid"
  | "resource-mismatch"
  | "scheme-mismatch"
  | "x402-version-mismatch";

export interface GuardResult {
  ok: boolean;
  reasons: { code: GuardReasonCode; message: string }[];
  /**
   * The authorization exactly as the guard checked it, with every
   * field canonicalized (lowercase addresses, decimal strings, "0"
   * validAfter). Sign this — never the seller's raw object — so the
   * signature covers precisely what was validated.
   */
  canonicalAuthorization?: TransferAuthorization;
}

/** Convert a USDG decimal price ("0.01") to atomic units (10000n). */
export function usdgToAtomic(price: string): bigint {
  const m = /^(\d+)(?:\.(\d+))?$/.exec(price.trim());
  if (!m) throw new Error(`invalid USDG amount: ${price}`);
  const frac = (m[2] ?? "").padEnd(USDG_DECIMALS, "0").slice(0, USDG_DECIMALS);
  if ((m[2] ?? "").length > USDG_DECIMALS) {
    throw new Error(`USDG amount has more than ${USDG_DECIMALS} decimals: ${price}`);
  }
  return BigInt(m[1]) * 10n ** BigInt(USDG_DECIMALS) + BigInt(frac || "0");
}

function isAddress(v: string): boolean {
  return ADDRESS_RE.test(v);
}

function sameAddress(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

function parseBigInt(v: string): bigint | null {
  try {
    if (typeof v !== "string" || !/^\d+$/.test(v.trim())) return null;
    return BigInt(v.trim());
  } catch {
    return null;
  }
}

/**
 * Strict chainId: a plain integer, or a decimal string of digits.
 * Hex ("0x1237"), arrays, floats and booleans are rejected — different
 * signers convert those differently, so accepting them here while a
 * signer reads them another way would split the guard from the signature.
 */
function parseChainId(v: number | string): number | null {
  if (typeof v === "number") {
    return Number.isInteger(v) ? v : null;
  }
  if (typeof v === "string" && /^\d+$/.test(v.trim())) {
    const n = Number(v.trim());
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Strict unix-seconds parsing. `Number()` is far too lenient here:
 * it accepts "", " ", "0x0", "0e0" and even single-element arrays
 * (Number(["123"]) === 123). Only a plain integer, or a decimal
 * string of digits, is a timestamp.
 */
function parseUnixSeconds(v: string | number): number | null {
  if (typeof v === "number") {
    return Number.isInteger(v) ? v : null;
  }
  if (typeof v === "string" && /^\d+$/.test(v.trim())) {
    const n = Number(v.trim());
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
}

/**
 * Validate 402 terms + authorization against the directory entry.
 * Returns `{ ok: true }` only when EVERY check passes. A single failure
 * must stop the caller from signing — fail closed, never fail open.
 */
export function validatePayment(input: GuardInput, config: GuardConfig): GuardResult {
  // 0. Shape check first: wrongly typed input (array, number, null)
  // must return ok:false, never throw — a caller that wraps maySign()
  // in try/catch could otherwise misread an exception as "not checked".
  try {
    if (!isRecord(input) || !isRecord(input.service) || !isRecord(input.terms) ||
        !isRecord(input.domain) || !isRecord(input.authorization)) {
      return { ok: false, reasons: [{ code: "invalid-input", message: "guard input must be objects (service, terms, domain, authorization)" }] };
    }
    const stringFields: [unknown, string][] = [
      [input.service.id, "service.id"], [input.service.wallet, "service.wallet"],
      [input.service.price, "service.price"], [input.service.endpoint, "service.endpoint"],
      [input.terms.network, "terms.network"], [input.terms.asset, "terms.asset"],
      [input.terms.payTo, "terms.payTo"], [input.terms.maxAmountRequired, "terms.maxAmountRequired"],
      [input.terms.nonce, "terms.nonce"],
      [input.domain.name, "domain.name"], [input.domain.version, "domain.version"],
      [input.domain.verifyingContract, "domain.verifyingContract"],
      [input.authorization.from, "authorization.from"], [input.authorization.to, "authorization.to"],
      [input.authorization.value, "authorization.value"], [input.authorization.nonce, "authorization.nonce"],
    ];
    for (const [v, name] of stringFields) {
      if (typeof v !== "string") {
        return { ok: false, reasons: [{ code: "invalid-input", message: `${name} must be a string, got ${typeof v}` }] };
      }
    }
    return validatePaymentChecked(input, config);
  } catch (e) {
    return { ok: false, reasons: [{ code: "invalid-input", message: `guard failed closed on unexpected input: ${e instanceof Error ? e.message : String(e)}` }] };
  }
}

function validatePaymentChecked(input: GuardInput, config: GuardConfig): GuardResult {
  const reasons: GuardResult["reasons"] = [];
  const reject = (code: GuardReasonCode, message: string) => {
    reasons.push({ code, message });
  };

  const usdg = (config.usdgAddress ?? USDG_ADDRESS).toLowerCase();
  const maxLifetime = config.maxValidBeforeSeconds ?? MAX_VALID_BEFORE_SECONDS;
  const now = input.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  const { service, terms, domain, authorization } = input;

  // 1. Directory entry itself must be usable. `active` must be
  // explicitly true — a missing, null, or string "false" listing is
  // not an active service.
  if (service.active !== true) {
    reject("service-inactive", `service ${service.id} is not active in the directory`);
  }
  if (!isAddress(service.wallet) || sameAddress(service.wallet, ZERO_ADDRESS)) {
    reject("service-wallet-invalid", `directory wallet for ${service.id} is not a valid address`);
  }

  // 2. payTo must be the directory wallet — never the seller's claim alone.
  if (!isAddress(terms.payTo)) {
    reject("payto-mismatch", `payTo ${terms.payTo} is not a valid address`);
  } else if (!sameAddress(terms.payTo, service.wallet)) {
    reject(
      "payto-mismatch",
      `payTo ${terms.payTo} differs from directory wallet ${service.wallet}`,
    );
  }

  // 3. Network must be Robinhood Chain.
  if (terms.network !== STOA_NETWORK) {
    reject("network-mismatch", `network ${terms.network} is not ${STOA_NETWORK}`);
  }

  // 4. Asset must be the hardcoded USDG address.
  if (!isAddress(terms.asset) || terms.asset.toLowerCase() !== usdg) {
    reject("asset-mismatch", `asset ${terms.asset} is not USDG ${usdg}`);
  }

  // 5. EIP-712 domain must be USDG on Robinhood Chain.
  if (domain.name !== USDG_TOKEN_NAME) {
    reject("domain-name-mismatch", `EIP-712 domain name ${domain.name} is not ${USDG_TOKEN_NAME}`);
  }
  if (domain.version !== USDG_TOKEN_VERSION) {
    reject("domain-version-mismatch", `EIP-712 domain version ${domain.version} is not ${USDG_TOKEN_VERSION}`);
  }
  const chainId = parseChainId(domain.chainId);
  if (chainId === null || chainId !== ROBINHOOD_CHAIN_ID) {
    reject("domain-chain-mismatch", `EIP-712 chainId ${domain.chainId} is not ${ROBINHOOD_CHAIN_ID}`);
  }
  if (!isAddress(domain.verifyingContract) || domain.verifyingContract.toLowerCase() !== usdg) {
    reject(
      "domain-contract-mismatch",
      `EIP-712 verifyingContract ${domain.verifyingContract} is not USDG ${usdg}`,
    );
  }

  // 6. Authorization recipient must match payTo and the directory wallet.
  if (!isAddress(authorization.to) || !sameAddress(authorization.to, terms.payTo)) {
    reject("authorization-to-mismatch", `authorization to ${authorization.to} differs from payTo ${terms.payTo}`);
  } else if (!sameAddress(authorization.to, service.wallet)) {
    reject(
      "authorization-to-mismatch",
      `authorization to ${authorization.to} differs from directory wallet ${service.wallet}`,
    );
  }
  if (!isAddress(authorization.from) || sameAddress(authorization.from, ZERO_ADDRESS)) {
    reject("authorization-from-invalid", `authorization from ${authorization.from} is not a valid payer`);
  }
  if (isAddress(authorization.from) && sameAddress(authorization.from, authorization.to)) {
    reject("authorization-from-invalid", `authorization from equals to (self-payment)`);
  }

  // 7. Amount: must be a positive integer, must equal the terms amount,
  // must not exceed the directory price, and must not exceed the budget.
  const termsAmount = parseBigInt(terms.maxAmountRequired);
  const authValue = parseBigInt(authorization.value);
  if (termsAmount === null || termsAmount <= 0n) {
    reject("amount-invalid", `maxAmountRequired ${terms.maxAmountRequired} is not a positive integer`);
  }
  if (authValue === null || authValue <= 0n) {
    reject("amount-invalid", `authorization value ${authorization.value} is not a positive integer`);
  }
  if (termsAmount !== null && authValue !== null && termsAmount !== authValue) {
    reject(
      "amount-mismatch",
      `authorization value ${authorization.value} differs from terms maxAmountRequired ${terms.maxAmountRequired}`,
    );
  }
  let directoryPrice: bigint | null = null;
  try {
    directoryPrice = usdgToAtomic(service.price);
  } catch {
    reject("amount-invalid", `directory price ${service.price} is not a valid USDG amount`);
  }
  if (termsAmount !== null && directoryPrice !== null && termsAmount > directoryPrice) {
    reject(
      "amount-over-directory-price",
      `maxAmountRequired ${terms.maxAmountRequired} exceeds directory price ${service.price} USDG`,
    );
  }
  if (termsAmount !== null && termsAmount > config.maxBudgetAtomic) {
    reject(
      "amount-over-budget",
      `maxAmountRequired ${terms.maxAmountRequired} exceeds per-call budget ${config.maxBudgetAtomic}`,
    );
  }

  // 8. validAfter must be 0; validBefore must be in the future and short-lived.
  const validAfter = parseUnixSeconds(authorization.validAfter);
  if (validAfter === null || validAfter !== 0) {
    reject("valid-after-not-zero", `validAfter ${authorization.validAfter} is not 0`);
  }
  const validBefore = parseUnixSeconds(authorization.validBefore);
  if (validBefore === null) {
    reject("valid-before-invalid", `validBefore ${authorization.validBefore} is not a unix timestamp`);
  } else if (validBefore <= now) {
    reject("valid-before-expired", `validBefore ${validBefore} is already past (now ${now})`);
  } else if (validBefore - now > maxLifetime) {
    reject(
      "valid-before-too-long",
      `validBefore ${validBefore} is ${validBefore - now}s ahead, over the ${maxLifetime}s limit`,
    );
  }

  // 9. Nonce must be the exact nonce Stoa issued, well-formed and non-zero.
  if (!NONCE_RE.test(terms.nonce) || terms.nonce.toLowerCase() === ZERO_NONCE) {
    reject("nonce-invalid", `terms nonce ${terms.nonce} is not a non-zero bytes32 value`);
  }
  if (!NONCE_RE.test(authorization.nonce) || authorization.nonce.toLowerCase() === ZERO_NONCE) {
    reject("nonce-invalid", `authorization nonce ${authorization.nonce} is not a non-zero bytes32 value`);
  }
  if (terms.nonce.toLowerCase() !== authorization.nonce.toLowerCase()) {
    reject("nonce-mismatch", `authorization nonce differs from the nonce Stoa issued`);
  }

  // 10. Resource is REQUIRED and must be the directory endpoint.
  // A missing resource used to be skipped (fail-open): a seller could
  // omit it and get terms for a different service past the guard.
  if (terms.resource === undefined) {
    reject("resource-mismatch", `terms resource is missing; expected directory endpoint ${service.endpoint}`);
  } else if (terms.resource !== service.endpoint) {
    reject("resource-mismatch", `terms resource ${terms.resource} differs from directory endpoint ${service.endpoint}`);
  }
  if (terms.scheme !== undefined && terms.scheme !== "exact") {
    reject("scheme-mismatch", `x402 scheme ${terms.scheme} is not exact`);
  }
  if (terms.x402Version !== undefined && terms.x402Version !== 1) {
    reject("x402-version-mismatch", `x402 version ${terms.x402Version} is not 1`);
  }

  if (reasons.length > 0) {
    return { ok: false, reasons };
  }
  // Every check passed: hand back the canonical authorization so the
  // caller signs exactly what was validated — same values, normalized
  // spelling (lowercase addresses, decimal strings, "0" validAfter).
  return {
    ok: true,
    reasons: [],
    canonicalAuthorization: {
      from: authorization.from.toLowerCase(),
      to: authorization.to.toLowerCase(),
      value: authValue!.toString(),
      validAfter: "0",
      validBefore: String(validBefore!),
      nonce: authorization.nonce.toLowerCase(),
    },
  };
}

/** Convenience: true when the payment may be signed. */
export function maySign(input: GuardInput, config: GuardConfig): boolean {
  return validatePayment(input, config).ok;
}
