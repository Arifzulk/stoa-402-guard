/**
 * payFetch — a drop-in fetch wrapper that pays a Stoa agent service
 * gaslessly, safely.
 *
 * Flow, following Stoa's live 402 shape (verified 1 Dec 2026 against the
 * example service `ed1bd215`):
 *
 * 1. Fetch the service endpoint. A paid service answers 402 with an
 *    `accepts` array carrying one x402 entry: network, asset, payTo,
 *    maxAmountRequired, a fresh nonce, and an EIP-712 `sign` block whose
 *    `header` template is `stoa3009:<serviceId>:<paymentId>:<block>:<payer>`.
 *    The called URL must be the directory endpoint itself (same origin
 *    and path) — a seller URL that merely returns the right payTo does
 *    not buy the directory service. There is no `buy`-URL fallback:
 *    following a seller-supplied URL is an SSRF hole.
 * 2. Resolve the service from the Stoa directory (supplied by the caller
 *    or fetched from `GET /api/v1/services`) and run the 402 Guard
 *    (`validatePayment`) against the terms. A guard refusal stops here:
 *    nothing is signed, nothing is submitted.
 * 3. Validate the `X-Stoa-Pay` header template BEFORE signing — its
 *    serviceId must be this service, its paymentId 16 hex chars, its
 *    payer this payer. Signing first and discovering a broken template
 *    afterwards would leave money spent with no usable proof.
 * 4. Build the `TransferWithAuthorization` (validAfter 0, validBefore
 *    now + a short window, default 15 minutes, never over 1 hour) and
 *    ask the caller's signer for v/r/s. This library never holds a key.
 * 5. Ask the caller's submitter to put `transferWithAuthorization` on
 *    chain (the caller's runner or a relayer pays the gas — that is what
 *    makes the payment gasless for the payer). The submitter must wait
 *    for confirmation before returning, so the retry does not race an
 *    unmined transaction.
 * 6. Retry the original request with the `X-Stoa-Pay` header and return
 *    the service's response, plus a receipt for the caller to store.
 *    The receipt is also handed to `onPayment` right after submission,
 *    so a failed retry never loses the proof that money moved.
 *
 * The signer and submitter are injected by the caller on purpose: this
 * library must work with any wallet (viem, ethers, a hardware signer,
 * an MPC service) and must never see a private key.
 */

import {
  MAX_VALID_BEFORE_SECONDS,
  STOA_NETWORK,
  validatePayment,
  type DirectoryService,
  type Eip712Domain,
  type GuardReasonCode,
  type TransferAuthorization,
  type X402Terms,
} from "./guard.js";

export interface Signature {
  v: number;
  r: string;
  s: string;
}

export type Signer = (
  authorization: TransferAuthorization,
  domain: Eip712Domain,
) => Promise<Signature>;

export interface Submission {
  txHash: string;
  blockNumber?: number;
}

export type Submitter = (
  authorization: TransferAuthorization,
  domain: Eip712Domain,
  signature: Signature,
) => Promise<Submission>;

export type FetchLike = (
  url: string,
  init?: RequestInit,
) => Promise<Response>;

export interface PayFetchConfig {
  /** Hard per-call spending cap in USDG atomic units (6 decimals). */
  maxBudgetAtomic: bigint;
  /** Authorization lifetime in seconds. Default 900 (15 min), max 3600. */
  validBeforeSeconds?: number;
  /** Payer wallet address that signs the authorization. */
  payerAddress: string;
}

export interface PayFetchDeps {
  fetchImpl?: FetchLike;
  /** Directory entry for the service, or a fetcher for it. */
  service: DirectoryService | (() => Promise<DirectoryService>);
  signer: Signer;
  submitter: Submitter;
  config: PayFetchConfig;
  nowUnixSeconds?: number;
  /**
   * Called with the receipt immediately after the payment is submitted,
   * before the retry. Without this, a retry that still answers 402
   * would leave the caller with no txHash for money already spent.
   */
  onPayment?: (receipt: PaymentReceipt) => void;
  /**
   * How many times to retry the paid call while the seller still
   * answers 402 (default 3). Retries reuse the SAME header — they
   * poll for the payment to register, they never pay again.
   */
  retryAttempts?: number;
  /** Delay between paid retries in ms (default 1500). Tests use 0. */
  retryDelayMs?: number;
}

export interface PaymentReceipt {
  serviceId: string;
  paymentId: string;
  block: number;
  payer: string;
  payTo: string;
  amountAtomic: string;
  txHash: string;
  header: string;
  /** The exact terms that passed the guard — store with the receipt. */
  terms: X402Terms;
}

export interface PayFetchResult {
  response: Response;
  receipt: PaymentReceipt | null;
}

export class GuardRefusedError extends Error {
  readonly reasons: { code: GuardReasonCode; message: string }[];
  constructor(reasons: { code: GuardReasonCode; message: string }[]) {
    super(
      `402 Guard refused to sign: ${reasons.map((r) => r.code).join(", ")}`,
    );
    this.name = "GuardRefusedError";
    this.reasons = reasons;
  }
}

export class PaymentNotAcceptedError extends Error {
  readonly status: number;
  /** The on-chain payment that was made, if any — money may move even
   * when the seller still answers 402, so this must never be lost. */
  readonly txHash?: string;
  constructor(status: number, body: string, txHash?: string) {
    super(
      `service still refused payment (HTTP ${status}): ${body.slice(0, 200)}` +
        (txHash ? ` (payment already submitted: ${txHash})` : ""),
    );
    this.name = "PaymentNotAcceptedError";
    this.status = status;
    this.txHash = txHash;
  }
}

export class PaymentTermsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PaymentTermsError";
  }
}

/**
 * Thrown by a submitter when the transaction may already be on-chain
 * (broadcast, then confirmation failed). Carries the txHash so the
 * caller can check the chain instead of paying again with a fresh
 * nonce. Submitters must throw this (or any error with a `txHash`
 * field) rather than a bare error after broadcasting.
 */
export class PaymentSubmissionError extends Error {
  readonly txHash: string;
  constructor(message: string, txHash: string) {
    super(message);
    this.name = "PaymentSubmissionError";
    this.txHash = txHash;
  }
}

/** One entry of a 402 `accepts` array, as Stoa returns it live. */
export interface AcceptEntry extends X402Terms {
  maxTimeoutSeconds?: number;
  extra?: { name?: string; version?: string };
  sign: {
    domain: Eip712Domain;
    primaryType: string;
    message: {
      from: string;
      to: string;
      value: string;
      validAfter: string | number;
      validBefore: string | number;
      nonce: string;
    };
  };
  submit?: string;
  header?: { "X-Stoa-Pay": string };
}

interface FourOhTwoBody {
  accepts?: AcceptEntry[];
  x402?: AcceptEntry;
  price?: string;
  header?: string;
}

const PAYMENT_ID_RE = /^[0-9a-fA-F]{16}$/;
const MAX_BODY_BYTES = 1_000_000;

function parseHeaderTemplate(
  template: string | undefined,
  payer: string,
): { serviceId: string; paymentId: string; block: number; header: string } | null {
  if (!template) return null;
  // stoa3009:<serviceId>:<paymentId>:<block>:<payer address>
  const m = /^stoa3009:([^:]+):([^:]+):(\d+):(.+)$/.exec(template.trim());
  if (!m) return null;
  return {
    serviceId: m[1],
    paymentId: m[2],
    block: Number(m[3]),
    header: template.replace(/<payer address>/i, payer).replace(/<payer>/i, payer),
  };
}

/** The header template must name this service, this payer, and a
 * well-formed paymentId — checked BEFORE signing, never after. */
function validateHeaderTemplate(
  template: string | undefined,
  serviceId: string,
  payer: string,
): { paymentId: string; block: number; header: string } {
  const parsed = parseHeaderTemplate(template, payer);
  if (!parsed) {
    throw new PaymentTermsError("402 response carries no usable X-Stoa-Pay header template");
  }
  if (parsed.serviceId !== serviceId) {
    throw new PaymentTermsError(
      `header template names service ${parsed.serviceId}, not ${serviceId}`,
    );
  }
  if (!PAYMENT_ID_RE.test(parsed.paymentId)) {
    throw new PaymentTermsError(`header template paymentId ${parsed.paymentId} is not 16 hex chars`);
  }
  if (!Number.isSafeInteger(parsed.block) || parsed.block <= 0) {
    throw new PaymentTermsError(`header template block ${parsed.block} is not a positive number`);
  }
  const payerInHeader = parsed.header.split(":").pop() ?? "";
  if (payerInHeader.toLowerCase() !== payer.toLowerCase()) {
    throw new PaymentTermsError("header template payer does not match the payer address");
  }
  return { paymentId: parsed.paymentId, block: parsed.block, header: parsed.header };
}

async function readJson(response: Response): Promise<unknown> {
  const text = await response.text();
  if (text.length > MAX_BODY_BYTES) {
    throw new PaymentTermsError(`402 response body exceeds ${MAX_BODY_BYTES} bytes`);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new PaymentTermsError(`402 response is not JSON: ${text.slice(0, 200)}`);
  }
}

function assertSafeIPv4(host: string): void {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(host);
  if (!m) return;
  const a = Number(m[1]);
  const b = Number(m[2]);
  const bad =
    a === 0 || // 0.0.0.0/8 "this network"
    a === 10 || // 10/8 private
    a === 127 || // 127/8 loopback
    (a === 100 && b >= 64 && b <= 127) || // 100.64/10 CGNAT
    (a === 169 && b === 254) || // 169.254/16 link-local (cloud metadata)
    (a === 172 && b >= 16 && b <= 31) || // 172.16/12 private
    (a === 192 && b === 168) || // 192.168/16 private
    (a === 192 && b === 0) || // 192.0.0.0/24 IETF protocol assignments
    a >= 224; // 224/4 multicast + 240/4 reserved
  if (bad) {
    throw new PaymentTermsError(`refusing to fetch a private/loopback URL: ${host}`);
  }
}

/**
 * A URL is safe to fetch only over public HTTPS, never to a private /
 * loopback / link-local host (SSRF: cloud metadata at 169.254.169.254,
 * localhost services). IP rules apply ONLY to IP literals: the old
 * code ran `startsWith("fc")` on the raw hostname, which both missed
 * bracketed IPv6 (`[fc00::1]`) and blocked real domains like
 * `fdic.gov` and `fcbarcelona.com`. DNS rebinding can still point a
 * public name at a private address; the directory endpoint is the only
 * URL that ever needs fetching here, and it is a well-known public host.
 */
export function assertSafeUrl(raw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new PaymentTermsError(`not a valid URL: ${raw}`);
  }
  if (parsed.protocol !== "https:") {
    throw new PaymentTermsError(`URL must be https: ${raw}`);
  }
  const rawHost = parsed.hostname.toLowerCase();
  // IPv6 literals arrive bracketed: "[fc00::1]". Strip the brackets
  // before any prefix check, or every IPv6 rule silently misses.
  const host =
    rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  if (host === "localhost" || host.endsWith(".localhost")) {
    throw new PaymentTermsError(`refusing to fetch a private/loopback URL: ${raw}`);
  }
  if (host.includes(":")) {
    // IPv6 literal. IPv4-mapped addresses arrive in hex form from the
    // URL parser: "::ffff:127.0.0.1" serializes to "::ffff:7f00:1".
    // Decode the last 32 bits back to a dotted quad and check them.
    const mapped = /^::ffff:(.+)$/.exec(host);
    if (mapped) {
      const tail = mapped[1];
      if (tail.includes(".")) {
        assertSafeIPv4(tail);
      } else {
        const parts = tail.split(":");
        const hi = parseInt(parts[parts.length - 2] ?? "", 16);
        const lo = parseInt(parts[parts.length - 1] ?? "", 16);
        if (Number.isInteger(hi) && Number.isInteger(lo)) {
          assertSafeIPv4(`${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`);
        }
      }
    }
    const bad =
      host === "::" || // unspecified
      host === "::1" || // loopback
      host.startsWith("fe8") || // fe80::/10 link-local (fe80–febf)
      host.startsWith("fe9") ||
      host.startsWith("fea") ||
      host.startsWith("feb") ||
      host.startsWith("fc") || // fc00::/7 unique-local
      host.startsWith("fd") ||
      host.startsWith("ff") || // ff00::/8 multicast
      host.startsWith("100:"); // 100::/64 discard
    if (bad) {
      throw new PaymentTermsError(`refusing to fetch a private/loopback URL: ${raw}`);
    }
    return parsed;
  }
  assertSafeIPv4(host);
  return parsed;
}

function normalizePath(path: string): string {
  return path.length > 1 && path.endsWith("/") ? path.slice(0, -1) : path;
}

/** The called URL must be the directory endpoint: same origin, same path
 * (query strings may differ — e.g. ?token=...). A seller host that
 * returns the right payTo does not buy the directory service. */
export function assertEndpointUrl(url: string, endpoint: string): void {
  const called = assertSafeUrl(url);
  const expected = assertSafeUrl(endpoint);
  if (
    called.origin !== expected.origin ||
    normalizePath(called.pathname) !== normalizePath(expected.pathname)
  ) {
    throw new PaymentTermsError(
      `called URL ${called.origin}${called.pathname} is not the directory endpoint ${expected.origin}${expected.pathname}`,
    );
  }
}

/** Pick the x402 entry that matches this chain and scheme. A 402 can
 * carry several entries; taking `accepts[0]` blindly could sign terms
 * for the wrong network. Falls back to the first entry when none
 * matches — the guard still rejects it before any signing. */
function selectAccept(body: FourOhTwoBody): AcceptEntry | null {
  const list =
    Array.isArray(body.accepts) && body.accepts.length > 0
      ? body.accepts
      : body.x402
        ? [body.x402]
        : [];
  if (list.length === 0) return null;
  return (
    list.find(
      (a) => a.network === STOA_NETWORK && (a.scheme === undefined || a.scheme === "exact"),
    ) ?? list[0]
  );
}

export interface PaymentTermsResult {
  /** The first response, returned untouched when it is not a 402. */
  response: Response;
  /** The selected x402 entry, or null when the response is not a 402. */
  accept: AcceptEntry | null;
}

/**
 * Fetch payment terms the same way everywhere: bind the URL to the
 * directory endpoint, no redirects, 30s timeout, no seller-supplied
 * URL is ever followed. Used by `payFetchWithReceipt` and by the MCP
 * `prepare_guarded_payment` tool — one code path, not two.
 */
export async function fetchPaymentTerms(
  url: string,
  service: DirectoryService,
  fetchImpl: FetchLike,
  init?: RequestInit,
): Promise<PaymentTermsResult> {
  assertEndpointUrl(url, service.endpoint);
  const first = await fetchImpl(url, {
    ...init,
    signal: AbortSignal.timeout(30_000),
    redirect: "manual",
  });
  if (first.status !== 402) {
    return { response: first, accept: null };
  }
  const body = (await readJson(first)) as FourOhTwoBody;
  const accept = selectAccept(body);
  if (!accept) {
    throw new PaymentTermsError("402 response carries no x402 payment terms");
  }
  if (!accept.sign?.domain) {
    throw new PaymentTermsError("402 response carries no EIP-712 sign domain");
  }
  return { response: first, accept };
}

export async function payFetchWithReceipt(
  url: string,
  init: RequestInit | undefined,
  deps: PayFetchDeps,
): Promise<PayFetchResult> {
  const fetchImpl: FetchLike =
    deps.fetchImpl ?? ((u, i) => fetch(u, i));
  const now = deps.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  const lifetime = Math.min(
    deps.config.validBeforeSeconds ?? 900,
    MAX_VALID_BEFORE_SECONDS,
  );

  // 0. Resolve the directory service FIRST (independent truth, never
  // the 402) and bind the called URL to its endpoint. A seller host
  // that answers 402 with the right payTo must not be payable.
  const service =
    typeof deps.service === "function" ? await deps.service() : deps.service;

  const fetchTimeout = { signal: AbortSignal.timeout(30_000), redirect: "manual" as const };
  // 1. Fetch terms through the shared, SSRF-safe path. There is no
  // `buy` fallback: following a seller-supplied URL is an SSRF hole
  // (it can point at 169.254.169.254 or localhost, and its body would
  // leak into errors). A non-402 answer passes through untouched.
  const termsResult = await fetchPaymentTerms(url, service, fetchImpl, init);
  if (!termsResult.accept) {
    return { response: termsResult.response, receipt: null };
  }
  const accept = termsResult.accept;

  const terms: X402Terms = {
    network: accept.network,
    asset: accept.asset,
    payTo: accept.payTo,
    maxAmountRequired: accept.maxAmountRequired,
    nonce: accept.nonce,
    resource: accept.resource,
    scheme: accept.scheme,
    x402Version: accept.x402Version,
  };

  const authorization: TransferAuthorization = {
    from: deps.config.payerAddress,
    to: accept.payTo,
    value: accept.maxAmountRequired,
    validAfter: "0",
    validBefore: String(now + lifetime),
    nonce: accept.nonce,
  };

  // 3. Guard — the only gate between the terms and the signature.
  const guard = validatePayment(
    { service, terms, domain: accept.sign.domain, authorization, nowUnixSeconds: now },
    { maxBudgetAtomic: deps.config.maxBudgetAtomic },
  );
  if (!guard.ok) {
    throw new GuardRefusedError(guard.reasons);
  }

  // 4. Validate the header template BEFORE signing. A missing or
  // spoofed template used to be discovered only after money moved.
  const { paymentId, block, header } = validateHeaderTemplate(
    accept.header?.["X-Stoa-Pay"],
    service.id,
    deps.config.payerAddress,
  );

  // 5. Sign (caller-owned key) and submit (caller-owned runner/relayer).
  // The submitter must wait for confirmation, so the retry below does
  // not race an unmined transaction. Sign the guard's canonical
  // authorization — exactly what was validated, normalized spelling —
  // never the seller's raw object.
  const toSign = guard.canonicalAuthorization ?? authorization;
  const signature = await deps.signer(toSign, accept.sign.domain);
  let submission: Submission;
  try {
    submission = await deps.submitter(toSign, accept.sign.domain, signature);
  } catch (e) {
    // A submitter that broadcast the transaction and then failed
    // (timeout, RPC error) must surface the txHash: the money may
    // already be moving, and a caller that re-signs with a fresh nonce
    // would pay twice. Submitters should throw SubmissionError, but
    // any error carrying a txHash is honored here.
    const txHash = (e as { txHash?: unknown }).txHash;
    if (typeof txHash === "string" && txHash.length > 0) {
      throw new PaymentSubmissionError(
        `payment may have been submitted but confirmation failed: ${txHash}`,
        txHash,
      );
    }
    throw e;
  }

  const receipt: PaymentReceipt = {
    serviceId: service.id,
    paymentId,
    // The block from the validated header template — the one the
    // seller checks — not the mined block, which may differ.
    block,
    payer: deps.config.payerAddress,
    payTo: accept.payTo,
    amountAtomic: accept.maxAmountRequired,
    txHash: submission.txHash,
    header,
    terms,
  };
  // Hand the caller the proof immediately: if the retry still answers
  // 402, the money is spent either way and the txHash must survive.
  deps.onPayment?.(receipt);

  // 6. Retry with proof of payment. `new Headers` preserves Headers
  // instances and tuple arrays; a plain spread used to drop them.
  // The seller may need a moment to see the payment on-chain, so the
  // paid call is polled a few times with the SAME header — polling,
  // never a second payment.
  const retryHeaders = new Headers(init?.headers);
  retryHeaders.set("X-Stoa-Pay", header);
  const retryInit: RequestInit = {
    ...init,
    ...fetchTimeout,
    headers: retryHeaders,
  };
  const attempts = deps.retryAttempts ?? 3;
  const delayMs = deps.retryDelayMs ?? 1500;
  let response: Response | null = null;
  for (let attempt = 0; attempt < attempts; attempt++) {
    response = await fetchImpl(url, retryInit);
    if (response.status !== 402) break;
    if (attempt < attempts - 1 && delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  if (!response || response.status === 402) {
    const text = response ? await response.text() : "";
    throw new PaymentNotAcceptedError(response?.status ?? 402, text, submission.txHash);
  }

  return { response, receipt };
}

/** Drop-in `fetch`: returns the service response, paying first if asked. */
export async function payFetch(
  url: string,
  init: RequestInit | undefined,
  deps: PayFetchDeps,
): Promise<Response> {
  const { response } = await payFetchWithReceipt(url, init, deps);
  return response;
}
