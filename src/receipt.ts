/**
 * Receipt + replay proof.
 *
 * After `payFetch` succeeds, the caller should store the receipt and
 * prove that the same payment cannot buy a second call. Stoa's verify
 * endpoint is the judge:
 *
 *   GET /api/v1/services/verify?service=<id>&pay=<X-Stoa-Pay header>&consume=<0|1>
 *
 * Verified live 1 Dec 2026 (dummy payment, nothing paid):
 * - an unpaid stoa3009 header answers `{"paid":false,"why":"not paid yet"}`.
 * - a malformed pay link answers `{"error":"pay: not a Stoa Pay link ..."}`.
 *
 * Per the docs, with `consume=1` the first paid check marks the payment
 * as used (`accept: true`); every later check answers
 * `used: true, accept: false`, so one payment buys one call.
 *
 * `proveReplay` is non-destructive by default: it checks with
 * `consume=0`. If the seller already consumed the payment when it served
 * the call (the normal path), that single check already shows
 * `used: true, accept: false`. A paid-but-unconsumed payment only gets
 * consumed when the caller explicitly opts in (`allowConsume: true`);
 * consuming burns the payment, so it must never happen by surprise.
 * An unpaid payment can never produce a replay proof.
 */

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { FetchLike, PaymentReceipt } from "./payFetch.js";

export const STOA_VERIFY_URL = "https://stoadex.com/api/v1/services/verify";

export interface VerifyResult {
  paid: boolean;
  accept?: boolean;
  used?: boolean;
  why?: string;
  error?: string;
}

/** Parse an `X-Stoa-Pay` header, or null when it is not well-formed. */
export function parseStoaHeader(
  header: string,
): { serviceId: string; paymentId: string; block: number; payer: string } | null {
  const m = /^stoa3009:([^:]+):([^:]+):(\d+):(.+)$/.exec(header.trim());
  if (!m) return null;
  return { serviceId: m[1], paymentId: m[2], block: Number(m[3]), payer: m[4] };
}

export async function checkPayment(
  serviceId: string,
  payHeader: string,
  consume: 0 | 1,
  fetchImpl: FetchLike = fetch,
): Promise<VerifyResult> {
  const url =
    `${STOA_VERIFY_URL}?service=${encodeURIComponent(serviceId)}` +
    `&pay=${encodeURIComponent(payHeader)}&consume=${consume}`;
  const res = await fetchImpl(url, { method: "GET" });
  if (!res.ok) {
    throw new Error(`Stoa verify failed: HTTP ${res.status}`);
  }
  let body: VerifyResult;
  try {
    body = (await res.json()) as VerifyResult;
  } catch {
    throw new Error("Stoa verify returned a non-JSON response");
  }
  if (body.error) throw new Error(`Stoa verify error: ${body.error}`);
  return body;
}

export interface ReplayProof {
  replayed: boolean;
  /** Every verify answer observed, in order. */
  checks: VerifyResult[];
  /** Human-readable summary for the README / submission. */
  summary: string;
}

/**
 * Prove one payment buys exactly one call. Returns a proof when the
 * payment is shown used and no longer accepted; throws when the payment
 * was never paid (there is nothing to replay).
 *
 * The header is bound to the receipt first: a seller-supplied header
 * naming a different service or paymentId must not produce a proof
 * for this receipt. `paid` is required — `{paid:false, used:true}`
 * is not a proof of anything.
 */
export async function proveReplay(
  receipt: PaymentReceipt,
  fetchImpl: FetchLike = fetch,
  options: { allowConsume?: boolean } = {},
): Promise<ReplayProof> {
  const parsed = parseStoaHeader(receipt.header);
  if (!parsed) {
    throw new Error(`cannot prove replay: receipt header is not a stoa3009 header`);
  }
  if (parsed.serviceId !== receipt.serviceId || parsed.paymentId.toLowerCase() !== receipt.paymentId.toLowerCase()) {
    throw new Error(
      `cannot prove replay: header names ${parsed.serviceId}/${parsed.paymentId}, receipt is ${receipt.serviceId}/${receipt.paymentId}`,
    );
  }
  const first = await checkPayment(receipt.serviceId, receipt.header, 0, fetchImpl);
  if (first.paid !== true) {
    throw new Error(
      `cannot prove replay: payment ${receipt.paymentId} is not paid (${first.why ?? "unknown"})`,
    );
  }
  if (first.used === true && first.accept === false) {
    return {
      replayed: true,
      checks: [first],
      summary: `payment ${receipt.paymentId} already used, second use refused (used=true, accept=false)`,
    };
  }
  // Payment is paid but not yet consumed. Consuming burns it, so this
  // only happens with an explicit opt-in.
  if (!options.allowConsume) {
    return {
      replayed: false,
      checks: [first],
      summary: `payment ${receipt.paymentId} is paid but not yet consumed; re-run with allowConsume to consume it once and prove replay`,
    };
  }
  const consumed = await checkPayment(receipt.serviceId, receipt.header, 1, fetchImpl);
  const again = await checkPayment(receipt.serviceId, receipt.header, 0, fetchImpl);
  if (again.used === true && again.accept === false) {
    return {
      replayed: true,
      checks: [first, consumed, again],
      summary: `payment ${receipt.paymentId} consumed once, second use refused (used=true, accept=false)`,
    };
  }
  return {
    replayed: false,
    checks: [first, consumed, again],
    summary: `payment ${receipt.paymentId} did not show as used after consuming (last: ${JSON.stringify(again)})`,
  };
}

export interface ServiceReplayProof {
  /** True when the service refused the reused header (HTTP 402). */
  replayed: boolean;
  status: number;
  body: string;
}

/**
 * Stronger replay proof than `/verify`: send the SAME header to the
 * service endpoint again and show the service itself refuses it.
 * `/verify` proves Stoa's records; this proves the seller will not
 * serve a second call for the same payment.
 */
export async function proveReplayAtService(
  receipt: PaymentReceipt,
  url: string,
  fetchImpl: FetchLike = fetch,
): Promise<ServiceReplayProof> {
  const headers = new Headers();
  headers.set("X-Stoa-Pay", receipt.header);
  const res = await fetchImpl(url, {
    method: "GET",
    headers,
    signal: AbortSignal.timeout(30_000),
    redirect: "manual",
  });
  const body = (await res.text()).slice(0, 200);
  return { replayed: res.status === 402, status: res.status, body };
}

const PAYMENT_ID_RE = /^[0-9a-fA-F]{16}$/;

export interface StoredReceipt {
  version: 1;
  savedAt: string;
  receipt: PaymentReceipt;
  replayProof?: ReplayProof;
  /** Short summary of the service response (never the full body). */
  resultSummary?: string;
}

export async function saveReceipt(
  dir: string,
  stored: StoredReceipt,
): Promise<string> {
  const paymentId = stored.receipt.paymentId;
  if (!PAYMENT_ID_RE.test(paymentId)) {
    throw new Error(`refusing to save receipt with paymentId ${paymentId}`);
  }
  await mkdir(dir, { recursive: true });
  const path = join(dir, `${paymentId.toLowerCase()}.json`);
  const content = JSON.stringify(stored, null, 2) + "\n";
  try {
    // Never blindly overwrite: a seller-chosen paymentId colliding
    // with an existing receipt must not silently replace it.
    await writeFile(path, content, { encoding: "utf8", flag: "wx" });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    const existing = await loadReceipt(dir, paymentId);
    if (existing.receipt.txHash.toLowerCase() !== stored.receipt.txHash.toLowerCase()) {
      throw new Error(
        `refusing to overwrite receipt ${paymentId}: existing txHash ${existing.receipt.txHash} differs from ${stored.receipt.txHash}`,
      );
    }
    // Same payment, same tx — this is an update (e.g. adding the
    // replay proof), which is safe to write.
    await writeFile(path, content, "utf8");
  }
  return path;
}

export async function loadReceipt(dir: string, paymentId: string): Promise<StoredReceipt> {
  if (!PAYMENT_ID_RE.test(paymentId)) {
    throw new Error(`refusing to load receipt with paymentId ${paymentId}`);
  }
  const path = join(dir, `${paymentId.toLowerCase()}.json`);
  const raw = await readFile(path, "utf8");
  let parsed: StoredReceipt;
  try {
    parsed = JSON.parse(raw) as StoredReceipt;
  } catch {
    throw new Error(`receipt at ${path} is not valid JSON`);
  }
  if (parsed.version !== 1) {
    throw new Error(`receipt at ${path} has unsupported version ${parsed.version}`);
  }
  if (!parsed.receipt || !parsed.receipt.paymentId || !parsed.receipt.txHash) {
    throw new Error(`receipt at ${path} is missing required fields`);
  }
  if (parsed.receipt.paymentId.toLowerCase() !== paymentId.toLowerCase()) {
    throw new Error(`receipt at ${path} does not match paymentId ${paymentId}`);
  }
  return parsed;
}
