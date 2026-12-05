/**
 * viem signer + submitter for the MCP server and demos.
 *
 * Only used in a process the user starts locally with their own key.
 * The library core (`guard`, `payFetch`) never imports this file and
 * never sees a private key.
 *
 * - Signer: EIP-712 `TransferWithAuthorization` for USDG on Robinhood
 *   Chain (Global Dollar v1, chainId 4663).
 * - Submitter: `USDG.transferWithAuthorization(...)` via the wallet
 *   that owns this instance. For the bounty, the submitter MUST be a
 *   separate relayer wallet: a payment only counts as gasless when
 *   the transaction sender differs from the payer. Pre-flight checks
 *   (nonce unused, payer balance) run before broadcasting, and the
 *   receipt must carry the USDG `AuthorizationUsed` event.
 */

import {
  createPublicClient,
  createWalletClient,
  http,
  keccak256,
  parseSignature,
  toHex,
  type Account,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { ROBINHOOD_CHAIN_ID, USDG_ADDRESS, USDG_TOKEN_NAME, USDG_TOKEN_VERSION } from "./guard.js";
import type { Eip712Domain, TransferAuthorization } from "./guard.js";
import { PaymentSubmissionError, type Signature, type Submission } from "./payFetch.js";

export const ROBINHOOD_CHAIN = {
  id: 4663,
  name: "Robinhood Chain",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  // Verified live 5 Dec 2026: eth_chainId returns 0x1237 (4663).
  // The old default (rpc.robinhoodchain.io) never answered and is
  // also not what the other entries use.
  rpcUrls: { default: { http: ["https://rpc.mainnet.chain.robinhood.com"] } },
} as const;

const USDG_ABI = [
  {
    name: "transferWithAuthorization",
    type: "function",
    stateMutability: "nonpayable",
    inputs: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
      { name: "v", type: "uint8" },
      { name: "r", type: "bytes32" },
      { name: "s", type: "bytes32" },
    ],
    outputs: [],
  },
  {
    name: "authorizationState",
    type: "function",
    stateMutability: "view",
    inputs: [
      { name: "authorizer", type: "address" },
      { name: "nonce", type: "bytes32" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    name: "balanceOf",
    type: "function",
    stateMutability: "view",
    inputs: [{ name: "owner", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
] as const;

/** keccak256("AuthorizationUsed(address,bytes32)") — computed, not pasted. */
export const AUTHORIZATION_USED_TOPIC = keccak256(toHex("AuthorizationUsed(address,bytes32)"));

export interface PreflightClient {
  readContract(args: {
    address: `0x${string}`;
    abi: readonly unknown[];
    functionName: string;
    args: readonly unknown[];
  }): Promise<unknown>;
}

/**
 * Pre-flight checks, run BEFORE broadcasting: refuse when the nonce
 * was already used (the transaction would revert) or the payer lacks
 * the USDG (ditto). Both reads are free; a revert costs gas.
 */
export async function checkAuthorizationPreflight(
  client: PreflightClient,
  usdgAddress: string,
  authorization: TransferAuthorization,
): Promise<void> {
  const [alreadyUsed, balance] = await Promise.all([
    client.readContract({
      address: usdgAddress as `0x${string}`,
      abi: USDG_ABI,
      functionName: "authorizationState",
      args: [authorization.from, authorization.nonce],
    }) as Promise<boolean>,
    client.readContract({
      address: usdgAddress as `0x${string}`,
      abi: USDG_ABI,
      functionName: "balanceOf",
      args: [authorization.from],
    }) as Promise<bigint>,
  ]);
  if (alreadyUsed) {
    throw new Error(
      `pre-flight refused: nonce ${authorization.nonce} was already used for ${authorization.from}`,
    );
  }
  if (balance < BigInt(authorization.value)) {
    throw new Error(
      `pre-flight refused: payer holds ${balance} atomic USDG, needs ${authorization.value}`,
    );
  }
}

export interface ReceiptLog {
  address: string;
  topics: readonly (string | null)[];
}

/**
 * True when the receipt carries the USDG `AuthorizationUsed` event —
 * proof the authorization itself was consumed, not just that some
 * transaction succeeded.
 */
export function hasAuthorizationUsedEvent(logs: readonly ReceiptLog[], usdgAddress: string): boolean {
  return logs.some(
    (log) =>
      log.address.toLowerCase() === usdgAddress.toLowerCase() &&
      log.topics[0]?.toLowerCase() === AUTHORIZATION_USED_TOPIC,
  );
}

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

export interface ViemWallet {
  account: Account;
  address: `0x${string}`;
  signer: (
    authorization: TransferAuthorization,
    domain: Eip712Domain,
  ) => Promise<Signature>;
  submitter: (
    authorization: TransferAuthorization,
    domain: Eip712Domain,
    signature: Signature,
  ) => Promise<Submission>;
}

export function createViemWallet(
  key: Hex,
  rpcUrl?: string,
  usdgAddress: string = USDG_ADDRESS,
): ViemWallet {
  const account = privateKeyToAccount(key);
  const chain = {
    ...ROBINHOOD_CHAIN,
    rpcUrls: { default: { http: [rpcUrl ?? ROBINHOOD_CHAIN.rpcUrls.default.http[0]] } },
  };
  const publicClient = createPublicClient({ chain, transport: http() });
  const walletClient = createWalletClient({ account, chain, transport: http() });

  const signer = async (
    authorization: TransferAuthorization,
    domain: Eip712Domain,
  ): Promise<Signature> => {
    // The signer checks its own inputs: signing an authorization for
    // someone else's `from` would make the relayer spend gas on a
    // transaction that reverts, and signing a foreign domain would
    // sign something the guard never validated.
    if (authorization.from.toLowerCase() !== account.address.toLowerCase()) {
      throw new Error(
        `signer refuses: authorization from ${authorization.from} is not this wallet ${account.address}`,
      );
    }
    if (
      domain.name !== USDG_TOKEN_NAME ||
      domain.version !== USDG_TOKEN_VERSION ||
      Number(domain.chainId) !== ROBINHOOD_CHAIN_ID ||
      domain.verifyingContract.toLowerCase() !== usdgAddress.toLowerCase()
    ) {
      throw new Error("signer refuses: EIP-712 domain is not USDG on Robinhood Chain");
    }
    const hex = await walletClient.signTypedData({
      account,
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
    });
    const { v, r, s } = parseSignature(hex);
    return { v: Number(v), r, s };
  };

  const submitter = async (
    authorization: TransferAuthorization,
    _domain: Eip712Domain,
    signature: Signature,
  ): Promise<Submission> => {
    // Pre-flight: refuse before spending gas when the nonce is spent
    // or the payer is short on USDG — both would revert on-chain.
    await checkAuthorizationPreflight(
      // viem's readContract is heavily overloaded; the cast only narrows
      // it to the two view calls the pre-flight makes.
      publicClient as unknown as PreflightClient,
      usdgAddress,
      authorization,
    );
    const txHash = await walletClient.writeContract({
      account,
      address: usdgAddress as `0x${string}`,
      abi: USDG_ABI,
      functionName: "transferWithAuthorization",
      args: [
        authorization.from as `0x${string}`,
        authorization.to as `0x${string}`,
        BigInt(authorization.value),
        BigInt(authorization.validAfter),
        BigInt(authorization.validBefore),
        authorization.nonce as `0x${string}`,
        signature.v,
        signature.r as `0x${string}`,
        signature.s as `0x${string}`,
      ],
      chain,
    });
    // Wait for confirmation before returning: a broadcast hash is not
    // a payment yet. Returning early made the retry race an unmined
    // transaction, look like a failure, and invite a second payment
    // with a fresh nonce. If confirmation itself fails (timeout, RPC
    // error), the txHash is carried on the error — the transaction may
    // already be on-chain, and losing the hash would invite a double
    // payment.
    let mined: {
      status: string;
      blockNumber: bigint;
      logs: readonly { address: string; topics: readonly (string | null)[] }[];
    };
    try {
      mined = await publicClient.waitForTransactionReceipt({ hash: txHash });
    } catch (e) {
      throw new PaymentSubmissionError(
        `transfer submitted (${txHash}) but confirmation failed: ${e instanceof Error ? e.message : String(e)}`,
        txHash,
      );
    }
    if (mined.status !== "success") {
      throw new PaymentSubmissionError(
        `transferWithAuthorization reverted on-chain (tx ${txHash})`,
        txHash,
      );
    }
    // The receipt must carry the USDG AuthorizationUsed event: proof
    // the authorization itself was consumed, not just that a
    // transaction landed.
    if (!hasAuthorizationUsedEvent(mined.logs as readonly ReceiptLog[], usdgAddress)) {
      throw new PaymentSubmissionError(
        `transfer succeeded but no AuthorizationUsed event in receipt (tx ${txHash})`,
        txHash,
      );
    }
    return { txHash, blockNumber: Number(mined.blockNumber) };
  };

  return { account, address: account.address, signer, submitter };
}

export interface RelayerSubmitterOptions {
  /**
   * Optional on-chain verification of the txHash the relayer returns.
   * Without it, a malicious or broken relayer's hash is trusted
   * blindly. Pass a function that waits for the receipt (e.g. from a
   * publicClient) — it should throw when the transaction reverts.
   */
  verifyTx?: (txHash: string) => Promise<unknown>;
  /** Fetch timeout in ms. Default 30_000. */
  timeoutMs?: number;
}

/** Submitter that posts a signed authorization to a relayer worker. */
export function createRelayerSubmitter(
  relayUrl: string,
  relayKey?: string,
  options: RelayerSubmitterOptions = {},
): (
  authorization: TransferAuthorization,
  domain: Eip712Domain,
  signature: Signature,
) => Promise<Submission> {
  const base = relayUrl.replace(/\/$/, "");
  const parsed = new URL(base);
  const isLocal =
    parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]";
  if (parsed.protocol !== "https:" && !isLocal) {
    throw new Error(`relayer URL must be https (got ${parsed.protocol}); the X-Relay-Key would travel in cleartext`);
  }
  return async (authorization, domain, signature) => {
    const res = await fetch(`${base}/relay`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(relayKey ? { "x-relay-key": relayKey } : {}),
      },
      body: JSON.stringify({ authorization, domain, signature }),
      signal: AbortSignal.timeout(options.timeoutMs ?? 30_000),
    });
    const body = (await res.json()) as { txHash?: string; error?: string; message?: string };
    if (!res.ok || !body.txHash) {
      throw new Error(`relayer refused: ${body.error ?? body.message ?? res.status}`);
    }
    if (options.verifyTx) {
      try {
        await options.verifyTx(body.txHash);
      } catch (e) {
        throw new PaymentSubmissionError(
          `relayer returned tx ${body.txHash} but on-chain verification failed: ${e instanceof Error ? e.message : String(e)}`,
          body.txHash,
        );
      }
    }
    return { txHash: body.txHash, blockNumber: (body as { blockNumber?: number }).blockNumber };
  };
}
