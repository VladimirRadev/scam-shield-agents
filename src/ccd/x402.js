// x402 on Concordium with the official @x402/concordium package ("exact" scheme on V1 sponsored transactions):
// the buyer signs a transfer that names the facilitator as sponsor; the facilitator checks it, adds the sponsor
// signature, submits it and waits for finality. The buyer pays no fee.
import { AccountAddress } from '@concordium/web-sdk';
import { CONCORDIUM_TESTNET_CAIP2, toConcordiumFacilitatorSigner } from '@x402/concordium';
import { ExactConcordiumScheme as ClientScheme } from '@x402/concordium/exact/client';
import { ExactConcordiumScheme as FacilitatorScheme } from '@x402/concordium/exact/facilitator';
import { decodePaymentRequiredHeader, decodePaymentSignatureHeader, encodePaymentRequiredHeader, encodePaymentResponseHeader, encodePaymentSignatureHeader } from '@x402/core/http';
import { GRPC } from '../config.js';

export const NETWORK = CONCORDIUM_TESTNET_CAIP2;

export function facilitator(account) {
  return new FacilitatorScheme({ signer: toConcordiumFacilitatorSigner(account.address, account.signKey, { host: GRPC.host, port: GRPC.port, useTls: true }) });
}

export function requirements({ payTo, microCcd, resource, description, feePayer }) {
  return { scheme: 'exact', network: NETWORK, payTo, amount: String(microCcd), asset: 'CCD', maxTimeoutSeconds: 300,
    extra: { feePayer }, resource, description, mimeType: 'application/json' };
}

/** The 402 answer: body and PAYMENT-REQUIRED header carry the same requirements. */
export function paymentRequired(res, reqs, error = 'payment required') {
  const body = { x402Version: 2, error, resource: { url: reqs.resource, description: reqs.description }, accepts: [reqs] };
  res.writeHead(402, { 'content-type': 'application/json', 'PAYMENT-REQUIRED': encodePaymentRequiredHeader(body) });
  res.end(JSON.stringify(body));
}

/**
 * Server side: decodes and verifies the PAYMENT-SIGNATURE header against OUR requirements (never the client's copy).
 * Returns { ok, payer, settle } where settle() submits the sponsored transaction and waits for finality.
 */
export async function verifyPayment(fac, header, reqs) {
  let payload;
  try { payload = decodePaymentSignatureHeader(header); } catch { return { ok: false, error: 'unreadable payment header' }; }
  const full = { ...payload, accepted: reqs, resource: { url: reqs.resource } };
  let v;
  try { v = await fac.verify(full, reqs); } catch (e) { return { ok: false, error: `payment verification failed: ${e.message}` }; }
  if (!v.isValid) return { ok: false, error: `payment invalid: ${v.invalidReason ?? 'unknown'}` };
  return {
    ok: true, payer: v.payer,
    settle: async () => {
      const s = await fac.settle(full, reqs);
      if (!s.success) throw new Error(`settlement failed: ${s.errorReason ?? 'unknown'}`);
      return s;
    },
  };
}

export const paymentResponseHeader = (settle) => encodePaymentResponseHeader(settle);

/**
 * Client side: fetch that answers one 402 with an x402 payment from `payer` ({address, signer}).
 * `approve(requirements)` runs before paying and may refuse (returns false) — this is where an agent checks the payee.
 */
export async function payingFetch(url, init, payer, approve = async () => true) {
  const first = await fetch(url, init);
  if (first.status !== 402) return { response: first, paid: false };
  const header = first.headers.get('PAYMENT-REQUIRED');
  const required = header ? decodePaymentRequiredHeader(header) : await first.json();
  const reqs = required.accepts?.find((a) => a.scheme === 'exact' && a.network === NETWORK);
  if (!reqs) throw new Error('no Concordium x402 option offered');
  const decision = await approve(reqs);
  if (decision !== true) return { response: null, paid: false, refused: decision, requirements: reqs };
  const client = new ClientScheme({ accountAddress: AccountAddress.fromBase58(payer.address), signer: payer.signer }, { grpcUrl: `${GRPC.host}:${GRPC.port}`, useTls: true });
  const partial = await client.createPaymentPayload(2, reqs);
  const payment = encodePaymentSignatureHeader({ ...partial, accepted: reqs, resource: { url: reqs.resource } });
  const second = await fetch(url, { ...init, headers: { ...(init?.headers ?? {}), 'PAYMENT-SIGNATURE': payment } });
  return { response: second, paid: second.ok, requirements: reqs };
}
