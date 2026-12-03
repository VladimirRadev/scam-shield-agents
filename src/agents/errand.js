// The buyer side ("Mira's errand agent"). Its own guards, independent of anything a seller or Scam Shield says:
// it pays Scam Shield only the pinned fee to the pinned account, pays a seller only up to a maximum the caller set,
// and only after a PAY verdict whose signature verifies against the Scam Shield key on chain and which was about
// exactly the address and amount being paid. It keeps its own copy of every verdict for later receipt checks.
import fs from 'node:fs';
import path from 'node:path';
import { AccountAddress } from '@concordium/web-sdk';
import { CAIP2, DEPLOYMENT_FILE, STATE_DIR } from '../config.js';
import { anchorFromTx } from '../ccd/anchor.js';
import { grpc } from '../ccd/chain.js';
import { prove } from '../ccd/va.js';
import { payingFetch } from '../ccd/x402.js';
import { verifyReceipt } from '../shield/log.js';
import { verifyVerdict } from '../shield/sign.js';
import { SHIELD_URL } from './catalog.js';

export const SERVICE_FEE_MICRO_CCD = '50000';

const notTestnetCcd = (reqs) => reqs.network !== CAIP2 || reqs.asset !== 'CCD' || !/^\d{1,30}$/.test(String(reqs.amount));

/** The x402 terms for a Scam Shield check: exactly 50,000 microCCD to the Scam Shield account of the deployment. */
export function approveServiceFee(reqs, shieldAddress) {
  if (reqs.network !== CAIP2) return `refused: network ${reqs.network} is not Concordium testnet`;
  if (reqs.asset !== 'CCD') return 'refused: the Scam Shield fee must be paid in CCD';
  if (reqs.payTo !== shieldAddress) return 'refused: the payee is not the Scam Shield account in the deployment file';
  if (reqs.amount !== SERVICE_FEE_MICRO_CCD) return `refused: the Scam Shield fee must be exactly ${SERVICE_FEE_MICRO_CCD} microCCD`;
  return true;
}

export function amountRefusal(reqs, maxMicroCcd) {
  if (notTestnetCcd(reqs)) return 'refused: only CCD on Concordium testnet is paid';
  if (BigInt(reqs.amount) > maxMicroCcd) return `refused: the seller asks ${reqs.amount} microCCD, more than the allowed maximum of ${maxMicroCcd}`;
  return null;
}

/** The last gate before paying a seller. Returns true, or the reason for refusing. */
export function approveMerchantPayment({ reqs, maxMicroCcd, verdict, shieldPub }) {
  const tooMuch = amountRefusal(reqs, maxMicroCcd);
  if (tooMuch) return tooMuch;
  if (!verdict) return 'refused: no verdict';
  if (!verifyVerdict(verdict, shieldPub)) return 'refused: the verdict signature does not verify against the Scam Shield key on chain';
  if (verdict.decision !== 'PAY') return `refused: Scam Shield said ${verdict.decision}`;
  const p = verdict.intent?.payTo;
  if (p?.network !== reqs.network || p?.address !== reqs.payTo) return 'refused: the verdict was about a different address';
  if (verdict.intent?.amount !== reqs.amount) return 'refused: the verdict was about a different amount';
  return true;
}

/** Receipt check with this agent's own copy, the Shield key from chain and an anchor event read from chain. */
export function checkReceipt({ own, receipt, anchorEvent, shieldPub }) {
  if (!own) return { signatureValid: false, problem: 'this agent kept no copy of that verdict' };
  return { signatureValid: verifyVerdict(own, shieldPub), problem: verifyReceipt(own, receipt?.entries, anchorEvent) };
}

export class Errand {
  constructor({ account, shieldUrl = SHIELD_URL, stateDir = path.join(STATE_DIR, 'errand') }) {
    this.account = account; // {address, signer, identity, credNumber}
    this.shieldUrl = shieldUrl;
    this.session = null;
    this.deployment = JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, 'utf8'));
    fs.mkdirSync(stateDir, { recursive: true });
    this.verdictFile = path.join(stateDir, 'verdicts.jsonl');
    this.verdicts = new Map(fs.existsSync(this.verdictFile)
      ? fs.readFileSync(this.verdictFile, 'utf8').split('\n').filter(Boolean).map((l) => { const v = JSON.parse(l); return [v.id, v]; }) : []);
  }

  get shieldAddress() { return this.deployment.accounts.shield.address; }

  /** The Scam Shield account's public key, read from its credential on chain. */
  async shieldPub() {
    this.pub ??= Object.values((await grpc().getAccountInfo(AccountAddress.fromBase58(this.shieldAddress))).accountCredentials)[0]
      .value.contents.credentialPublicKeys.keys[0].verifyKey;
    return this.pub;
  }

  /** Opens a Verify and Access session: Scam Shield anchors a request, we answer with a zero-knowledge proof. */
  async ensureSession() {
    if (this.session && this.session.expires > Date.now()) return this.session;
    const r = await (await fetch(`${this.shieldUrl}/v1/session`, { method: 'POST' })).json();
    if (!r.requestJson) throw new Error(`session request failed: ${JSON.stringify(r)}`);
    const presentation = await prove(r.requestJson, this.account);
    const s = await fetch(`${this.shieldUrl}/v1/session/${r.requestId}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ presentation }) });
    const body = await s.json();
    if (!s.ok) throw new Error(`session refused: ${body.error}`);
    this.session = { token: body.session, vraTx: r.vraTx, vaaTx: body.vaaTx, expires: Date.now() + (body.expiresInSeconds - 60) * 1000 };
    return this.session;
  }

  /** Pays Scam Shield for one check (only the pinned fee to the pinned account) and keeps a copy of the verdict. */
  async check(intent) {
    const { token } = await this.ensureSession();
    const init = { method: 'POST', headers: { 'content-type': 'application/json', 'x-shield-session': token }, body: JSON.stringify(intent) };
    const { response, refused } = await payingFetch(`${this.shieldUrl}/v1/check-payment`, init, this.account, async (reqs) => approveServiceFee(reqs, this.shieldAddress));
    if (refused) throw new Error(refused);
    const v = await response.json();
    if (!response.ok) throw new Error(`check failed (${response.status}): ${v.error}`);
    if (!verifyVerdict(v, await this.shieldPub())) throw new Error('verdict signature does not verify against the Scam Shield key on chain');
    this.verdicts.set(v.id, v);
    fs.appendFileSync(this.verdictFile, `${JSON.stringify(v)}\n`);
    return v;
  }

  /**
   * Reads an invoice, gets the seller's x402 terms, refuses anything above `maxMicroCcd`, asks Scam Shield, and pays
   * only through approveMerchantPayment. Returns { invoice, verdict, paid, refused, result }.
   */
  async payInvoice(invoiceUrl, { maxMicroCcd } = {}) {
    if (typeof maxMicroCcd !== 'bigint' || maxMicroCcd <= 0n) throw new Error('payInvoice needs maxMicroCcd, a positive bigint');
    const invoice = await (await fetch(invoiceUrl)).json();
    let verdict = null;
    const { response, paid, refused } = await payingFetch(invoice.payUrl, {}, this.account, async (reqs) => {
      const tooMuch = amountRefusal(reqs, maxMicroCcd);
      if (tooMuch) return tooMuch; // refused before spending anything on a check
      verdict = await this.check({ payTo: { network: reqs.network, address: reqs.payTo }, amount: reqs.amount, asset: reqs.asset, payeeBadge: invoice.payeeBadge, message: invoice.text });
      return approveMerchantPayment({ reqs, maxMicroCcd, verdict, shieldPub: await this.shieldPub() });
    });
    return { invoice, verdict, paid, refused: refused ?? null, result: paid ? await response.json() : null };
  }

  async report(target, reason) {
    const { token } = await this.ensureSession();
    const r = await fetch(`${this.shieldUrl}/v1/report`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-shield-session': token }, body: JSON.stringify({ target, reason }) });
    return { status: r.status, ...(await r.json()) };
  }

  /**
   * Checks a verdict against the chain with my own copy (never the one Scam Shield returns): its signature against the
   * key on chain, and the hash chain from it to the anchor the receipt names, whose head is read from the anchor
   * transaction on chain. Scam Shield names the earliest covering anchor; the entries must not show an earlier one.
   * Proves Scam Shield signed the verdict and anchored a log holding it; not that the verdict was right.
   */
  async verifyReceipt(verdictId) {
    const receipt = await (await fetch(`${this.shieldUrl}/v1/receipts/${verdictId}`)).json();
    const anchorEvent = receipt.anchor?.tx ? await anchorFromTx(receipt.anchor.tx, this.deployment.auditAnchor.contract) : null;
    const r = checkReceipt({ own: this.verdicts.get(verdictId), receipt, anchorEvent, shieldPub: await this.shieldPub() });
    return { ...r, anchoredSeq: anchorEvent?.seq ?? null, anchorTx: receipt.anchor?.tx ?? null, entries: receipt.entries?.length ?? 0 };
  }
}
