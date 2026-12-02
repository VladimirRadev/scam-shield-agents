// The buyer side ("Mira's errand agent"): it never pays a seller before Scam Shield says PAY. Used by the
// end-to-end script and by the MCP server, so Claude Code (or any MCP agent) gets the same guardrail.
import fs from 'node:fs';
import { AccountAddress } from '@concordium/web-sdk';
import { DEPLOYMENT_FILE } from '../config.js';
import { latest } from '../ccd/anchor.js';
import { grpc } from '../ccd/chain.js';
import { prove } from '../ccd/va.js';
import { payingFetch } from '../ccd/x402.js';
import { verifyReceipt } from '../shield/log.js';
import { verifyVerdict } from '../shield/sign.js';
import { SHIELD_URL } from './catalog.js';

export class Errand {
  constructor({ account, shieldUrl = SHIELD_URL }) {
    this.account = account; // {address, signer, identity, credNumber}
    this.shieldUrl = shieldUrl;
    this.session = null;
    this.deployment = JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, 'utf8'));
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

  /** Pays Scam Shield for one check (x402) and returns its signed verdict. */
  async check(intent) {
    const { token } = await this.ensureSession();
    const init = { method: 'POST', headers: { 'content-type': 'application/json', 'x-shield-session': token }, body: JSON.stringify(intent) };
    const { response } = await payingFetch(`${this.shieldUrl}/v1/check-payment`, init, this.account);
    const v = await response.json();
    if (!response.ok) throw new Error(`check failed (${response.status}): ${v.error}`);
    return v;
  }

  /**
   * Reads an invoice, gets the seller's x402 terms, asks Scam Shield, and pays ONLY on PAY.
   * Returns { invoice, verdict, paid, result }.
   */
  async payInvoice(invoiceUrl) {
    const invoice = await (await fetch(invoiceUrl)).json();
    let verdict = null;
    const { response, paid } = await payingFetch(invoice.payUrl, {}, this.account, async (reqs) => {
      verdict = await this.check({ payTo: { network: reqs.network, address: reqs.payTo }, amount: reqs.amount, asset: reqs.asset, payeeBadge: invoice.payeeBadge, message: invoice.text });
      return verdict.decision === 'PAY' ? true : verdict.decision;
    });
    return { invoice, verdict, paid, result: paid ? await response.json() : null };
  }

  async report(target, reason) {
    const { token } = await this.ensureSession();
    const r = await fetch(`${this.shieldUrl}/v1/report`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-shield-session': token }, body: JSON.stringify({ target, reason }) });
    return { status: r.status, ...(await r.json()) };
  }

  /**
   * Checks a verdict without trusting Scam Shield: the signature against the Shield account's public key read from
   * chain, and the hash chain from the verdict up to the log head anchored in the audit_anchor contract.
   */
  async verifyReceipt(verdictId) {
    const receipt = await (await fetch(`${this.shieldUrl}/v1/receipts/${verdictId}`)).json();
    const shieldAccount = this.deployment.accounts.shield.address;
    const info = await grpc().getAccountInfo(AccountAddress.fromBase58(shieldAccount));
    const pub = Object.values(info.accountCredentials)[0].value.contents.credentialPublicKeys.keys[0].verifyKey;
    const onChain = await latest(this.deployment.auditAnchor.contract);
    return {
      signatureValid: receipt.verdict ? verifyVerdict(receipt.verdict, pub) : false,
      chainProblem: verifyReceipt(receipt, onChain),
      anchoredSeq: onChain?.seq ?? null, anchorTx: receipt.anchorTx, entries: receipt.entries?.length ?? 0,
    };
  }
}
