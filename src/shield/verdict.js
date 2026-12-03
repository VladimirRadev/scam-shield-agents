// The verdict engine. Every dependency (chain reads, reports, the clock) is passed in, so each PAY / HOLD / BLOCK
// path can be tested without a network. Decision rule: any "high" reason -> BLOCK, else any "warn" -> HOLD, else PAY.
// PAY means "this address belongs to the holder of this badge", not "the badge holder is the company named on the invoice".
import crypto from 'node:crypto';
import { analyzeLocal } from '../../vendor/scamshield-core/src/engine.ts';

const R = (code, severity, text) => ({ code, severity, text });
export const targetKeys = (intent) => [intent.payeeBadge && `badge:${intent.payeeBadge}`, `addr:${intent.payTo.network}:${intent.payTo.address}`].filter(Boolean);

export function decide(reasons) {
  if (reasons.some((r) => r.severity === 'high')) return 'BLOCK';
  if (reasons.some((r) => r.severity === 'warn')) return 'HOLD';
  return 'PAY';
}

/** Validates a payment intent at the trust boundary. Returns an error string or null. */
export function invalidIntent(i) {
  if (!i || typeof i !== 'object') return 'body must be a JSON object';
  if (!i.payTo || typeof i.payTo.network !== 'string' || typeof i.payTo.address !== 'string') return 'payTo.network and payTo.address are required';
  if (i.payTo.address.length > 128 || i.payTo.network.length > 64) return 'payTo too long';
  if (i.amount !== undefined && (typeof i.amount !== 'string' || !/^\d{1,30}$/.test(i.amount))) return 'amount must be a whole number of the smallest unit, as a string';
  if (i.asset !== undefined && (typeof i.asset !== 'string' || !/^[A-Za-z0-9._-]{1,16}$/.test(i.asset))) return 'asset must be a short code such as CCD';
  if (i.payeeBadge !== undefined && (typeof i.payeeBadge !== 'string' || i.payeeBadge.length > 64)) return 'payeeBadge must be a short string';
  if (i.message !== undefined && (typeof i.message !== 'string' || i.message.length > 20000)) return 'message must be a string under 20000 characters';
  return null;
}

/**
 * deps: { resolveBadge(badge), payeeBinding(payTo, agent, card), ownerCredential(account), reportCount(keys[]) }
 */
export async function evaluate(intent, deps) {
  const reasons = [];
  const checks = { payeeBinding: 'N/A', reports: { verified: 0 } };

  if (!intent.payeeBadge) {
    reasons.push(R('NO_BADGE', 'warn', 'The payee presented no Verified by Concordium badge, so no verified human is known to answer for it.'));
  } else {
    const a = await deps.resolveBadge(intent.payeeBadge);
    checks.registry = a.found
      ? { badge: a.badge, tokenId: String(a.tokenId), owner: a.owner, status: a.status, agentWallet: a.agentWallet ?? null, cardUri: a.agentUri ?? null, cardHashOk: a.cardHashOk, cardName: a.card?.name ?? null }
      : { badge: intent.payeeBadge, found: false, reason: a.reason };
    if (!a.found) {
      reasons.push(R('BADGE_NOT_FOUND', 'high', `The badge does not resolve to an agent in the Concordium Agent Registry (${a.reason}).`));
    } else if (a.status !== 'Active') {
      reasons.push(R('BADGE_REVOKED', 'high', 'The payee agent has been revoked in the Agent Registry.'));
    } else {
      if (!a.agentUri) reasons.push(R('NO_CARD', 'warn', 'The payee agent has no Agent Card on chain.'));
      else if (a.cardError) reasons.push(R('CARD_UNREACHABLE', 'warn', `The payee's Agent Card could not be fetched (${a.cardError}).`));
      else if (!a.cardHashOk) reasons.push(R('CARD_CHANGED', 'warn', "The payee's Agent Card differs from the SHA-256 pinned on chain: it was changed after registration."));

      const b = await deps.payeeBinding(intent.payTo, a, a.card);
      checks.payeeBinding = b.result;
      checks.payeeBindingVia = b.via ?? null;
      if (b.result === 'MATCH') reasons.push(R('PAYEE_MATCH', 'info', `The address belongs to the payee (${b.via}).`));
      else if (b.result === 'MISMATCH') reasons.push(R('PAYEE_MISMATCH', 'high', `The address belongs to someone else (${b.via}): this is how payment redirection fraud looks.`));
      else reasons.push(R('PAYEE_NOT_BOUND', 'high', 'The address is not bound to the payee in the Agent Registry or the External Key Registry: the badge does not vouch for it.'));

      const c = await deps.ownerCredential(a.owner);
      checks.owner = c;
      if (c.status !== 'Active') reasons.push(R('OWNER_CREDENTIAL_INVALID', 'warn', `The payee owner's identity credential is ${c.status}.`));
      else reasons.push(R('OWNER_VERIFIED', 'info', `A verified human answers for the payee: identity issued by ${c.idp}, valid to ${c.validTo}, disclosure possible by ${c.arThreshold} of ${c.arCount} anonymity revokers.`));
    }
  }

  // Reports give at most HOLD: one identity can open many accounts, so reports alone must never be a free,
  // permanent BLOCK of someone else's agent.
  const n = await deps.reportCount(targetKeys(intent));
  checks.reports = { verified: n };
  if (n > 0) reasons.push(R('REPORTED', 'warn', `${n} verified human${n > 1 ? 's' : ''} reported this payee as a scam.`));

  if (intent.message) {
    // The 39 deterministic signals of the existing Scam Shield core, on the text that asked for the payment.
    const t = analyzeLocal(intent.message);
    checks.text = { total: t.score.total, hard: t.score.hard, signals: t.signals.map((s) => s.id) };
    if (t.score.hard >= 70) reasons.push(R('TEXT_SCAM', 'high', `The payment request reads like a known scam: ${t.signals.map((s) => s.label).join('; ')}.`));
    else if (t.score.hard > 0 || t.score.total >= 40) reasons.push(R('TEXT_SUSPICIOUS', 'warn', `The payment request has scam signs: ${t.signals.map((s) => s.label).join('; ')}.`));
    else if (t.signals.length) reasons.push(R('TEXT_MINOR', 'info', `Minor signs in the payment request: ${t.signals.map((s) => s.label).join('; ')}.`));
  }

  return { decision: decide(reasons), reasons, checks };
}

/** Builds the verdict document (without signature). No message text is stored, only its hash. */
export function verdictDocument(intent, result, extra = {}) {
  return {
    id: crypto.randomUUID(), decision: result.decision, reasons: result.reasons, checks: result.checks,
    intent: { payTo: intent.payTo, amount: intent.amount ?? null, asset: intent.asset ?? null, payeeBadge: intent.payeeBadge ?? null,
      messageSha256: intent.message ? crypto.createHash('sha256').update(intent.message).digest('hex') : null },
    issuedAt: new Date().toISOString(), ...extra,
  };
}
