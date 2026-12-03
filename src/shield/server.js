// Scam Shield HTTP service. Buyer agents open a Verify and Access session (prove: adult, not resident in a
// sanctioned country), then pay per check over x402 from the SAME account they proved, and get a signed verdict.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { SITE_DIR, STATE_DIR } from '../config.js';
import { evaluate, invalidIntent, targetKeys, verdictDocument } from './verdict.js';
import { HashLog, sha256, verifyReceipt } from './log.js';
import { Reports } from './reports.js';
import { signVerdict } from './sign.js';

export const PRICE_MICRO_CCD = 50_000n; // 0.05 test CCD per check
const SESSION_TTL_MS = 30 * 60_000;
const REQUEST_TTL_MS = 10 * 60_000;
const MAX_PENDING = 1000;

async function readJson(req, limit = 64 * 1024) {
  let size = 0;
  const chunks = [];
  for await (const c of req) { size += c.length; if (size > limit) throw Object.assign(new Error('body too large'), { status: 413 }); chunks.push(c); }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw Object.assign(new Error('body is not JSON'), { status: 400 }); }
}
const send = (res, status, obj, headers = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(obj, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))); };
const isLocal = (req) => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);

/**
 * deps: account {address, signKey, badge?}, facilitatorAccount {address}, publicUrl,
 *   va { createRequest(resourceId, ctx), verifyPresentation(request, presentationJson), anchorAudit(request, presentation) },
 *   x402 { requirements, paymentRequired, verifyPayment(header, reqs), paymentResponseHeader },
 *   registry { resolveBadge, payeeBinding, ownerCredential }, anchor { anchor(seq, head), latest() },
 *   stateDir, cardFile, anchorEvery (0 = only on POST /v1/log/anchor)
 */
export function createShield(deps) {
  const stateDir = deps.stateDir ?? path.join(STATE_DIR, 'shield');
  const log = new HashLog(path.join(stateDir, 'log.jsonl'));
  const reports = new Reports(path.join(stateDir, 'reports.json'));
  const now = deps.now ?? Date.now;
  const pending = new Map(); // requestId -> { request, created }   (single use)
  const sessions = new Map(); // token -> { account, expires }
  const prune = () => {
    for (const [k, p] of pending) if (now() - p.created > REQUEST_TTL_MS) pending.delete(k);
    for (const [k, s] of sessions) if (s.expires <= now()) sessions.delete(k);
  };
  const verdictDeps = { ...deps.registry, reportCount: async (keys) => reports.count(keys) };

  const session = (req) => {
    const s = sessions.get(req.headers['x-shield-session']);
    return s && s.expires > now() ? s : null;
  };

  async function anchorHead() {
    const h = log.head;
    const latest = await deps.anchor.latest();
    // One audit_anchor instance serves one log (sequence numbers must increase), so a fresh log needs a fresh instance.
    if (latest && log.slice(latest.seq, latest.seq)[0]?.hash !== latest.head) {
      throw Object.assign(new Error(`the audit_anchor instance holds seq ${latest.seq} of another log: a fresh log needs a fresh instance (npm run setup -- new-anchor)`), { status: 409 });
    }
    if (h.seq === 0 || (latest && latest.seq >= h.seq)) return { seq: latest?.seq ?? 0, head: latest?.head ?? null, tx: null, note: 'nothing new to anchor' };
    const tx = await deps.anchor.anchor(h.seq, h.hash);
    log.append('anchor', { seq: h.seq, head: h.hash, tx });
    return { seq: h.seq, head: h.hash, tx };
  }

  const routes = {
    'GET /.well-known/agent-card.json': async (req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(fs.readFileSync(deps.cardFile ?? path.join(SITE_DIR, 'cards/scam-shield.json')));
    },

    // 1. A buyer asks for a session: we anchor a single-use verification request on chain (VRA).
    'POST /v1/session': async (req, res) => {
      const { request, requestJson, vraTx } = await deps.va.createRequest(deps.publicUrl, 'Scam Shield buyer session');
      if (pending.size >= MAX_PENDING) return send(res, 503, { error: 'too many open requests, try again later' });
      const id = crypto.randomUUID();
      pending.set(id, { request, created: now() });
      send(res, 200, { requestId: id, requestJson, vraTx });
    },

    // 2. The buyer answers with an account-bound ZK presentation. The request is consumed whatever the outcome.
    'POST /v1/session/:id': async (req, res, id) => {
      const p = pending.get(id);
      pending.delete(id);
      if (!p || now() - p.created > REQUEST_TTL_MS) return send(res, 404, { error: 'unknown, used or expired request' });
      const body = await readJson(req, 256 * 1024);
      if (typeof body.presentation !== 'string') return send(res, 400, { error: 'presentation (JSON string) is required' });
      const v = await deps.va.verifyPresentation(p.request, body.presentation);
      if (!v.ok) return send(res, 403, { error: v.error });
      const vaaTx = await deps.va.anchorAudit(p.request, v.presentation);
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(token, { account: v.account, expires: now() + SESSION_TTL_MS });
      log.append('session', { account: v.account, vaaTx });
      send(res, 200, { session: token, account: v.account, vaaTx, expiresInSeconds: SESSION_TTL_MS / 1000 });
    },

    // 3. A paid check. No session -> 401; no payment -> 402; payment from another account -> 403.
    'POST /v1/check-payment': async (req, res) => {
      const s = session(req);
      if (!s) return send(res, 401, { error: 'a Verify and Access session is required: POST /v1/session' });
      const intent = await readJson(req);
      const bad = invalidIntent(intent);
      if (bad) return send(res, 400, { error: bad });
      const reqs = deps.x402.requirements({ payTo: deps.account.address, microCcd: PRICE_MICRO_CCD, resource: `${deps.publicUrl}/v1/check-payment`,
        description: 'Scam Shield payment check', feePayer: deps.facilitatorAccount.address });
      const header = req.headers['payment-signature'];
      if (!header) return deps.x402.paymentRequired(res, reqs);
      const pv = await deps.x402.verifyPayment(header, reqs);
      if (!pv.ok) return deps.x402.paymentRequired(res, reqs, pv.error);
      if (pv.payer !== s.account) return send(res, 403, { error: 'the payment must come from the account proven in the session' });
      const result = await evaluate(intent, verdictDeps);
      const settled = await pv.settle();
      const doc = verdictDocument(intent, result, {
        buyer: s.account, shield: { account: deps.account.address, badge: deps.account.badge ?? null },
        payment: { tx: settled.transaction, amountMicroCcd: PRICE_MICRO_CCD.toString() },
      });
      // The signed verdict commits to its own position in the hash chain (no await between here and append).
      doc.log = { seq: log.head.seq + 1, prev: log.head.hash };
      const verdict = signVerdict(doc, deps.account.signKey);
      log.append('verdict', { verdict });
      // The buyer has paid and the verdict is logged: an anchor failure must never cost the buyer the verdict.
      if (deps.anchorEvery && log.head.seq % deps.anchorEvery === 0) await anchorHead().catch((e) => console.error('anchor skipped:', String(e.message).slice(0, 200)));
      send(res, 200, verdict, { 'PAYMENT-RESPONSE': deps.x402.paymentResponseHeader(settled) });
    },

    // Verified humans report scam agents or addresses; one report per account and target.
    'POST /v1/report': async (req, res) => {
      const s = session(req);
      if (!s) return send(res, 401, { error: 'only verified humans can report: open a session first' });
      const body = await readJson(req);
      const t = body.target ?? {};
      if (typeof t.badge !== 'string' && (typeof t.network !== 'string' || typeof t.address !== 'string')) return send(res, 400, { error: 'target needs badge, or network + address' });
      const key = targetKeys({ payeeBadge: t.badge, payTo: { network: t.network ?? '', address: t.address ?? '' } })[0];
      const added = reports.add(s.account, key, body.reason);
      if (added) log.append('report', { reporter: s.account, target: key, reasonSha256: sha256(String(body.reason ?? '')) });
      send(res, added ? 200 : 409, { added, target: key, verifiedReports: reports.count([key]) });
    },

    // A receipt: the hash chain from the verdict to the EARLIEST anchor that covers it, with that anchor's
    // transaction, so the agent can read the anchored head from chain and compare it with its own verdict copy.
    'GET /v1/receipts/:id': async (req, res, id) => {
      const entry = log.find((e) => e.kind === 'verdict' && e.data.verdict.id === id);
      if (!entry) return send(res, 404, { error: 'unknown verdict' });
      const a = log.find((e) => e.kind === 'anchor' && e.data.seq >= entry.seq);
      const entries = log.slice(entry.seq, a ? a.data.seq : log.head.seq);
      const anchor = a ? { seq: a.data.seq, head: a.data.head, tx: a.data.tx } : null;
      send(res, 200, { verdict: entry.data.verdict, entries, anchor, problem: verifyReceipt(entry.data.verdict, entries, anchor) });
    },

    'GET /v1/log/head': async (req, res) => send(res, 200, { seq: log.head.seq, head: log.head.hash, anchored: await deps.anchor.latest() }),

    'POST /v1/log/anchor': async (req, res) => {
      if (!isLocal(req)) return send(res, 403, { error: 'operator only' });
      send(res, 200, await anchorHead());
    },
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const parts = url.pathname.split('/');
    const id = parts.length === 4 ? parts[3] : null;
    const handler = routes[`${req.method} ${url.pathname}`] ?? (id && routes[`${req.method} /${parts[1]}/${parts[2]}/:id`]);
    if (!handler) return send(res, 404, { error: 'not found' });
    prune();
    try { await handler(req, res, id); } catch (e) {
      // Only our own 4xx messages go out; anything unexpected is logged locally and answered generically.
      if (!e.status) console.error('internal error:', String(e.stack ?? e).slice(0, 500));
      if (!res.headersSent) send(res, e.status ?? 500, { error: e.status ? e.message : 'internal error' });
    }
  });
  return { server, log, reports, sessions, pending, anchorHead };
}

/** Wires the real Concordium adapter (testnet) and starts listening. */
export async function startShield({ port = Number(process.env.SHIELD_PORT ?? 8790), publicUrl = process.env.SHIELD_URL ?? `http://127.0.0.1:${port}`, anchorEvery = Number(process.env.ANCHOR_EVERY ?? 0) } = {}) {
  const { roleAccount } = await import('../ccd/wallet.js');
  const va = await import('../ccd/va.js');
  const x402 = await import('../ccd/x402.js');
  const registry = await import('../ccd/registry.js');
  const anchor = await import('../ccd/anchor.js');
  const { DEPLOYMENT_FILE } = await import('../config.js');
  const d = JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, 'utf8'));
  const account = { ...roleAccount('shield'), badge: d.agents?.shield?.badge };
  const facilitatorAccount = roleAccount('facilitator');
  const fac = x402.facilitator(facilitatorAccount);
  const shield = createShield({
    account, facilitatorAccount, publicUrl, anchorEvery,
    va: { createRequest: (r, c) => va.createRequest(account, r, c), verifyPresentation: va.verifyPresentation, anchorAudit: (r, p) => va.anchorAudit(account, r, p) },
    x402: { requirements: x402.requirements, paymentRequired: x402.paymentRequired, verifyPayment: (h, r) => x402.verifyPayment(fac, h, r), paymentResponseHeader: x402.paymentResponseHeader },
    registry: { resolveBadge: (b) => registry.resolveBadge(b), payeeBinding: (p, a, c) => registry.payeeBinding(p, a, c), ownerCredential: registry.ownerCredential },
    anchor: { anchor: (seq, head) => anchor.anchor(account, d.auditAnchor.contract, seq, head), latest: () => anchor.latest(d.auditAnchor.contract) },
  });
  await new Promise((r) => shield.server.listen(port, '127.0.0.1', r));
  return shield;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  // SDK 12.1.0 can surface a rejected context check as an unhandledRejection; never let that stop the service.
  process.on('unhandledRejection', (e) => console.error('unhandled rejection (ignored):', String(e).slice(0, 200)));
  const s = await startShield();
  console.log(`Scam Shield listening on ${s.server.address().port}`);
}
