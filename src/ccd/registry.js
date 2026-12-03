// Agent Registry access. Everything a verdict depends on is read straight from the chain (CIS-8004 and CIS-8
// view entrypoints, decoded with the contracts' embedded schemas), so the trust root is Concordium itself, not a
// hosted service. The hosted Agent Registry MCP service is used only to BUILD write payloads during setup.
import crypto from 'node:crypto';
import { AccountAddress, ContractAddress, streamToList, tokenAddressFromBase58, tokenAddressToBase58 } from '@concordium/web-sdk';
import { base58 } from '@scure/base';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3';
import { CAIP2, CIS8, CIS8004, INDEXER_URL, MCP_URL } from '../config.js';
import { CARD_BASE_URL } from '../agents/catalog.js';
import { grpc, paramHex, retry, updateContract, view } from './chain.js';

export const PAYOUT_KEYS_EXTENSION = 'urn:scam-shield-agents:payout-keys:v1';
export const BADGE_EXTENSION = 'https://docs.concordium.com/a2a-extensions/concordium-badge/v1';

const tokenIdHex = (id) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(id)); return b.toString('hex'); };
export const badgeOf = (tokenId) => tokenAddressToBase58({ contract: ContractAddress.create(CIS8004.index, CIS8004.subindex), id: tokenIdHex(tokenId) });

/** Parses a badge; only badges of the official testnet CIS-8004 registry are trusted. */
export function parseBadge(badge) {
  let t;
  try { t = tokenAddressFromBase58(badge); } catch { return { ok: false, reason: 'malformed badge' }; }
  if (t.contract.index !== CIS8004.index || t.contract.subindex !== CIS8004.subindex) return { ok: false, reason: `registry <${t.contract.index},${t.contract.subindex}> is not trusted` };
  if (t.id.length !== 16) return { ok: false, reason: 'token id is not a u64' };
  return { ok: true, tokenId: Buffer.from(t.id, 'hex').readBigUInt64LE(), idHex: t.id };
}

const opt = (o) => (o && 'Some' in o ? o.Some[0] : undefined);
// The schema decodes a 32-byte hash as a list of numbers; we use lowercase hex everywhere.
const hex32 = (v) => (v === undefined ? undefined : Array.isArray(v) ? Buffer.from(v.map(Number)).toString('hex') : String(v).toLowerCase());

/** CIS-8004 agentOf(token) from chain, or null when no such agent exists. */
export async function agentOf(tokenId) {
  const r = opt(await view(CIS8004, 'CIS-8004', 'agentOf', tokenIdHex(tokenId)));
  if (!r) return null;
  return {
    tokenId: BigInt(tokenId), owner: r.owner_account, agentWallet: opt(r.agent_wallet), agentUri: opt(r.agent_uri),
    metadataHash: hex32(opt(r.metadata_hash)), status: Object.keys(r.status)[0], registeredAt: r.registered_at,
  };
}

/** CIS-8 ownerOfKey: the Concordium account that proved control of an external key, or null. */
export async function ownerOfKey({ namespace, key_type, public_key_hex }) {
  const r = opt(await view(CIS8, 'CIS-8', 'ownerOfKey', { external_key: { namespace, key_type, public_key: [...Buffer.from(public_key_hex, 'hex')] } }));
  return r ? { owner: r.owner, status: Object.keys(r.status)[0], scheme: r.proof_scheme } : null;
}

export const sha256Hex = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

export const MAX_CARD_BYTES = 64 * 1024;
const defaultPolicy = () => {
  const base = new URL(CARD_BASE_URL);
  const hosts = (process.env.CARD_HOSTS ?? '').split(',').map((h) => h.trim()).filter(Boolean);
  if (base.protocol === 'https:') hosts.push(base.hostname);
  return { base: CARD_BASE_URL, hosts };
};

/**
 * Card URLs we are willing to fetch: the exact configured card origin (CARD_BASE_URL; plain http only for that
 * origin, which is the local demo), or https on a host listed in CARD_HOSTS. Everything else is refused, so a badge
 * cannot make Scam Shield call internal addresses.
 */
export function cardUrlAllowed(uri, { base, hosts } = defaultPolicy()) {
  let u;
  try { u = new URL(uri); } catch { return false; }
  if (u.origin === new URL(base).origin) return true;
  return u.protocol === 'https:' && hosts.includes(u.hostname);
}

const CARD_ERRORS = ['card host not allowed', 'redirect refused', 'card too large', 'card is not JSON', 'card unreachable'];
const cardFail = (m) => { throw new Error(m); };

/**
 * Downloads an Agent Card: allowed hosts only, no redirects, at most 64 KB, 5 s. Errors are fixed categories, never
 * the remote body or a socket message. Returns the exact bytes (what a verifier must hash) and the parsed JSON.
 */
export async function fetchCard(uri, fetchImpl = fetch, policy = defaultPolicy()) {
  if (!cardUrlAllowed(uri, policy)) cardFail('card host not allowed');
  let r;
  try { r = await fetchImpl(uri, { redirect: 'manual', signal: AbortSignal.timeout(5000) }); } catch { cardFail('card unreachable'); }
  if (r.status >= 300 && r.status < 400) cardFail('redirect refused');
  if (!r.ok) cardFail(`card HTTP ${r.status}`);
  if (Number(r.headers.get('content-length') ?? 0) > MAX_CARD_BYTES) cardFail('card too large');
  const chunks = [];
  let size = 0;
  const reader = r.body.getReader();
  for (;;) {
    let part;
    try { part = await reader.read(); } catch { cardFail('card unreachable'); }
    if (part.done) break;
    size += part.value.length;
    if (size > MAX_CARD_BYTES) { await reader.cancel().catch(() => {}); cardFail('card too large'); }
    chunks.push(part.value);
  }
  const bytes = Buffer.concat(chunks);
  let json;
  try { json = JSON.parse(bytes.toString('utf8')); } catch { cardFail('card is not JSON'); }
  return { bytes, json, sha256: sha256Hex(bytes) };
}

/** Badge -> on-chain record + card integrity. Never throws for an unknown badge; reports it instead. */
export async function resolveBadge(badge, fetchImpl = fetch) {
  const p = parseBadge(badge);
  if (!p.ok) return { found: false, reason: p.reason };
  const agent = await agentOf(p.tokenId);
  if (!agent) return { found: false, reason: 'no agent with this badge in the registry' };
  const out = { found: true, badge, ...agent, card: null, cardHashOk: null, cardError: null };
  if (agent.agentUri) {
    try {
      const c = await fetchCard(agent.agentUri, fetchImpl);
      out.card = c.json;
      out.cardSha256 = c.sha256;
      out.cardHashOk = !!agent.metadataHash && c.sha256 === agent.metadataHash;
    } catch (e) { out.cardError = CARD_ERRORS.includes(e.message) || /^card HTTP \d{3}$/.test(e.message) ? e.message : 'card unreachable'; }
  }
  return out;
}

export const evmAddress = (uncompressedHex) => {
  const pub = Buffer.from(uncompressedHex, 'hex');
  return `0x${Buffer.from(keccak_256(pub.subarray(1))).subarray(12).toString('hex')}`;
};

/** Agents registered by `address` (indexer; used only to tell MISMATCH from NO_MATCH, never to say MATCH). */
export async function agentsOwnedBy(address) {
  try {
    const r = await fetch(`${INDEXER_URL}/agents?network=testnet&owner=${address}&limit=5`, { signal: AbortSignal.timeout(5000) });
    const j = await r.json();
    return (j.agents ?? []).filter((a) => a.owner_account === address || a.agent_wallet === address).map((a) => a.token_id);
  } catch { return []; }
}

/**
 * Verification of Payee for agents: is `payTo` really the payee's? MATCH (bound to the payee's owner), MISMATCH
 * (bound to a different owner: impersonation) or NO_MATCH (nobody vouches for this address).
 */
export async function payeeBinding(payTo, agent, card, deps = { ownerOfKey, agentsOwnedBy }) {
  const { network, address } = payTo;
  if (network === CAIP2) {
    if (address === agent.agentWallet) return { result: 'MATCH', via: 'agentWallet' };
    if (address === agent.owner) return { result: 'MATCH', via: 'owner account' };
    const other = await deps.agentsOwnedBy(address);
    return other.length ? { result: 'MISMATCH', via: `registered to agent ${other.join(', ')}` } : { result: 'NO_MATCH' };
  }
  if (network.startsWith('solana:')) {
    let pk;
    try { pk = Buffer.from(base58.decode(address)); } catch { return { result: 'NO_MATCH', via: 'not a Solana address' }; }
    if (pk.length !== 32) return { result: 'NO_MATCH', via: 'not a Solana address' };
    const reg = await deps.ownerOfKey({ namespace: network, key_type: 'ed25519', public_key_hex: pk.toString('hex') });
    if (!reg || reg.status !== 'Active') return { result: 'NO_MATCH' };
    return reg.owner === agent.owner ? { result: 'MATCH', via: 'CIS-8 ed25519 binding' } : { result: 'MISMATCH', via: `CIS-8 binding of ${reg.owner}` };
  }
  if (network.startsWith('eip155:')) {
    // An EVM address is a hash, so CIS-8 cannot be searched by it; the payee's (hash-pinned) card lists its
    // payout public keys, and the chain decides whose they are.
    const ext = card?.capabilities?.extensions?.find((x) => x.uri === PAYOUT_KEYS_EXTENSION);
    for (const k of ext?.params?.keys ?? []) {
      if (k.namespace !== network || k.key_type !== 'secp256k1-uncompressed') continue;
      if (evmAddress(k.public_key_hex) !== address.toLowerCase()) continue;
      const reg = await deps.ownerOfKey(k);
      if (!reg || reg.status !== 'Active') return { result: 'NO_MATCH', via: 'card lists the key but CIS-8 has no binding' };
      return reg.owner === agent.owner ? { result: 'MATCH', via: 'CIS-8 secp256k1 binding' } : { result: 'MISMATCH', via: `CIS-8 binding of ${reg.owner}` };
    }
    return { result: 'NO_MATCH' };
  }
  return { result: 'NO_MATCH', via: `unsupported network ${network}` };
}

let ipNames;
/** The owner's identity credential, read from chain: issuer, validity, anonymity-revoker threshold. */
export async function ownerCredential(account) {
  const info = await retry(() => grpc().getAccountInfo(AccountAddress.fromBase58(account)));
  const c = Object.values(info.accountCredentials)[0].value;
  ipNames ??= Object.fromEntries((await streamToList(grpc().getIdentityProviders())).map((p) => [p.ipIdentity, p.ipDescription.name]));
  if (c.type === 'initial') return { idp: ipNames[c.contents.ipIdentity], status: 'Initial', arThreshold: 0, arCount: 0 };
  const { ipIdentity, policy, revocationThreshold, arData } = c.contents;
  const ym = (s) => Date.UTC(Number(s.slice(0, 4)), Number(s.slice(4)) - 1, 1);
  const now = Date.now();
  const status = ym(policy.createdAt) > now ? 'NotActivated' : ym(policy.validTo) + 31 * 864e5 < now ? 'Expired' : 'Active';
  return { idp: ipNames[ipIdentity], ipIdentity, status, createdAt: policy.createdAt, validTo: policy.validTo,
    arThreshold: revocationThreshold, arCount: Object.keys(arData).length };
}

// ---- write path (setup only): the hosted MCP service builds sign-ready parameters; we sign and submit ----
let rpcId = 0;
export async function mcp(tool, args) {
  const r = await fetch(MCP_URL, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method: 'tools/call', params: { name: tool, arguments: { network: 'testnet', ...args } } }) });
  const j = await r.json();
  if (j.error || j.result?.isError) throw new Error(`${tool}: ${JSON.stringify(j.error ?? j.result.content).slice(0, 400)}`);
  const t = j.result.content[0].text;
  try { return JSON.parse(t); } catch { return t; }
}

/** Submits an MCP-built payload after checking it targets the official registry contract it claims. */
export async function submitBuilt(account, built, label) {
  const c = { index: BigInt(built.contract_address.index), subindex: BigInt(built.contract_address.subindex) };
  const official = [CIS8004, CIS8].some((o) => o.index === c.index && o.subindex === c.subindex);
  if (!official) throw new Error(`refusing to sign a payload for unexpected contract <${c.index},${c.subindex}>`);
  return updateContract(account, c, built.receive_name, paramHex(built.parameter_hex), built.suggested_energy ?? 60000, label);
}

/** Signs the CIS-8 canonical bytes with an external key and returns the proof. */
export function signExternal(scheme, bytes, priv, ed) {
  if (scheme === 'solana-ed25519') return Buffer.from(ed.sign(bytes, priv)).toString('hex');
  if (scheme === 'ethereum-personal-sign') {
    const prefix = Buffer.from(`\x19Ethereum Signed Message:\n${bytes.length}`, 'utf8');
    const digest = keccak_256(Buffer.concat([prefix, bytes]));
    const sig = secp256k1.sign(digest, priv, { prehash: false, format: 'recovered' }); // recovery byte first
    const b = Buffer.from(sig);
    return Buffer.concat([b.subarray(1, 65), Buffer.from([b[0] + 27])]).toString('hex'); // r || s || v
  }
  throw new Error(`unsupported scheme ${scheme}`);
}
