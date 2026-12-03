// Idempotent testnet setup. Every step first checks chain state or local files and is skipped when already done.
// Public results go to deployment.testnet.json (committed); secrets stay in KEY_DIR (0600).
//   node --import tsx scripts/setup-testnet.js [step...]   steps: accounts contract agents keys cards (default: all)
//   new-anchor (only on request): a fresh audit_anchor instance for a fresh log, e.g. a new SHIELD_STATE_DIR
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { base58 } from '@scure/base';
import { DEPLOYMENT_FILE, KEY_DIR, SITE_DIR, explorer } from '../src/config.js';
import { AGENTS, cardUrl } from '../src/agents/catalog.js';
import { PAYOUT_KEYS_EXTENSION, agentOf, agentsOwnedBy, badgeOf, evmAddress, mcp, ownerOfKey, sha256Hex, signExternal, submitBuilt } from '../src/ccd/registry.js';
import { deploy, latest, moduleRef } from '../src/ccd/anchor.js';
import {
  accountExists, balanceCcd, createAccount, faucet, hasIdentity, hasRole, issueIdentity, loadIdentity, roleAccount, saveRole,
} from '../src/ccd/wallet.js';

export const deployment = () => (fs.existsSync(DEPLOYMENT_FILE) ? JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, 'utf8')) : { network: 'Concordium testnet' });
export const saveDeployment = (d) => fs.writeFileSync(DEPLOYMENT_FILE, `${JSON.stringify(d, null, 2)}\n`);

// FICTIONAL test attributes, as the test identity provider's form asks. No real person's data.
const today = new Date();
const ymd = (y) => `${y}${String(today.getMonth() + 1).padStart(2, '0')}15`;
const person = (firstName, lastName, country, dobYear, n) => ({
  firstName, lastName, sex: '9', dob: `${dobYear}0315`, countryOfResidence: country, nationality: country,
  idDocType: '1', idDocNo: `TEST-DOC-${n}`, idDocIssuer: country, idDocIssuedAt: ymd(today.getFullYear() - 1),
  idDocExpiresAt: ymd(today.getFullYear() + 5), nationalIdNo: `TEST-N-${n}`, taxIdNo: `TEST-T-${n}`, expiry: `${today.getFullYear() + 10}-12`,
});
const IDENTITIES = {
  mira: person('Mira', 'Lindholm', 'DK', 1990, '190488'), // owns the errand agent (here it exists since the feasibility spike)
  operator: person('Elin', 'Solberg', 'SE', 1985, '310442'), // operates Scam Shield
  fjord: person('Soren', 'Vestergaard', 'DK', 1979, '228190'), // owns the Fjordhaven Data merchant agent
  impostor: person('Ravi', 'Aalto', 'FI', 1993, '771305'), // runs the look-alike agent
};
// role -> [identity, credential number]. Mira's credential 0 (spike account 2y9q...) is NOT used: its attribute
// commitments were made with wrong randomness, so its zero-knowledge proofs fail.
export const ROLES = {
  buyer: ['mira', 1], shield: ['operator', 0], facilitator: ['operator', 1], merchant: ['fjord', 0], impostor: ['impostor', 0],
};

async function accounts(d) {
  for (const [label, attrs] of Object.entries(IDENTITIES)) {
    if (!hasIdentity(label)) { await issueIdentity(label, attrs); console.log(`identity ${label}: issued`); }
  }
  d.accounts ??= {};
  for (const [role, [label, cred]] of Object.entries(ROLES)) {
    if (!hasRole(role)) {
      const address = await createAccount(loadIdentity(label), cred);
      saveRole(role, label, cred, address);
      console.log(`role ${role}: account ${address}`);
    }
    const { address } = roleAccount(role);
    if (!(await accountExists(address))) throw new Error(`role ${role}: account ${address} not on chain`);
    if ((await balanceCcd(address)) < 100 && !d.accounts[role]?.faucet) {
      const f = await faucet(address);
      console.log(`role ${role}: faucet ${f.status}`);
      await new Promise((r) => setTimeout(r, 8000));
      d.accounts[role] = { ...d.accounts[role], faucet: f.status };
    }
    d.accounts[role] = { ...d.accounts[role], address, identity: label, credential: cred, explorer: explorer.account(address) };
    console.log(`role ${role}: ${address} ${await balanceCcd(address)} CCD`);
  }
}

/** audit_anchor instance owned by the Scam Shield account (the spike's instance 13211 is not used). */
async function contract(d) {
  if (d.auditAnchor?.contract && d.auditAnchor.moduleRef === moduleRef()) { console.log('audit_anchor exists', d.auditAnchor.contract, await latest(d.auditAnchor.contract)); return; }
  if (d.auditAnchor) (d.previousAuditAnchors ??= []).push(d.auditAnchor); // the module changed: new instance, keep history
  const r = await deploy(roleAccount('shield'));
  d.auditAnchor = { ...r, owner: roleAccount('shield').address, explorer: explorer.instance(r.contract.index, r.contract.subindex) };
  console.log('audit_anchor deployed', JSON.stringify(d.auditAnchor));
}

/** One audit_anchor instance serves one log (sequence numbers only increase): a fresh log gets a fresh instance. */
async function newAnchor(d) {
  const prev = d.auditAnchor;
  if (prev) (d.previousAuditAnchors ??= []).push(prev);
  delete d.auditAnchor;
  await contract(d);
  if (!d.auditAnchor.deployTx && prev?.moduleRef === d.auditAnchor.moduleRef) d.auditAnchor.deployTx = prev.deployTx; // same module
}

/** Registers the four demo agents in the official testnet CIS-8004 registry (one NFT each). */
async function agents(d) {
  d.agents ??= {};
  for (const [key, a] of Object.entries(AGENTS)) {
    if (d.agents[key]?.tokenId !== undefined) { console.log(`agent ${key}: token ${d.agents[key].tokenId}`); continue; }
    const owner = roleAccount(a.role);
    const before = new Set(await agentsOwnedBy(owner.address));
    const built = await mcp('build_register', { sender: owner.address });
    const tx = await submitBuilt(owner, built, `register ${key}`);
    const tokenId = mintedTokenId(tx.summary) ?? (await waitForNewToken(owner.address, before));
    d.agents[key] = { name: a.name, owner: owner.address, tokenId: Number(tokenId), badge: badgeOf(tokenId), registerTx: tx.hash, registerTxUrl: explorer.tx(tx.hash) };
    console.log(`agent ${key}: token ${tokenId} badge ${d.agents[key].badge}`);
  }
}

// CIS-2 Mint event: tag 254, then the token id (u8 length + bytes).
function mintedTokenId(summary) {
  for (const u of summary.events ?? []) {
    for (const e of u.events ?? []) {
      const hex = typeof e === 'string' ? e : e.toString?.() ?? '';
      const b = Buffer.from(hex, 'hex');
      if (b[0] === 254 && b[1] === 8) return b.readBigUInt64LE(2);
    }
  }
  return null;
}
async function waitForNewToken(owner, before) {
  for (let i = 0; i < 20; i++) {
    const now = (await agentsOwnedBy(owner)).filter((t) => !before.has(t));
    if (now.length) return BigInt(now[0]);
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error('could not find the new token id');
}

ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));
const EXTERNAL_KEYS_FILE = path.join(KEY_DIR, 'external-keys.json');
function externalKeys() {
  if (!fs.existsSync(EXTERNAL_KEYS_FILE)) {
    const k = {
      merchantSolana: crypto.randomBytes(32).toString('hex'),
      merchantEvm: Buffer.from(secp256k1.utils.randomSecretKey()).toString('hex'),
      impostorSolana: crypto.randomBytes(32).toString('hex'),
    };
    fs.writeFileSync(EXTERNAL_KEYS_FILE, JSON.stringify(k), { mode: 0o600 });
  }
  return JSON.parse(fs.readFileSync(EXTERNAL_KEYS_FILE, 'utf8'));
}
export function externalPublic() {
  const k = externalKeys();
  const sol = (h) => Buffer.from(ed.getPublicKey(Buffer.from(h, 'hex'))).toString('hex');
  const evmPub = Buffer.from(secp256k1.getPublicKey(Buffer.from(k.merchantEvm, 'hex'), false)).toString('hex');
  return {
    merchantSolana: { namespace: 'solana:devnet', key_type: 'ed25519', public_key_hex: sol(k.merchantSolana), address: base58.encode(Buffer.from(sol(k.merchantSolana), 'hex')) },
    merchantEvm: { namespace: 'eip155:84532', key_type: 'secp256k1-uncompressed', public_key_hex: evmPub, address: evmAddress(evmPub) },
    impostorSolana: { namespace: 'solana:devnet', key_type: 'ed25519', public_key_hex: sol(k.impostorSolana), address: base58.encode(Buffer.from(sol(k.impostorSolana), 'hex')) },
  };
}

/** CIS-8 bindings: Fjordhaven's Solana and EVM payout keys, and the impostor's own Solana key. */
async function keys(d) {
  const priv = externalKeys();
  const pub = externalPublic();
  const plan = [['merchantSolana', 'merchant', 'solana-ed25519'], ['merchantEvm', 'merchant', 'ethereum-personal-sign'], ['impostorSolana', 'impostor', 'solana-ed25519']];
  d.externalKeys ??= {};
  for (const [name, role, scheme] of plan) {
    const k = pub[name];
    const owner = roleAccount(role);
    const existing = await ownerOfKey(k);
    if (!existing) {
      const canon = await mcp('build_cis8_canonical_bytes', { concordium_account: owner.address, external_namespace: k.namespace,
        external_key_namespace: k.namespace, external_key_type: k.key_type, external_public_key_hex: k.public_key_hex, proof_scheme: scheme });
      const bytes = Buffer.from(canon.canonical_bytes_hex ?? canon.bytes_hex ?? canon.hex, 'hex');
      const signature_hex = signExternal(scheme, bytes, Buffer.from(priv[name], 'hex'), ed);
      const built = await mcp('build_cis8_register', { sender: owner.address, external_key: { namespace: k.namespace, key_type: k.key_type, public_key_hex: k.public_key_hex },
        proof: { scheme, signature_hex }, metadata: [{ key: 'purpose', value: 'payout' }] });
      const tx = await submitBuilt(owner, built, `cis8 ${name}`);
      d.externalKeys[name] = { ...k, owner: owner.address, scheme, tx: tx.hash, txUrl: explorer.tx(tx.hash) };
    } else d.externalKeys[name] = { ...d.externalKeys[name], ...k, owner: existing.owner, scheme };
    console.log(`CIS-8 ${name}: ${k.address} -> ${(await ownerOfKey(k))?.owner}`);
  }
}

/** Agent Cards with the official badge extension; written to site/cards and their SHA-256 pinned on chain. */
async function cards(d) {
  const pub = externalPublic();
  fs.mkdirSync(path.join(SITE_DIR, 'cards'), { recursive: true });
  for (const [key, a] of Object.entries(AGENTS)) {
    const reg = d.agents[key];
    const badge = await mcp('get_badge_json', { token_address: reg.badge });
    const extensions = [badge.extension];
    if (key === 'merchant') {
      extensions.push({ uri: PAYOUT_KEYS_EXTENSION, description: 'Payout keys on other chains, each bound to the owner account in CIS-8', required: false,
        params: { keys: [pub.merchantSolana, pub.merchantEvm].map(({ namespace, key_type, public_key_hex }) => ({ namespace, key_type, public_key_hex })) } });
    }
    const card = {
      name: a.name, description: a.description, url: a.url, version: '1.0.0',
      capabilities: { extensions }, defaultInputModes: ['application/json'], defaultOutputModes: ['application/json'],
      skills: a.skills, registrations: [badge.registrations_entry],
    };
    const bytes = Buffer.from(`${JSON.stringify(card, null, 2)}\n`);
    fs.writeFileSync(path.join(SITE_DIR, 'cards', `${a.slug}.json`), bytes);
    const uri = cardUrl(a.slug);
    const hash = sha256Hex(bytes);
    const onChain = await agentOf(reg.tokenId);
    if (onChain.agentUri !== uri || onChain.metadataHash !== hash) {
      const built = await mcp('build_set_agent_uri', { token_id: String(reg.tokenId), agent_uri: uri, metadata_hash_hex: hash, sender: reg.owner });
      const tx = await submitBuilt(roleAccount(a.role), built, `setAgentURI ${key}`);
      reg.setUriTx = tx.hash;
      reg.setUriTxUrl = explorer.tx(tx.hash);
    }
    Object.assign(reg, { cardUri: uri, cardSha256: hash });
    console.log(`card ${key}: ${uri} sha256 ${hash.slice(0, 16)}...`);
  }
}

const STEPS = { accounts, contract, agents, keys, cards, 'new-anchor': newAnchor };
export async function run(names = ['accounts', 'contract', 'agents', 'keys', 'cards']) {
  const d = deployment();
  for (const n of names) { console.log(`== ${n}`); await STEPS[n](d); saveDeployment(d); }
  return d;
}
export { STEPS };

if (import.meta.url === `file://${process.argv[1]}`) {
  await run(process.argv.slice(2).length ? process.argv.slice(2) : undefined);
  process.exit(0);
}
