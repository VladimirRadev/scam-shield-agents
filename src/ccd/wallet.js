// Test identities, accounts and named roles. Identities come from the "Concordium testnet IP", which issues an
// identity from FICTIONAL attributes typed into its test form (no documents). Everything here is headless: no wallet
// extension and no browser. Secrets stay in KEY_DIR with mode 0600 and are never printed.
import fs from 'node:fs';
import path from 'node:path';
import { generateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import {
  AccountAddress, AttributesKeys, ConcordiumHdWallet, TransactionExpiry, buildBasicAccountSigner,
  createCredentialPayloadNoSeed, createIdentityRequestWithKeys, getAccountAddress,
  serializeCredentialDeploymentPayload, signCredentialTransaction,
} from '@concordium/web-sdk';
import { KEY_DIR, NETWORK, WALLET_PROXY } from '../config.js';
import { grpc, retry } from './chain.js';

const IDENTITY_INDEX = 0;
const file = (name) => path.join(KEY_DIR, name);
const readJson = (name) => JSON.parse(fs.readFileSync(file(name), 'utf8'));
function writeSecret(name, obj) {
  fs.mkdirSync(KEY_DIR, { recursive: true, mode: 0o700 });
  fs.writeFileSync(file(name), JSON.stringify(obj, null, 2), { mode: 0o600 });
  fs.chmodSync(file(name), 0o600);
}

// The first test identity ("mira") was made by the feasibility spike and keeps its original file names.
const identityFiles = (label) => (label === 'mira'
  ? { seed: 'seed.json', object: 'identity-object.json' }
  : { seed: `identity-${label}.seed.json`, object: `identity-${label}.object.json` });

export const hasIdentity = (label) => fs.existsSync(file(identityFiles(label).object));

export function loadIdentity(label) {
  const f = identityFiles(label);
  const { seedPhrase } = readJson(f.seed);
  const { ipIndex, identityObject } = readJson(f.object);
  return { label, seedPhrase, ipIndex, identityObject, wallet: ConcordiumHdWallet.fromSeedPhrase(seedPhrase, NETWORK) };
}

export async function identityProvider(ipIndex) {
  const ips = await (await fetch(`${WALLET_PROXY}/v2/ip_info`)).json();
  return ips.find((p) => p.ipInfo.ipIdentity === ipIndex);
}

/**
 * Issues a new test identity from the "Concordium testnet IP". `attrs` are fictional test attributes as the IdP's
 * own form asks ("Use fictional information, not real personal or company details").
 */
export async function issueIdentity(label, attrs) {
  if (hasIdentity(label)) return loadIdentity(label);
  const f = identityFiles(label);
  if (!fs.existsSync(file(f.seed))) writeSecret(f.seed, { network: NETWORK, seedPhrase: generateMnemonic(wordlist, 256) });
  const { seedPhrase } = readJson(f.seed);
  const ips = await (await fetch(`${WALLET_PROXY}/v2/ip_info`)).json();
  const ip = ips.find((p) => p.ipInfo.ipDescription.name === 'Concordium testnet IP');
  const ipIndex = ip.ipInfo.ipIdentity;
  const w = ConcordiumHdWallet.fromSeedPhrase(seedPhrase, NETWORK);
  const idObjectRequest = createIdentityRequestWithKeys({
    ipInfo: ip.ipInfo, arsInfos: ip.arsInfos, globalContext: await grpc().getCryptographicParameters(),
    arThreshold: Math.min(Object.keys(ip.arsInfos).length - 1, 255),
    prfKey: w.getPrfKey(ipIndex, IDENTITY_INDEX).toString('hex'),
    idCredSec: w.getIdCredSec(ipIndex, IDENTITY_INDEX).toString('hex'),
    blindingRandomness: w.getSignatureBlindingRandomness(ipIndex, IDENTITY_INDEX).toString('hex'),
  });
  const redirect = 'http://localhost:4173/confirm-identity';
  let url = `${ip.metadata.issuanceStart}?${new URLSearchParams({ scope: 'identity', response_type: 'code', redirect_uri: redirect, state: JSON.stringify({ idObjectRequest }) })}`;
  let init = { redirect: 'manual' };
  for (let hop = 0; hop < 10; hop++) {
    const r = await fetch(url, init);
    init = { redirect: 'manual' };
    const loc = r.headers.get('location');
    if (!loc) { // the IdP's test form: copy its hidden fields, add the fictional attributes, POST it
      const html = await r.text();
      const action = /<form[^>]*action="([^"]+)"/.exec(html)?.[1];
      if (!action) throw new Error('identity provider returned an unexpected page');
      const form = new URLSearchParams();
      for (const m of html.matchAll(/<input\s+type="hidden"\s+name="([^"]+)"\s+value="([^"]*)"/g)) form.set(m[1], m[2]);
      for (const [k, v] of Object.entries(attrs)) form.set(k, v);
      url = new URL(action, url).toString();
      init = { method: 'POST', body: form, redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' } };
      continue;
    }
    if (loc.startsWith(redirect)) {
      const p = new URLSearchParams(new URL(loc).hash.slice(1));
      if (p.get('error')) throw new Error(`identity provider error: ${p.get('error')}`);
      for (let i = 0; i < 60; i++) {
        const s = await (await fetch(p.get('code_uri'))).json();
        if (s.status === 'done') {
          writeSecret(f.object, { ipIndex, identityObject: s.token.identityObject.value });
          return loadIdentity(label);
        }
        if (s.status === 'error') throw new Error(`identity provider error: ${JSON.stringify(s.detail)}`);
        await new Promise((res) => setTimeout(res, 3000));
      }
      throw new Error('identity still pending after 3 minutes');
    }
    url = new URL(loc, url).toString();
  }
  throw new Error('identity issuance: too many redirects');
}

export function accountKeys(identity, credNumber) {
  const { wallet, ipIndex } = identity;
  return {
    signKey: wallet.getAccountSigningKey(ipIndex, IDENTITY_INDEX, credNumber).toString('hex'),
    verifyKey: wallet.getAccountPublicKey(ipIndex, IDENTITY_INDEX, credNumber).toString('hex'),
  };
}

/**
 * Deploys account credential `credNumber` of an identity, which creates a new account. The attribute commitment
 * randomness is derived per attribute INDEX (AttributesKeys[name]); deriving it from the name gives an account whose
 * zero-knowledge proofs always fail (found in the feasibility spike).
 */
export async function createAccount(identity, credNumber) {
  const { wallet, ipIndex, identityObject } = identity;
  const global = await grpc().getCryptographicParameters();
  const ip = await identityProvider(ipIndex);
  const expected = AccountAddress.toBase58(getAccountAddress(wallet.getCredentialId(ipIndex, IDENTITY_INDEX, credNumber, global).toString('hex')));
  if (await accountExists(expected)) return expected;
  const attributeRandomness = Object.fromEntries(Object.keys(AttributesKeys).filter((k) => isNaN(Number(k)))
    .map((k) => [k, wallet.getAttributeCommitmentRandomness(ipIndex, IDENTITY_INDEX, credNumber, AttributesKeys[k]).toString('hex')]));
  const keys = accountKeys(identity, credNumber);
  const payload = createCredentialPayloadNoSeed({
    ipInfo: ip.ipInfo, arsInfos: ip.arsInfos, globalContext: global, idObject: identityObject, revealedAttributes: [], credNumber,
    idCredSec: wallet.getIdCredSec(ipIndex, IDENTITY_INDEX).toString('hex'),
    prfKey: wallet.getPrfKey(ipIndex, IDENTITY_INDEX).toString('hex'),
    sigRetrievelRandomness: wallet.getSignatureBlindingRandomness(ipIndex, IDENTITY_INDEX).toString('hex'),
    credentialPublicKeys: { keys: { 0: { schemeId: 'Ed25519', verifyKey: keys.verifyKey } }, threshold: 1 },
    attributeRandomness,
  }, TransactionExpiry.futureMinutes(5));
  const sig = await signCredentialTransaction(payload, keys.signKey);
  const hash = await grpc().sendCredentialDeploymentTransaction(serializeCredentialDeploymentPayload([sig], payload), payload.expiry);
  await grpc().waitForTransactionFinalization(hash);
  return AccountAddress.toBase58(getAccountAddress(payload.unsignedCdi.credId));
}

export async function accountExists(address) {
  try { await grpc().getAccountInfo(AccountAddress.fromBase58(address)); return true; } catch { return false; }
}

export async function balanceCcd(address) {
  const i = await retry(() => grpc().getAccountInfo(AccountAddress.fromBase58(address)));
  return Number(i.accountAmount.microCcdAmount) / 1e6;
}

/** Testnet faucet used by the Concordium wallets: 20,000 CCD, once per account with no incoming transfers. */
export async function faucet(address) {
  const r = await fetch(`${WALLET_PROXY}/v0/testnetGTUDrop/${address}`, { method: 'PUT' });
  return { status: r.status, body: (await r.text()).slice(0, 200) };
}

// Roles name the accounts the product uses. Only correctly created accounts are ever given a role.
export const roleFile = (role) => `role-${role}.json`;
export const hasRole = (role) => fs.existsSync(file(roleFile(role)));
export function saveRole(role, identityLabel, credNumber, address) {
  writeSecret(roleFile(role), { role, identity: identityLabel, credNumber, address });
}

/** The account behind a role, with its signer. Keys are re-derived from the identity seed, never stored apart. */
export function roleAccount(role) {
  const r = readJson(roleFile(role));
  const identity = loadIdentity(r.identity);
  const keys = accountKeys(identity, r.credNumber);
  return { ...r, identity, signKey: keys.signKey, verifyKey: keys.verifyKey, signer: buildBasicAccountSigner(keys.signKey) };
}
