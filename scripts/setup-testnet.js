// Idempotent testnet setup. Every step first checks chain state or local files and is skipped when already done.
// Public results go to deployment.testnet.json (committed); secrets stay in KEY_DIR (0600).
//   node --import tsx scripts/setup-testnet.js [step...]   steps: accounts contract agents keys cards (default: all)
import fs from 'node:fs';
import { DEPLOYMENT_FILE, explorer } from '../src/config.js';
import { deploy, latest } from '../src/ccd/anchor.js';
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
  // "mira" already exists from the feasibility spike (fictional Mira Lindholm, Denmark, born 1990).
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
  if (d.auditAnchor?.contract) { console.log('audit_anchor exists', d.auditAnchor.contract, await latest(d.auditAnchor.contract)); return; }
  const r = await deploy(roleAccount('shield'));
  d.auditAnchor = { ...r, owner: roleAccount('shield').address, explorer: explorer.instance(r.contract.index, r.contract.subindex) };
  console.log('audit_anchor deployed', JSON.stringify(d.auditAnchor));
}

const STEPS = { accounts, contract };
export async function run(names = Object.keys(STEPS)) {
  const d = deployment();
  for (const n of names) { console.log(`== ${n}`); await STEPS[n](d); saveDeployment(d); }
  return d;
}
export { STEPS };

if (import.meta.url === `file://${process.argv[1]}`) {
  await run(process.argv.slice(2).length ? process.argv.slice(2) : undefined);
  process.exit(0);
}
