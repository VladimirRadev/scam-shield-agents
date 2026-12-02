// Verify and Access V1 (Concordium ID): the service anchors a verification request on chain (VRA), the agent's
// owner answers with an account-bound zero-knowledge presentation, the service checks it and anchors an audit
// record (VAA). The replay and context checks are done here, because SDK 12.1.0's createChecked reports a context
// mismatch from an un-awaited promise (an unhandledRejection) instead of returning "failed".
import { randomUUID } from 'node:crypto';
import _JB from 'json-bigint';
import {
  AccountAddress, CredentialRegistrationId, CredentialStatus, IdentityProviderDID, TransactionHash, VerifiablePresentationV1,
  VerificationAuditRecordV1, VerificationRequestV1, createAccountCommitmentInputWithHdWallet, sha256,
} from '@concordium/web-sdk';
import { NETWORK } from '../config.js';
import { bigintJson, grpc, retry } from './chain.js';

const JSONBig = _JB({ alwaysParseAsBig: true, useNativeBigInt: true });
export const SANCTIONED = ['RU', 'BY', 'IR', 'KP', 'SY', 'CU']; // example list for the demo policy
const TRUSTED_IDPS = [0]; // testnet: the Concordium testnet IP

/** What a buyer agent's owner must prove: an adult, not resident in a sanctioned country. Nothing is revealed. */
export function sessionClaims() {
  return VerificationRequestV1.claimsBuilder()
    .addAccountClaims(TRUSTED_IDPS.map((i) => new IdentityProviderDID(NETWORK, i)), (b) => {
      b.addMinimumAge(18);
      b.addNonMembership('countryOfResidence', SANCTIONED);
    })
    .getClaims();
}

/** Service side: creates and anchors a single-use request. Returns the request JSON to send to the prover. */
export async function createRequest(service, resourceId, contextString) {
  const context = VerificationRequestV1.createSimpleContext(sha256([Buffer.from(randomUUID())]), randomUUID(), resourceId, contextString);
  const request = await VerificationRequestV1.createAndAnchor(grpc(), { sender: AccountAddress.fromBase58(service.address), signer: service.signer },
    context, sessionClaims(), { info: 'scam-shield session' });
  await grpc().waitForTransactionFinalization(request.transactionRef);
  return { request, requestJson: JSONBig.stringify(request), vraTx: request.transactionRef.toString() };
}

/** Prover side (the buyer agent, holding its owner's identity seed): builds the account-bound presentation. */
export async function prove(requestJson, account) {
  const req = VerificationRequestV1.fromJSON(JSONBig.parse(requestJson));
  const { wallet, ipIndex, identityObject } = account.identity;
  const subject = req.subjectClaims[0];
  const statements = VerifiablePresentationV1.noRevealRequestedStatements(subject.statements);
  const global = await grpc().getCryptographicParameters();
  const credId = wallet.getCredentialId(ipIndex, 0, account.credNumber, global).toString('hex');
  const input = createAccountCommitmentInputWithHdWallet(statements, ipIndex, identityObject.attributeList, wallet, 0, account.credNumber);
  const claims = VerifiablePresentationV1.createAccountClaims(NETWORK, CredentialRegistrationId.fromHexString(credId), ipIndex, statements);
  const p = await VerifiablePresentationV1.createFromAnchor(grpc(), req, [claims], [input], []);
  return JSONBig.stringify(p);
}

const norm = (x) => JSON.stringify(x, bigintJson);
// The prover's statements come back with membership sets sorted; compare sets order-independently.
const normStatements = (list) => norm(list.map((s) => (Array.isArray(s.set) ? { ...s, set: [...s.set].sort() } : s)));

/**
 * Our own replay/context check, run BEFORE any cryptographic verification:
 * every given context item of the request (nonce, connection id, resource id, context string) must appear
 * unchanged in the presentation, and the BlockHash the prover filled in must be the block of THIS request's anchor.
 * Returns an error string, or null when the presentation belongs to this request.
 */
export function contextMismatch(requestJsonObj, presentationJsonObj, anchorBlockHash) {
  const rc = requestJsonObj.requestContext ?? requestJsonObj.context;
  const pc = presentationJsonObj.presentationContext;
  if (!rc || !pc) return 'missing context';
  for (const g of rc.given) {
    if (!pc.given.some((x) => x.label === g.label && norm(x.context) === norm(g.context))) return `context item ${g.label} does not match this request`;
  }
  for (const label of rc.requested) {
    const filled = pc.requested.find((x) => x.label === label);
    if (!filled) return `requested context ${label} not provided`;
    if (label === 'BlockHash' && String(filled.context).toLowerCase() !== String(anchorBlockHash).toLowerCase()) return 'block hash is not the block of this request anchor';
  }
  return null;
}

/**
 * Service side: verifies a presentation for an anchored request. Returns { ok, account, error }.
 * Order: context/replay check -> statements equal the requested ones -> proof + credential status against chain.
 */
export async function verifyPresentation(request, presentationJson) {
  let pres;
  try { pres = VerifiablePresentationV1.fromJSON(JSONBig.parse(presentationJson)); } catch (e) { return { ok: false, error: `unreadable presentation: ${e.message}` }; }
  const reqJ = JSON.parse(JSONBig.stringify(request));
  const presJ = JSON.parse(JSONBig.stringify(pres));
  const anchor = await retry(() => grpc().getBlockItemStatus(request.transactionRef));
  const blockHash = anchor.status === 'finalized' ? anchor.outcome.blockHash.toString() : null;
  if (!blockHash) return { ok: false, error: 'request anchor not finalized' };
  const mismatch = contextMismatch(reqJ, presJ, blockHash);
  if (mismatch) return { ok: false, error: `replay or wrong request: ${mismatch}` };

  if (pres.verifiableCredential.length !== 1) return { ok: false, error: 'expected exactly one credential' };
  const cred = pres.verifiableCredential[0];
  if (!cred.type.includes('ConcordiumAccountBasedCredential')) return { ok: false, error: 'an account-bound credential is required' };
  if (normStatements(cred.credentialSubject.statement) !== normStatements(reqJ.subjectClaims[0].statements)) return { ok: false, error: 'proved statements differ from the requested ones' };

  let v;
  try { v = await VerifiablePresentationV1.verifyWithNode(pres, grpc(), NETWORK); } catch (e) { v = { type: 'failed', error: e }; }
  if (v.type !== 'success') return { ok: false, error: `proof rejected: ${String(v.error?.message ?? v.error)}` };
  if (v.result.credentialsStatus.some((s) => s !== CredentialStatus.Active)) return { ok: false, error: `credential not active: ${v.result.credentialsStatus.map((s) => CredentialStatus[s]).join(',')}` };

  const credId = String(cred.credentialSubject.id).split(':').pop();
  const info = await retry(() => grpc().getAccountInfo(CredentialRegistrationId.fromHexString(credId)));
  return { ok: true, account: AccountAddress.toBase58(info.accountAddress), presentation: pres };
}

/** Service side: anchors the verification audit record (VAA) on chain. Uses create + registerAnchor only. */
export async function anchorAudit(service, request, presentation) {
  const record = VerificationAuditRecordV1.create(randomUUID(), request, presentation);
  const sender = AccountAddress.fromBase58(service.address);
  const sequenceNumber = (await retry(() => grpc().getNextAccountNonce(sender))).nonce;
  const hash = await VerificationAuditRecordV1.registerAnchor(record, grpc(), { sender, sequenceNumber, signer: service.signer }, { info: 'scam-shield session' });
  await grpc().waitForTransactionFinalization(hash);
  return TransactionHash.toHexString(hash);
}
