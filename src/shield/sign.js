// Verdict signatures: ed25519 with the Scam Shield account's own key, so anyone can check a verdict against the
// public key that the account's credential holds on chain.
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { canonical } from './log.js';

ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));

// Domain prefix: a verdict signature can never be confused with a signature over some other JSON.
export const VERDICT_DOMAIN = 'scam-shield-agents/verdict/v1\n';
const body = (v) => { const { signature, ...rest } = v; return Buffer.from(VERDICT_DOMAIN + canonical(rest)); };
export const signVerdict = (verdict, signKeyHex) => ({ ...verdict, signature: Buffer.from(ed.sign(body(verdict), Buffer.from(signKeyHex, 'hex'))).toString('hex') });
export function verifyVerdict(verdict, verifyKeyHex) {
  try { return ed.verify(Buffer.from(verdict.signature, 'hex'), body(verdict), Buffer.from(verifyKeyHex, 'hex')); } catch { return false; }
}
