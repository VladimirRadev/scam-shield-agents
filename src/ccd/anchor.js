// Client for the audit_anchor contract (contracts/audit_anchor): deploy, anchor a log head, read the latest anchor.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { CcdAmount, ContractName, Energy, ModuleReference, Parameter, Transaction, TransactionHash } from '@concordium/web-sdk';
import { ROOT } from '../config.js';
import { grpc, retry, send, updateContract, view } from './chain.js';

export const MODULE_FILE = path.join(ROOT, 'contracts/audit_anchor/concordium-out/module.wasm.v1');

export function moduleRef() {
  return crypto.createHash('sha256').update(fs.readFileSync(MODULE_FILE)).digest('hex');
}

/** Deploys the module if it is not on chain yet and creates an instance owned by `owner`. */
export async function deploy(owner) {
  const source = fs.readFileSync(MODULE_FILE);
  const ref = moduleRef();
  let deployTx = null;
  try { await grpc().getModuleSource(ModuleReference.fromHexString(ref)); } catch {
    deployTx = (await send(owner, Transaction.deployModule({ source: source.subarray(8), version: 1 }), 'deployModule')).hash;
  }
  const init = await send(owner, Transaction.initContract({
    amount: CcdAmount.zero(), moduleRef: ModuleReference.fromHexString(ref),
    initName: ContractName.fromString('audit_anchor'), param: Parameter.empty(),
  }, Energy.create(30000)), 'initContract');
  const a = init.summary.contractInitialized.address;
  return { moduleRef: ref, deployTx, initTx: init.hash, contract: { index: a.index.toString(), subindex: a.subindex.toString() } };
}

const addr = (c) => ({ index: BigInt(c.index), subindex: BigInt(c.subindex) });

export async function anchor(owner, contract, seq, headHex) {
  const p = Buffer.alloc(40);
  p.writeBigUInt64LE(BigInt(seq), 0);
  Buffer.from(headHex, 'hex').copy(p, 8);
  return (await updateContract(owner, addr(contract), 'audit_anchor.anchor', Parameter.fromBuffer(p), 30000, 'anchor')).hash;
}

/** Latest anchor from chain: { seq, head, at } or null. */
export async function latest(contract) {
  const r = await view(addr(contract), 'audit_anchor', 'latest', undefined);
  const a = r && 'Some' in r ? r.Some[0] : null;
  return a ? { seq: Number(a.seq), head: a.head, at: a.at } : null;
}

/**
 * Reads one anchor from chain by its transaction: the transaction must be finalized and be an update of OUR
 * audit_anchor instance, and its Anchored event (tag 0, seq u64 LE, head 32 bytes, time u64 LE) is decoded.
 */
export async function anchorFromTx(txHash, contract) {
  const s = await retry(() => grpc().getBlockItemStatus(TransactionHash.fromHexString(txHash)));
  if (s.status !== 'finalized') return null;
  for (const u of s.outcome.summary.events ?? []) {
    if (u.tag !== 'Updated' || String(u.address.index) !== String(contract.index) || String(u.address.subindex) !== String(contract.subindex)) continue;
    for (const hex of u.events ?? []) {
      const b = Buffer.from(String(hex), 'hex');
      if (b.length === 49 && b[0] === 0) return { seq: Number(b.readBigUInt64LE(1)), head: b.subarray(9, 41).toString('hex'), at: Number(b.readBigUInt64LE(41)) };
    }
  }
  return null;
}
