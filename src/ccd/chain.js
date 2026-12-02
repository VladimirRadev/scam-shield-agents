// gRPC client, transaction submission and contract calls against the Concordium testnet node.
import {
  AccountAddress, CcdAmount, ContractAddress, ContractName, Energy, EntrypointName, Parameter, ReceiveName,
  Transaction, TransactionExpiry, TransactionHash, deserializeReceiveReturnValue, getEmbeddedModuleSchema,
  serializeUpdateContractParameters,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import { GRPC } from '../config.js';

let client;
export const grpc = () => (client ??= new ConcordiumGRPCNodeClient(GRPC.host, GRPC.port, credentials.createSsl()));

export const bigintJson = (_k, v) => (typeof v === 'bigint' ? v.toString() : v);

/** Retries a node call a few times; the public testnet node gives no availability guarantee. */
export async function retry(fn, tries = 4) {
  for (let i = 1; ; i++) {
    try { return await fn(); } catch (e) {
      if (i >= tries || /rejected|NotOwner|invalid/i.test(String(e))) throw e;
      await new Promise((r) => setTimeout(r, 1000 * i));
    }
  }
}

/** Signs and submits a built transaction for `account` ({address, signer}), waits for finalization. */
export async function send(account, builder, label = 'tx') {
  const sender = AccountAddress.fromBase58(account.address);
  const nonce = (await retry(() => grpc().getNextAccountNonce(sender))).nonce;
  const tx = builder.addMetadata({ sender, nonce, expiry: TransactionExpiry.futureMinutes(5) }).build();
  const hash = await grpc().sendTransaction(await Transaction.signAndFinalize(tx, account.signer));
  const out = await grpc().waitForTransactionFinalization(hash);
  const s = out.summary;
  if (s.transactionType === 'failed') {
    throw new Error(`${label} rejected: ${JSON.stringify(s.rejectReason ?? s.failedTransactionType ?? s, bigintJson).slice(0, 400)}`);
  }
  return { hash: TransactionHash.toHexString(hash), summary: s };
}

export function updateContract(account, contract, receiveName, param, energy = 30000, label = receiveName) {
  return send(account, Transaction.updateContract({
    amount: CcdAmount.zero(), address: ContractAddress.create(contract.index, contract.subindex),
    receiveName: ReceiveName.fromString(receiveName), message: param,
  }, Energy.create(energy)), label);
}

const schemas = new Map();
/** Embedded schema of a contract instance's module, cached. */
export async function contractSchema(contract) {
  const key = `${contract.index}`;
  if (!schemas.has(key)) {
    const info = await retry(() => grpc().getInstanceInfo(ContractAddress.create(contract.index, contract.subindex)));
    const schema = await getEmbeddedModuleSchema(await retry(() => grpc().getModuleSource(info.sourceModule)));
    schemas.set(key, schema);
  }
  return schemas.get(key);
}

/** Calls a view entrypoint with a JSON parameter and decodes the JSON return value using the embedded schema. */
export async function view(contract, contractName, entrypoint, paramJson) {
  const schema = await contractSchema(contract);
  const cn = ContractName.fromString(contractName);
  const ep = EntrypointName.fromString(entrypoint);
  const parameter = paramJson === undefined ? Parameter.empty() : serializeUpdateContractParameters(cn, ep, paramJson, schema.buffer, schema.version);
  const res = await retry(() => grpc().invokeContract({
    contract: ContractAddress.create(contract.index, contract.subindex),
    method: ReceiveName.create(cn, ep), parameter,
  }));
  if (res.tag !== 'success') throw new Error(`${contractName}.${entrypoint} failed: ${JSON.stringify(res.reason ?? res, bigintJson).slice(0, 300)}`);
  return deserializeReceiveReturnValue(res.returnValue.buffer ?? res.returnValue, schema.buffer, cn, ep, schema.version);
}

export const paramHex = (hex) => Parameter.fromHexString(hex);
