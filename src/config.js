// Network constants and file locations. Secrets never live in the repository: identities, seeds and role files
// are in KEY_DIR (default ~/.config/hackathons/concordium, folder 0700, files 0600).
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const NETWORK = 'Testnet';
export const CAIP2 = 'ccd:4221332d34e1694168c2a0c0b3fd0f27'; // CAIP-2 id of Concordium testnet (x402 + badge format)
export const GRPC = { host: process.env.CCD_GRPC_HOST ?? 'grpc.testnet.concordium.com', port: Number(process.env.CCD_GRPC_PORT ?? 20000) };
export const WALLET_PROXY = 'https://wallet-proxy.testnet.concordium.com';
export const MCP_URL = process.env.AGENT_REGISTRY_MCP ?? 'https://agent-registry-mcp.concordium.com/mcp';
export const INDEXER_URL = process.env.AGENT_REGISTRY_INDEXER ?? 'https://agent-registry-indexer.concordium.com';
export const CIS8004 = { index: 12802n, subindex: 0n }; // official testnet Agent Registry
export const CIS8 = { index: 12801n, subindex: 0n }; // official testnet External Key Registry

export const ROOT = fileURLToPath(new URL('..', import.meta.url));
export const KEY_DIR = process.env.SHIELD_KEY_DIR ?? path.join(os.homedir(), '.config/hackathons/concordium');
export const STATE_DIR = process.env.SHIELD_STATE_DIR ?? path.join(ROOT, 'state');
export const SITE_DIR = path.join(ROOT, 'site');
export const DEPLOYMENT_FILE = path.join(ROOT, 'deployment.testnet.json'); // public ids only, committed

const EXPLORER = 'https://ccdexplorer.io/testnet';
export const explorer = {
  tx: (h) => `${EXPLORER}/transaction/${h}`,
  account: (a) => `${EXPLORER}/account/${a}`,
  instance: (i, s = 0) => `${EXPLORER}/instance/${i}/${s}`,
};
