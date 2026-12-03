// Starts the three local services of the demo and keeps them running: Scam Shield (8790), Fjordhaven Data (8791) and
// the impostor (8792). The Agent Cards are on GitHub Pages. Stop with Ctrl+C.
import { startMerchant } from '../src/agents/merchant.js';
import { startShield } from '../src/shield/server.js';

process.on('unhandledRejection', (e) => console.error('unhandled rejection (ignored):', String(e).slice(0, 160)));
await startShield();
await startMerchant({ kind: 'merchant' });
await startMerchant({ kind: 'impostor' });
console.log('shield :8790  fjordhaven :8791  impostor :8792  (Ctrl+C to stop)');
