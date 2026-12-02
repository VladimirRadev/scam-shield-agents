// Starts the four local services of the demo and keeps them running: Agent Cards (8787), Scam Shield (8790),
// Fjordhaven Data (8791) and the impostor (8792). Stop with Ctrl+C.
import { startCards } from '../src/agents/cards-server.js';
import { startMerchant } from '../src/agents/merchant.js';
import { startShield } from '../src/shield/server.js';

process.on('unhandledRejection', (e) => console.error('unhandled rejection (ignored):', String(e).slice(0, 160)));
await startCards();
await startShield();
await startMerchant({ kind: 'merchant' });
await startMerchant({ kind: 'impostor' });
console.log('cards :8787  shield :8790  fjordhaven :8791  impostor :8792  (Ctrl+C to stop)');
