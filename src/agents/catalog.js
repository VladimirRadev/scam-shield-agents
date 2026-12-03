// The demo agents: who owns them, where their services and cards live. The services run locally for the testnet run;
// the Agent Cards are published on GitHub Pages (https), and the setup step "cards" pins their hashes on chain.
export const CARD_BASE_URL = (process.env.CARD_BASE_URL ?? 'https://vladimirradev.github.io/scam-shield-agents').replace(/\/$/, '');
export const SHIELD_URL = process.env.SHIELD_URL ?? 'http://127.0.0.1:8790';
export const MERCHANT_URL = process.env.MERCHANT_URL ?? 'http://127.0.0.1:8791';

export const AGENTS = {
  shield: {
    role: 'shield', slug: 'scam-shield', name: 'Scam Shield',
    description: 'Checks a payment before an AI agent sends it: verified-human owner, payee address binding (Verification of Payee across chains), 39 scam signals in the payment request, verified reports. Paid per check over x402; every verdict is signed and anchored on Concordium.',
    url: SHIELD_URL,
    skills: [{ id: 'check-payment', name: 'Check a payment before sending it', description: 'POST /v1/check-payment with an x402 payment; returns a signed PAY, HOLD or BLOCK verdict.', tags: ['payments', 'fraud', 'x402'] },
      { id: 'report-scam', name: 'Report a scam agent or address', description: 'POST /v1/report; only verified humans (Concordium ID session) can report, once per account and target.', tags: ['reputation'] }],
  },
  merchant: {
    role: 'merchant', slug: 'fjordhaven-data', name: 'Fjordhaven Data',
    description: 'Sells a small Nordic port-traffic dataset to agents over x402.',
    url: MERCHANT_URL,
    skills: [{ id: 'dataset', name: 'Nordic port traffic dataset', description: 'GET /dataset, paid over x402 (2 CCD).', tags: ['data', 'x402'] }],
  },
  buyer: {
    role: 'buyer', slug: 'errand-agent', name: "Mira's errand agent",
    description: 'Buys data and services for its owner and checks every payee with Scam Shield before it pays.',
    url: 'mcp://scam-shield-agents/errand',
    skills: [{ id: 'errands', name: 'Pay for data and services', description: 'Pays x402 sellers after a PAY verdict.', tags: ['payments'] }],
  },
  impostor: {
    role: 'impostor', slug: 'fjordhaven-data-lookalike', name: 'Fjordhaven Data',
    description: 'Look-alike of Fjordhaven Data used to demonstrate payment redirection fraud (demo only).',
    url: 'http://127.0.0.1:8792',
    skills: [{ id: 'dataset', name: 'Nordic port traffic dataset', description: 'Same name, different owner.', tags: ['data'] }],
  },
};

export const cardUrl = (slug) => `${CARD_BASE_URL}/cards/${slug}.json`;
