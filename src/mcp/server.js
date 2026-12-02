// MCP server (stdio) that gives any MCP agent, for example Claude Code, the errand agent's guarded payment tools.
// The agent can pay an invoice only through `pay_invoice`, which asks Scam Shield first and pays only on PAY.
// stdout carries JSON-RPC only; diagnostics go to stderr.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { CAIP2, explorer } from '../config.js';
import { roleAccount } from '../ccd/wallet.js';
import { Errand } from '../agents/errand.js';

process.on('unhandledRejection', (e) => console.error('unhandled rejection (ignored):', String(e).slice(0, 160)));

export function createMcp(errand = new Errand({ account: roleAccount(process.env.ERRAND_ROLE ?? 'buyer') })) {
  const server = new McpServer({ name: 'scam-shield-errand-agent', version: '0.1.0' });
  const text = (obj) => ({ content: [{ type: 'text', text: JSON.stringify(obj, null, 2) }] });
  const summary = (v) => v && ({
    decision: v.decision, reasons: v.reasons.map((r) => `${r.severity.toUpperCase()} ${r.code}: ${r.text}`),
    verdictId: v.id, shieldFee: explorer.tx(v.payment.tx), payeeBinding: v.checks.payeeBinding,
  });

  server.registerTool('pay_invoice', {
    title: 'Pay an invoice (guarded)',
    description: 'Reads an invoice URL, gets the seller x402 terms, asks Scam Shield whether the payee is safe, and pays from the agent account ONLY if the verdict is PAY. Returns the verdict and, if paid, the purchase and its CCDExplorer link.',
    inputSchema: { invoice_url: z.string().url().describe('URL of the invoice (GET returns {text, payeeBadge, payUrl})') },
  }, async ({ invoice_url }) => {
    const r = await errand.payInvoice(invoice_url);
    return text({ invoiceFrom: r.invoice.from, claimedBadge: r.invoice.payeeBadge, verdict: summary(r.verdict), paid: r.paid,
      payment: r.paid ? explorer.tx(r.result.payment.tx) : null, result: r.paid ? r.result.dataset : 'not paid' });
  });

  server.registerTool('check_payment', {
    title: 'Check a payment with Scam Shield',
    description: 'Pays Scam Shield 0.05 test CCD (x402, fee sponsored) for a signed PAY / HOLD / BLOCK verdict on a payment the agent is about to make.',
    inputSchema: {
      network: z.string().default(CAIP2).describe(`CAIP-2 network of the address, e.g. ${CAIP2}, solana:devnet, eip155:84532`),
      address: z.string().max(128),
      payee_badge: z.string().max(64).optional().describe('Verified by Concordium badge the payee claims'),
      message: z.string().max(20000).optional().describe('The text that asked for the payment'),
      amount: z.string().optional(),
    },
  }, async ({ network, address, payee_badge, message, amount }) => text(summary(await errand.check({ payTo: { network, address }, payeeBadge: payee_badge, message, amount }))));

  server.registerTool('report_scam', {
    title: 'Report a scam agent or address',
    description: "Files a scam report as the agent's verified owner (one per account and target). Give a badge, or a network and an address.",
    inputSchema: { badge: z.string().max(64).optional(), network: z.string().optional(), address: z.string().max(128).optional(), reason: z.string().max(500) },
  }, async ({ badge, network, address, reason }) => text(await errand.report(badge ? { badge } : { network: network ?? CAIP2, address }, reason)));

  server.registerTool('verify_receipt', {
    title: 'Verify a Scam Shield verdict receipt',
    description: "Checks a verdict without trusting Scam Shield: its signature against the Shield account's key read from chain, and the hash chain up to the log head anchored in the audit_anchor contract.",
    inputSchema: { verdict_id: z.string().uuid() },
  }, async ({ verdict_id }) => text(await errand.verifyReceipt(verdict_id)));

  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await createMcp().connect(new StdioServerTransport());
  console.error('scam-shield MCP server ready (stdio)');
}
