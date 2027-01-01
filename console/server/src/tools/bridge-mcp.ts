/**
 * Stdio MCP server that Claude Code launches for one call: it exposes the agent's NeuroSploit tools
 * (run_media_pipeline, generate_image, web_fetch, ...) as real tools, and runs each call through
 * the NeuroSploit server that started the CLI (NEUROSPLOIT_BRIDGE_URL, a per-call secret URL on localhost).
 */
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const base = process.env.NEUROSPLOIT_BRIDGE_URL || '';
if (!base) {
  console.error('NEUROSPLOIT_BRIDGE_URL is not set');
  process.exit(1);
}

async function api(p: string, body?: unknown): Promise<any> {
  const r = await fetch(base + p, body === undefined ? undefined : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error(`NeuroSploit: ${r.status} ${(await r.text()).slice(0, 300)}`);
  return r.json();
}

const server = new Server({ name: 'neurosploit', version: '1.0.0' }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, async () => {
  const { tools } = await api('/tools');
  return { tools };
});

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  try {
    // Long calls (a render can take hours): start, then long-poll so no single HTTP request runs for long.
    const { job } = await api('/call', { name: req.params.name, args: req.params.arguments || {} });
    for (;;) {
      const r = await api(`/jobs/${job}?wait=25`);
      if (r.done) return { content: [{ type: 'text' as const, text: String(r.result ?? '') }, ...(r.images || []).map((i: any) => ({ type: 'image' as const, data: i.data, mimeType: i.mime }))], isError: !!r.error };
    }
  } catch (e: any) {
    return { content: [{ type: 'text', text: `ERROR: ${e?.message || e}` }], isError: true };
  }
});

await server.connect(new StdioServerTransport());
