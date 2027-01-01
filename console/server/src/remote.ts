/**
 * Telling requests from this machine apart from remote ones. Tunnels (Cloudflare, ngrok, Tailscale serve)
 * connect from 127.0.0.1, so a loopback address alone proves nothing: they are pointed at a separate port
 * (REMOTE_PORT) whose requests are always remote, and requests carrying proxy headers or a public Host name
 * are remote too. Features that act on the host's desktop (terminal, opening Finder) need a local request.
 */
import type { IncomingMessage } from 'node:http';

export const PORT = Number(process.env.PORT) || 8787;
/** The port tunnels forward to: same app, but every request on it counts as remote. Moves up if taken. */
let remotePort = Number(process.env.NEUROSPLOIT_REMOTE_PORT) || PORT + 1;
export const REMOTE_PORT_DEFAULT = remotePort;
export const getRemotePort = () => remotePort;
export const setRemotePort = (p: number) => (remotePort = p);

const PROXY_HEADERS = ['x-forwarded-for', 'x-forwarded-host', 'x-real-ip', 'forwarded', 'cf-connecting-ip', 'cf-ray', 'tailscale-user-login', 'x-original-host'];

export function isLocalRequest(req: IncomingMessage): boolean {
  const s = req.socket;
  if (s.localPort === remotePort) return false;
  if (!/^(::1|127\.|::ffff:127\.)/.test(s.remoteAddress || '')) return false;
  if (PROXY_HEADERS.some((h) => req.headers[h])) return false;
  const host = String(req.headers.host || '').replace(/:\d+$/, '').toLowerCase();
  return ['127.0.0.1', 'localhost', '[::1]', '::1', ''].includes(host);
}
