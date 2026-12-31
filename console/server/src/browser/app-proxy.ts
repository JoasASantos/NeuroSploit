/**
 * The only way out for the browser that looks at a run's app. The app's own ports lead to where it really runs (a
 * container, or this machine); other addresses must be public. Pages written by agents therefore cannot reach
 * NeuroSploit, other programs on this machine or the local network.
 */
import dns from 'node:dns/promises';
import http from 'node:http';
import net from 'node:net';
import { isPrivateAddress } from '../tools/index.ts';

const LOCAL = /^(localhost|127\.0\.0\.1|\[?::1\]?)$/i;

/** Where one of the app's ports really answers. */
export interface Where { host: string; port: number; lookup?: net.LookupFunction }

/**
 * This machine, on whichever of its own addresses the server listens. Node looks "localhost" up differently to listen
 * and to connect: on a machine without IPv6 a server may listen on ::1 only, and a connection never tries that.
 */
export const here = (port: number): Where => ({
  host: 'localhost', port,
  lookup: (_host, o, done) => (o.all ? done(null, [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }]) : done(null, '127.0.0.1', 4)),
});

export async function startAppProxy(ports: Map<number, Where>): Promise<{ url: string; close: () => void }> {
  const target = async (host: string, port: number) => {
    if (LOCAL.test(host)) {
      const real = ports.get(port);
      if (!real) throw new Error(`Blocked: port ${port} of this machine is not part of the app`);
      return real;
    }
    const h = host.replace(/^\[|\]$/g, '');
    const found = net.isIP(h) ? [h] : (await dns.lookup(h, { all: true })).map((a) => a.address);
    if (!found.length || found.some(isPrivateAddress)) throw new Error(`Blocked: ${host} is a private address`);
    // The address that was checked is the one connected to.
    return { host: found[0], port };
  };
  const sockets = new Set<net.Socket>();
  const srv = http.createServer(async (req, res) => {
    try {
      const u = new URL(req.url || '');
      if (u.protocol !== 'http:') throw new Error('Only http here');
      const to = await target(u.hostname, Number(u.port) || 80);
      const out = http.request({ ...to, method: req.method, path: u.pathname + u.search, headers: { ...req.headers, host: u.host }, setHost: false }, (r) => {
        res.writeHead(r.statusCode || 502, r.rawHeaders);
        r.pipe(res);
      });
      out.on('error', () => (res.headersSent ? res.destroy() : res.writeHead(502).end()));
      res.on('close', () => out.destroy());
      req.pipe(out);
    } catch (e: any) {
      res.writeHead(403, { 'content-type': 'text/plain' }).end(String(e?.message || e));
    }
  });
  srv.on('connect', async (req, socket: net.Socket, head) => {
    socket.on('error', () => {});
    try {
      const u = new URL(`http://${req.url}`);
      const to = await target(u.hostname, Number(u.port) || (/:80$/.test(req.url || '') ? 80 : 443));
      const out = net.connect(to, () => {
        socket.write('HTTP/1.1 200 OK\r\n\r\n');
        out.write(head);
        out.pipe(socket);
        socket.pipe(out);
      });
      out.on('error', () => socket.destroy());
      out.on('close', () => socket.destroy());
      socket.on('close', () => out.destroy());
    } catch {
      socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    }
  });
  srv.on('connection', (s) => (sockets.add(s), s.once('close', () => sockets.delete(s))));
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  srv.unref();
  return { url: `http://127.0.0.1:${(srv.address() as net.AddressInfo).port}`, close: () => (srv.close(), sockets.forEach((s) => s.destroy())) };
}
