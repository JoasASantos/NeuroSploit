import type { Request, Response } from 'express';

/**
 * Policy of the web app's page: only its own scripts run, so text an agent or a web page wrote can never become
 * code with the person's sign-in. Styles are inline (React, Monaco), images come from chats and MCP logos, and
 * frames show apps on other ports.
 */
export const APP_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: https:",
  "font-src 'self' data:",
  "media-src 'self' data: blob:",
  "connect-src 'self'",
  "worker-src 'self' blob:",
  "frame-src 'self' http: https:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self'",
].join('; ');

const FRAME = `<!doctype html><meta charset="utf-8"><title>Preview</title><script>
(function () {
  var host = window.opener || window.parent;
  function show(e) {
    if (e.source !== host || !e.data || typeof e.data.neurosploitPreview !== 'string') return;
    window.removeEventListener('message', show);
    window.opener = null;
    document.open();
    document.write(e.data.neurosploitPreview);
    document.close();
  }
  window.addEventListener('message', show);
  host.postMessage('neurosploit-preview-ready', '*');
})();
</script>`;

/**
 * An empty page that shows the HTML the app posts to it. Pages agents write need inline scripts and CDNs, which the
 * app's own policy forbids and a srcdoc frame would inherit. The sandbox gives it an origin of its own, in a frame
 * and in a new tab alike: it cannot read NeuroSploit's storage or call its API as the person.
 */
export function previewFrame(_req: Request, res: Response) {
  res.setHeader('Content-Security-Policy', "sandbox allow-scripts allow-forms allow-modals allow-popups; frame-ancestors 'self'");
  res.setHeader('Cache-Control', 'no-cache');
  res.type('html').send(FRAME);
}
