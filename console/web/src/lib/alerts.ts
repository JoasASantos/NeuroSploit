/**
 * Sound (and a desktop notification when the tab is in the background) when a run needs an approval or ends.
 * On by default; switched per browser in Settings → Notifications.
 */
export type AlertKind = 'approval' | 'done' | 'failed';

const KEY = 'neurosploit.alerts';
export const alertsOn = () => localStorage.getItem(KEY) !== 'off';

export async function setAlerts(on: boolean) {
  localStorage.setItem(KEY, on ? 'on' : 'off');
  if (on && 'Notification' in window && Notification.permission === 'default') await Notification.requestPermission().catch(() => {});
}

let ctx: AudioContext | null = null;
/** A short synthesized chime: rising for an approval, bright for done, low for a failure. */
export function chime(kind: AlertKind) {
  try {
    ctx ||= new AudioContext();
    const notes = kind === 'approval' ? [660, 880, 660, 880] : kind === 'done' ? [523, 659, 784] : [392, 311];
    const t0 = ctx.currentTime + 0.02;
    notes.forEach((f, i) => {
      const o = ctx!.createOscillator();
      const g = ctx!.createGain();
      o.type = 'sine';
      o.frequency.value = f;
      const t = t0 + i * 0.14;
      g.gain.setValueAtTime(0, t);
      g.gain.linearRampToValueAtTime(0.18, t + 0.02);
      g.gain.exponentialRampToValueAtTime(0.001, t + 0.32);
      o.connect(g).connect(ctx!.destination);
      o.start(t);
      o.stop(t + 0.34);
    });
  } catch {}
}

export function alertUser(kind: AlertKind, title: string, body = '') {
  if (!alertsOn()) return;
  chime(kind);
  if (document.hidden && 'Notification' in window && Notification.permission === 'granted') {
    try {
      const n = new Notification(title, { body: body.slice(0, 180), icon: '/favicon.svg', tag: 'neurosploit-run' });
      n.onclick = () => { window.focus(); n.close(); };
    } catch {}
  }
}
