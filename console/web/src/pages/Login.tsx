import { motion } from 'motion/react';
import { ArrowRight, Check, FileText, Radar, RotateCcw, ScrollText, Swords } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Navigate, useNavigate } from 'react-router-dom';
import { api } from '@/lib/api';
import { useApp } from '@/lib/store';
import type { User } from '@/lib/types';
import { Button, Logo } from '@/components/ui';

export function LoginPage() {
  const { user, setSession } = useApp();
  const nav = useNavigate();
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [allowSignup, setAllowSignup] = useState(false);

  useEffect(() => {
    api
      .get<{ hasUsers: boolean; allowSignup: boolean }>('/auth/status')
      .then((s) => {
        setAllowSignup(s.allowSignup);
        if (!s.hasUsers) setMode('register');
      })
      .catch(() => {});
  }, []);

  if (user) return <Navigate to="/chat" replace />;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const r = await api.post<{ token: string; user: User }>(`/auth/${mode}`, mode === 'register' ? { email, password, name } : { email, password });
      await setSession(r.token, r.user);
      nav('/chat');
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="h-full grid lg:grid-cols-[1.15fr_1fr]">
      <HeroCanvas />
      <div className="flex items-center justify-center p-8 bg-ink-950">
        <motion.form onSubmit={submit} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} className="w-full max-w-[360px]">
          <Logo className="mb-10" />
          <h1 className="text-[26px] font-semibold tracking-tight text-ink-50">{mode === 'login' ? 'Welcome back' : 'Create your workspace'}</h1>
          <p className="text-[13.5px] text-ink-300 mt-1.5 mb-8">{mode === 'login' ? 'Sign in to run an engagement.' : 'Agents that map a target, prove what they find, and report only what they can show.'}</p>
          <div className="space-y-3">
            {mode === 'register' && (
              <div>
                <label className="label">Name</label>
                <input className="field mt-1.5 h-10" value={name} onChange={(e) => setName(e.target.value)} placeholder="Ada Lovelace" required />
              </div>
            )}
            <div>
              <label className="label">Email</label>
              <input className="field mt-1.5 h-10" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" required />
            </div>
            <div>
              <label className="label">Password</label>
              <input className="field mt-1.5 h-10" type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={password} onChange={(e) => setPassword(e.target.value)} placeholder={mode === 'register' ? 'At least 8 characters' : '••••••••'} minLength={8} required />
            </div>
          </div>
          {error && <div className="mt-4 text-[12.5px] text-bad bg-bad/10 border border-bad/20 rounded-lg px-3 py-2">{error}</div>}
          <Button type="submit" variant="primary" size="lg" className="w-full mt-6" loading={busy}>
            {mode === 'login' ? 'Sign in' : 'Create account'} <ArrowRight className="size-4" />
          </Button>
          {mode === 'login' && (
            <div className="text-[11.5px] text-ink-400 mt-4 text-center leading-snug">
              First run? The admin email and password were printed in the server log
              <br />
              (<span className="font-mono">docker compose logs neurosploit</span> with Docker).
            </div>
          )}
          {(allowSignup || mode === 'register') && <div className="text-[13px] text-ink-300 mt-6 text-center">
            {mode === 'login' ? "Don't have an account? " : 'Already have an account? '}
            <button type="button" className="text-lav-300 hover:text-lav-200 font-medium" onClick={() => setMode(mode === 'login' ? 'register' : 'login')}>
              {mode === 'login' ? 'Create one' : 'Sign in'}
            </button>
          </div>}
        </motion.form>
      </div>
    </div>
  );
}

/**
 * One step of the hero's mini workflow.
 *
 * Defined out here on purpose: inside HeroCanvas it would be a new component type on every tick, so React
 * would unmount and remount all five cards each time the step advanced and replay their entry animation —
 * which reads as the panel flickering once a second.
 */
function HeroCard({ i, x, y, icon: I, label, text, w = 230, s }: { i: number; x: number; y: number; icon: any; label: string; text: string; w?: number; s: 'done' | 'run' | 'idle' }) {
  return (
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.15 * i }} className="absolute" style={{ left: x, top: y, width: w }}>
        <div className="flex items-center gap-1.5 mb-1.5 text-[11.5px] text-ink-300">
          <I className="size-3.5 text-lav-300" /> {label}
        </div>
        <div className={`rounded-2xl bg-ink-800/90 border p-2 ${s === 'run' ? 'node-running border-transparent' : 'border-white/[0.07]'}`}>
          <div className="rounded-xl bg-ink-700/70 px-3 py-2.5 text-[12px] text-ink-100 leading-snug">{text}</div>
          <div className={`mt-2 h-7 rounded-xl text-[11.5px] font-medium flex items-center justify-center gap-1.5 ${s === 'done' ? 'bg-ok/10 text-ok' : s === 'run' ? 'bg-lav-400/10 text-lav-300' : 'bg-ink-600/50 text-ink-400'}`}>
            {s === 'done' ? (
              <>
                <Check className="size-3" /> Done
              </>
            ) : s === 'run' ? (
              'Running…'
            ) : (
              'Queued'
            )}
          </div>
        </div>
      </motion.div>
  );
}

/** Decorative, self-animating mini workflow. */
function HeroCanvas() {
  const [step, setStep] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setStep((s) => (s + 1) % 6), 1400);
    return () => clearInterval(t);
  }, []);
  const state = (i: number): 'done' | 'run' | 'idle' => (step > i ? 'done' : step === i ? 'run' : 'idle');
  const edge = (d: string, i: number) => (
    <path d={d} fill="none" stroke={step > i ? '#b79cff' : '#3a3a42'} strokeWidth={1.6} strokeDasharray={step > i ? undefined : '5 6'} style={{ transition: 'stroke .4s', filter: step === i + 1 ? 'drop-shadow(0 0 6px #b79cff)' : undefined }} />
  );
  return (
    <div className="relative hidden lg:block overflow-hidden bg-ink-900 dots-bg border-r border-white/[0.05]">
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_30%_20%,rgba(183,156,255,.12),transparent_55%)]" />
      <div className="absolute left-12 top-12 max-w-md z-10">
        <div className="text-[12px] uppercase tracking-[0.18em] text-lav-300/80 mb-3">Agentic offensive framework</div>
        <div className="text-[34px] leading-[1.1] font-semibold tracking-tight text-ink-50">
          Many agents.
          <br />
          <span className="text-ink-300">One authorized boundary.</span>
        </div>
        <p className="text-[13px] leading-relaxed text-ink-400 mt-4 max-w-sm">
          Every run belongs to an engagement somebody authorized. Anything outside its scope is refused by the
          server — not asked about.
        </p>
      </div>
      <div className="absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-[38%] w-[760px] h-[460px] scale-[.92] origin-center">
        <svg className="absolute inset-0 w-full h-full overflow-visible">
          {edge('M 230 90 C 290 90, 270 60, 330 60', 0)}
          {edge('M 560 70 C 640 70, 620 210, 520 250', 1)}
          {edge('M 290 300 C 220 300, 200 380, 240 400', 2)}
          {edge('M 470 400 C 520 400, 500 330, 540 320', 3)}
        </svg>
        <HeroCard i={0} s={state(0)} x={0} y={30} icon={ScrollText} label="Engagement" text="app.example.com · SOW-2026-114" w={230} />
        <HeroCard i={1} s={state(1)} x={330} y={0} icon={Radar} label="Recon" text="Map the surface inside the scope: hosts, endpoints, APIs, auth surfaces." />
        <HeroCard i={2} s={state(2)} x={290} y={210} icon={Swords} label="Exploit chain" text="Work the candidates, proving each one before it counts." />
        <HeroCard i={3} s={state(3)} x={240} y={350} icon={RotateCcw} label="Retest" text="Does it still reproduce?" />
        <HeroCard i={4} s={state(4)} x={540} y={270} icon={FileText} label="Report" text="From the evidence only" w={210} />
      </div>
    </div>
  );
}
