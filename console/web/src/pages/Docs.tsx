import clsx from 'clsx';
import { ArrowLeft, BookOpen, Search } from 'lucide-react';
import { Children, isValidElement, useEffect, useMemo, useState, type ReactNode } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { Logo } from '@/components/ui';
import { auth } from '@/lib/api';

/**
 * The NeuroSploit docs, built from the Markdown files in /docs (the same files GitHub shows), so the docs ship
 * with every release and work offline. Public: no login needed.
 */
const FILES = import.meta.glob('../../../docs/*.md', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;
const SIDEBAR = import.meta.glob('../../../docs/_sidebar.json', { import: 'default', eager: true }) as Record<string, { title: string; pages: { file: string; title: string }[] }[]>;

const PAGES: Record<string, string> = Object.fromEntries(Object.entries(FILES).map(([p, text]) => [p.split('/').pop()!.replace(/\.md$/, ''), text]));
const titleOf = (slug: string) => PAGES[slug]?.match(/^#\s+(.+)$/m)?.[1]?.trim() || slug;
const GROUPS = (Object.values(SIDEBAR)[0] || [{ title: 'Docs', pages: Object.keys(PAGES).sort().map((s) => ({ file: `${s}.md`, title: titleOf(s) })) }])
  .map((g) => ({ ...g, pages: g.pages.filter((p) => PAGES[p.file.replace(/\.md$/, '')]) }))
  .filter((g) => g.pages.length);
const ORDER = GROUPS.flatMap((g) => g.pages.map((p) => p.file.replace(/\.md$/, '')));

const slugify = (t: string) => t.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '-');
const textOf = (node: ReactNode): string =>
  Children.toArray(node).map((c) => (typeof c === 'string' || typeof c === 'number' ? String(c) : isValidElement(c) ? textOf((c.props as any).children) : '')).join('');

function DocLink({ href = '', children }: { href?: string; children?: ReactNode }) {
  // Links between doc pages ("commands.md#mode") stay inside the docs; anything else opens in a new tab.
  const m = href.match(/^(?:\.\/)?([\w-]+)\.md(#[\w-]+)?$/);
  if (m) return <Link to={`/docs/${m[1]}${m[2] || ''}`} className="text-acc-300 hover:text-acc-200 underline underline-offset-2">{children}</Link>;
  if (href.startsWith('#')) return <a href={href} className="text-acc-300 hover:text-acc-200 underline underline-offset-2">{children}</a>;
  return <a href={href} target="_blank" rel="noreferrer" className="text-acc-300 hover:text-acc-200 underline underline-offset-2">{children}</a>;
}

const heading = (Tag: 'h2' | 'h3') => ({ children }: { children?: ReactNode }) => {
  const id = slugify(textOf(children));
  return (
    <Tag id={id} className="group scroll-mt-20">
      {children}
      <a href={`#${id}`} className="ml-2 opacity-0 group-hover:opacity-60 text-ink-500 no-underline" aria-label="Link to this section">#</a>
    </Tag>
  );
};

export function DocsPage() {
  const { page = 'index' } = useParams();
  const { hash } = useLocation();
  const nav = useNavigate();
  const [q, setQ] = useState('');
  const text = PAGES[page];

  useEffect(() => {
    if (!text) return;
    document.title = `${titleOf(page)} · NeuroSploit Docs`;
    if (hash) setTimeout(() => document.getElementById(hash.slice(1))?.scrollIntoView(), 30);
    else document.getElementById('doc-scroll')?.scrollTo({ top: 0 });
  }, [page, hash, text]);

  const toc = useMemo(() => (text || '').split('\n').filter((l) => /^##\s/.test(l)).map((l) => l.replace(/^##\s+/, '').trim()), [text]);
  const results = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (s.length < 2) return [];
    return Object.entries(PAGES)
      .map(([slug, body]) => {
        const at = body.toLowerCase().indexOf(s);
        if (at < 0) return null;
        // The section the match is in, so the result opens right there.
        const before = body.slice(0, at).split('\n').filter((l) => /^##\s/.test(l)).pop()?.replace(/^##\s+/, '');
        const snippet = body.slice(Math.max(0, at - 50), at + 90).replace(/[#*`>\n]+/g, ' ').trim();
        return { slug, section: before, snippet };
      })
      .filter(Boolean)
      .slice(0, 12) as { slug: string; section?: string; snippet: string }[];
  }, [q]);

  const i = ORDER.indexOf(page);
  const prev = i > 0 ? ORDER[i - 1] : null;
  const next = i >= 0 && i < ORDER.length - 1 ? ORDER[i + 1] : null;

  return (
    <div className="h-full overflow-y-auto bg-ink-950" id="doc-scroll">
      <header className="sticky top-0 z-10 h-14 border-b border-white/[0.06] bg-ink-950/90 backdrop-blur flex items-center gap-4 px-5">
        <Link to="/docs" className="flex items-center gap-2"><Logo /><span className="text-[13px] text-ink-400 font-medium">Docs</span></Link>
        <div className="relative ml-auto w-full max-w-sm">
          <Search className="size-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-ink-500" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search the docs" className="field !pl-8 !h-9 !text-[13px] w-full" />
          {results.length > 0 && (
            <div className="absolute top-11 left-0 right-0 rounded-xl border border-white/[0.08] bg-ink-850 shadow-2xl p-1.5 max-h-[60vh] overflow-y-auto">
              {results.map((r) => (
                <button
                  key={r.slug + r.snippet}
                  onClick={() => { setQ(''); nav(`/docs/${r.slug}${r.section ? `#${slugify(r.section)}` : ''}`); }}
                  className="w-full text-left rounded-lg px-3 py-2 hover:bg-white/[0.05]"
                >
                  <div className="text-[12.5px] text-ink-100 font-medium">{titleOf(r.slug)}{r.section ? <span className="text-ink-400 font-normal"> · {r.section}</span> : null}</div>
                  <div className="text-[11.5px] text-ink-400 truncate">…{r.snippet}…</div>
                </button>
              ))}
            </div>
          )}
        </div>
        <Link to={auth.token ? '/chat' : '/login'} className="btn-ghost !h-9 text-[12.5px] shrink-0 whitespace-nowrap"><ArrowLeft className="size-3.5" /> {auth.token ? 'Back to NeuroSploit' : 'Sign in'}</Link>
      </header>

      <div id="doc-top" className="max-w-[1240px] mx-auto flex gap-10 px-5">
        <nav className="hidden md:block w-[220px] shrink-0 sticky top-14 self-start max-h-[calc(100vh-3.5rem)] overflow-y-auto py-8 pr-2">
          {GROUPS.map((g) => (
            <div key={g.title} className="mb-6">
              <div className="text-[11px] uppercase tracking-[0.12em] text-ink-500 font-medium mb-2 px-2">{g.title}</div>
              {g.pages.map((p) => {
                const slug = p.file.replace(/\.md$/, '');
                return (
                  <Link key={slug} to={`/docs/${slug}`} className={clsx('block rounded-lg px-2 py-1.5 text-[13px] transition', slug === page ? 'bg-acc-500/10 text-acc-200 font-medium' : 'text-ink-300 hover:text-ink-50 hover:bg-white/[0.03]')}>
                    {p.title}
                  </Link>
                );
              })}
            </div>
          ))}
        </nav>

        <main className="min-w-0 flex-1 py-10">
          {text ? (
            <article className="md docs max-w-[760px]">
              <ReactMarkdown remarkPlugins={[remarkGfm]} components={{ a: DocLink as any, h2: heading('h2') as any, h3: heading('h3') as any }}>
                {text}
              </ReactMarkdown>
            </article>
          ) : (
            <div className="text-ink-300 text-[14px] flex items-center gap-2"><BookOpen className="size-4" /> This page does not exist. <Link to="/docs" className="text-acc-300 underline">Back to the overview</Link></div>
          )}
          {text && (prev || next) && (
            <div className="max-w-[760px] mt-14 pt-6 border-t border-white/[0.06] flex justify-between gap-4">
              {prev ? <Link to={`/docs/${prev}`} className="rounded-xl border border-white/[0.08] px-4 py-3 hover:border-acc-400/30 transition"><div className="text-[11px] text-ink-500">Previous</div><div className="text-[13.5px] text-ink-100">{titleOf(prev)}</div></Link> : <span />}
              {next ? <Link to={`/docs/${next}`} className="rounded-xl border border-white/[0.08] px-4 py-3 text-right hover:border-acc-400/30 transition"><div className="text-[11px] text-ink-500">Next</div><div className="text-[13.5px] text-ink-100">{titleOf(next)}</div></Link> : <span />}
            </div>
          )}
        </main>

        {toc.length > 1 && (
          <aside className="hidden xl:block w-[200px] shrink-0 sticky top-14 self-start py-10">
            <div className="text-[11px] uppercase tracking-[0.12em] text-ink-500 font-medium mb-2">On this page</div>
            {toc.map((t) => (
              <a key={t} href={`#${slugify(t)}`} className="block text-[12.5px] text-ink-400 hover:text-ink-100 py-1 leading-snug">{t}</a>
            ))}
          </aside>
        )}
      </div>
    </div>
  );
}
