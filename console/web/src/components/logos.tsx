import clsx from 'clsx';
import { Bug, Network, PackageSearch, Radar, ShieldAlert, Smartphone, Syringe, TerminalSquare, type LucideIcon } from 'lucide-react';

/**
 * Provider and model-family logos from @lobehub/icons-static-svg, bundled as raw SVG.
 * Mono logos use currentColor, so they inherit the text color.
 */
const RAW = import.meta.glob(
  '../../../node_modules/@lobehub/icons-static-svg/icons/{claudecode-color,codex-color,geminicli-color,cursor,githubcopilot,opencode,qwen-color,grok,openai,claude-color,gemini-color,openrouter,azure-color,bedrock-color,mistral-color,deepseek-color,groq,cerebras-color,together-color,fireworks-color,perplexity-color,cohere-color,kimi-color,zhipu-color,minimax-color,huggingface-color,nvidia-color,deepinfra-color,sambanova-color,novita-color,hyperbolic-color,venice-color,github,notion,elevenlabs,mcp,vercel,ollama,lmstudio,vllm-color,meta-color,gemma-color,microsoft-color,xai,anthropic}.svg',
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const LOGOS: Record<string, string> = {};
for (const [file, svg] of Object.entries(RAW)) {
  const key = file.split('/').pop()!.replace(/\.svg$/, '');
  // Drop fixed 1em sizing and inline styles so the wrapper controls size.
  LOGOS[key] = svg.replace(/\s(width|height)="1em"/g, '').replace(/\sstyle="[^"]*"/, '').replace(/<title>.*?<\/title>/, '');
}

export function hasLogo(key?: string) {
  return !!key && !!LOGOS[key];
}

/** Guess a model family logo from a model id ("claude-sonnet-5-5", "openai/gpt-5", "llama3.3:70b"…). */
export function modelLogo(modelId?: string): string | undefined {
  const id = (modelId || '').toLowerCase();
  const rules: [RegExp, string][] = [
    [/claude|opus|sonnet|haiku|fable/, 'claude-color'],
    [/gpt|o\d-|^o\d|codex|openai|davinci/, 'openai'],
    [/gemini|^auto$/, 'gemini-color'],
    [/gemma/, 'gemma-color'],
    [/grok/, 'grok'],
    [/deepseek/, 'deepseek-color'],
    [/mistral|mixtral|codestral|magistral|devstral|ministral|pixtral/, 'mistral-color'],
    [/qwen|qwq/, 'qwen-color'],
    [/llama|meta/, 'meta-color'],
    [/kimi|moonshot/, 'kimi-color'],
    [/glm|zhipu|chatglm/, 'zhipu-color'],
    [/minimax|abab/, 'minimax-color'],
    [/command|cohere|aya/, 'cohere-color'],
    [/sonar|perplexity/, 'perplexity-color'],
    [/nemotron|nvidia/, 'nvidia-color'],
    [/phi-?\d/, 'microsoft-color'],
  ];
  return rules.find(([re]) => re.test(id))?.[1];
}

export function Logo({ name, fallbackColor = '#8d9cab', className, title }: { name?: string; fallbackColor?: string; className?: string; title?: string }) {
  const svg = name ? LOGOS[name] : undefined;
  if (!svg) {
    return (
      <svg viewBox="0 0 16 16" className={clsx('size-3.5 shrink-0', className)} aria-hidden>
        <path d="M8 1.5l5.6 3.25v6.5L8 14.5l-5.6-3.25v-6.5z" fill={fallbackColor} opacity=".22" stroke={fallbackColor} strokeWidth="1.2" />
        <circle cx="8" cy="8" r="2" fill={fallbackColor} />
      </svg>
    );
  }
  return (
    <span
      title={title}
      role="img"
      aria-label={title || name}
      className={clsx('inline-block size-3.5 shrink-0 text-ink-50 [&>svg]:size-full [&>svg]:block', className)}
      dangerouslySetInnerHTML={{ __html: svg }}
    />
  );
}

/**
 * An MCP server's logo: the image the user added, else the preset's bundled icon, else the first letter of its
 * name in the preset's color.
 */
/**
 * Icons for the presets that are a capability rather than a product.
 *
 * A brand gets its wordmark; AFL++ and "Android emulator" have none, and a grid of coloured initials is a
 * grid you have to read. An icon is picked per preset in the catalogue, so the shape says what the server
 * is for before the label does.
 */
const GLYPHS: Record<string, LucideIcon> = {
  bug: Bug,
  'shield-alert': ShieldAlert,
  smartphone: Smartphone,
  'package-search': PackageSearch,
  syringe: Syringe,
  radar: Radar,
  terminal: TerminalSquare,
  network: Network,
};

export function McpLogo({
  logo,
  icon,
  glyph,
  name,
  color = '#45b4ff',
  size = 28,
}: {
  logo?: string | null;
  icon?: string;
  /** A lucide name from the catalogue, used when there is no brand logo. */
  glyph?: string;
  name: string;
  color?: string;
  size?: number;
}) {
  const box = { width: size, height: size, background: color + '1f' };
  const cls = 'rounded-lg grid place-items-center border border-edge/[0.06] shrink-0 overflow-hidden';
  if (logo) return <span className={cls} style={{ width: size, height: size, background: '#ffffff0d' }}><img src={logo} alt="" className="size-full object-contain" /></span>;
  if (icon && LOGOS[icon]) return <span className={clsx(cls, 'text-ink-50')} style={box}><Logo name={icon} className="!size-[55%]" /></span>;
  const G = glyph ? GLYPHS[glyph] : undefined;
  if (G)
    return (
      <span className={cls} style={{ ...box, color }}>
        <G style={{ width: size * 0.52, height: size * 0.52 }} />
      </span>
    );
  return (
    <span className={cls} style={{ ...box, color }}>
      <span className="font-semibold" style={{ fontSize: size * 0.45 }}>{(name.trim()[0] || '?').toUpperCase()}</span>
    </span>
  );
}
