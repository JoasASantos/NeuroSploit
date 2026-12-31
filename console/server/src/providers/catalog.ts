/** Provider presets. `protocol` decides which adapter talks to it; `group` drives the UI sections. */
export interface ProviderPreset {
  kind: string;
  label: string;
  protocol: 'openai' | 'anthropic' | 'google' | 'bedrock' | 'demo' | 'cli';
  group: 'api' | 'subscription' | 'local' | 'custom';
  /** Logo key from @lobehub/icons-static-svg (without .svg). */
  logo?: string;
  /** For API presets: the base URL. For CLI presets: the executable name. */
  baseUrl: string;
  keyRequired: boolean;
  docs?: string;
  color: string;
  blurb?: string;
  /** Kept for existing providers, not offered in the picker. */
  hidden?: boolean;
}

const api = (kind: string, label: string, baseUrl: string, color: string, logo: string, docs?: string, protocol: ProviderPreset['protocol'] = 'openai'): ProviderPreset => ({
  kind, label, protocol, group: 'api', logo, baseUrl, keyRequired: true, docs, color,
});
const local = (kind: string, label: string, baseUrl: string, color: string, logo?: string): ProviderPreset => ({
  kind, label, protocol: 'openai', group: 'local', logo, baseUrl, keyRequired: false, color,
});
const cli = (kind: string, label: string, bin: string, color: string, logo: string, blurb: string, docs?: string): ProviderPreset => ({
  kind, label, protocol: 'cli', group: 'subscription', logo, baseUrl: bin, keyRequired: false, color, blurb, docs,
});

export const PRESETS: ProviderPreset[] = [
  // Bring your own subscription: drive the vendor's own CLI, signed in with your plan.
  cli('cli-claude', 'Claude Code', 'claude', '#d97757', 'claudecode-color', 'Claude Pro / Max / Team / Enterprise via `claude -p`', 'https://docs.claude.com/en/docs/claude-code/setup'),
  cli('cli-codex', 'Codex CLI', 'codex', '#10a37f', 'codex-color', 'ChatGPT Plus / Pro / Business via `codex exec`', 'https://developers.openai.com/codex/cli'),
  cli('cli-gemini', 'Gemini CLI', 'gemini', '#4285f4', 'geminicli-color', 'Google account / Gemini Code Assist via `gemini -p`', 'https://github.com/google-gemini/gemini-cli'),
  cli('cli-cursor', 'Cursor Agent', 'cursor-agent', '#e5e5e5', 'cursor', 'Cursor subscription via `cursor-agent -p`', 'https://cursor.com/cli'),
  cli('cli-copilot', 'GitHub Copilot CLI', 'copilot', '#8957e5', 'githubcopilot', 'Copilot subscription via `copilot -p`', 'https://github.com/github/copilot-cli'),
  cli('cli-opencode', 'OpenCode', 'opencode', '#e5e5e5', 'opencode', 'OpenCode Zen or any provider configured in OpenCode', 'https://opencode.ai/docs/cli'),
  cli('cli-qwen', 'Qwen Code', 'qwen', '#615ced', 'qwen-color', 'Qwen OAuth (free tier) via `qwen -p`', 'https://github.com/QwenLM/qwen-code'),
  cli('cli-grok', 'Grok CLI', 'grok', '#e5e5e5', 'grok', 'Grok via `grok -p` (uses the CLI’s own login / key)', 'https://github.com/superagent-ai/grok-cli'),

  // Hosted APIs
  api('openai', 'OpenAI', 'https://api.openai.com/v1', '#10a37f', 'openai', 'https://platform.openai.com/api-keys'),
  api('anthropic', 'Anthropic', 'https://api.anthropic.com', '#d97757', 'claude-color', 'https://platform.claude.com/settings/keys', 'anthropic'),
  api('google', 'Google Gemini', 'https://generativelanguage.googleapis.com/v1beta', '#4285f4', 'gemini-color', 'https://aistudio.google.com/apikey', 'google'),
  api('xai', 'xAI Grok', 'https://api.x.ai/v1', '#e5e5e5', 'grok', 'https://console.x.ai'),
  api('openrouter', 'OpenRouter', 'https://openrouter.ai/api/v1', '#6467f2', 'openrouter', 'https://openrouter.ai/keys'),
  api('orcarouter', 'OrcaRouter', 'https://api.orcarouter.ai/v1', '#0ea5e9', 'orcarouter', 'https://orcarouter.ai'),
  api('azure', 'Azure OpenAI', 'https://YOUR-RESOURCE.openai.azure.com/openai/v1', '#0078d4', 'azure-color', 'https://portal.azure.com'),
  { ...api('bedrock', 'Amazon Bedrock', 'us-east-1', '#ff9900', 'bedrock-color', 'https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html', 'bedrock'), blurb: 'Claude, Nova, Llama, Mistral and others, billed to your AWS account.' },
  api('mistral', 'Mistral', 'https://api.mistral.ai/v1', '#ff7000', 'mistral-color', 'https://console.mistral.ai/api-keys'),
  api('deepseek', 'DeepSeek', 'https://api.deepseek.com/v1', '#4d6bfe', 'deepseek-color', 'https://platform.deepseek.com/api_keys'),
  api('groq', 'Groq', 'https://api.groq.com/openai/v1', '#f55036', 'groq', 'https://console.groq.com/keys'),
  api('cerebras', 'Cerebras', 'https://api.cerebras.ai/v1', '#f15a29', 'cerebras-color', 'https://cloud.cerebras.ai'),
  api('together', 'Together AI', 'https://api.together.xyz/v1', '#0f6fff', 'together-color', 'https://api.together.ai/settings/api-keys'),
  api('fireworks', 'Fireworks', 'https://api.fireworks.ai/inference/v1', '#6720ff', 'fireworks-color', 'https://fireworks.ai/account/api-keys'),
  api('perplexity', 'Perplexity', 'https://api.perplexity.ai', '#20b8cd', 'perplexity-color', 'https://www.perplexity.ai/settings/api'),
  api('cohere', 'Cohere', 'https://api.cohere.ai/compatibility/v1', '#39594d', 'cohere-color', 'https://dashboard.cohere.com/api-keys'),
  api('moonshot', 'Moonshot Kimi', 'https://api.moonshot.ai/v1', '#e5e5e5', 'kimi-color', 'https://platform.moonshot.ai/console/api-keys'),
  api('zai', 'Z.ai GLM', 'https://api.z.ai/api/paas/v4', '#3859ff', 'zhipu-color', 'https://z.ai/manage-apikey/apikey-list'),
  api('qwen', 'Alibaba Qwen', 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1', '#615ced', 'qwen-color', 'https://bailian.console.alibabacloud.com'),
  api('minimax', 'MiniMax', 'https://api.minimax.io/v1', '#f23f5d', 'minimax-color', 'https://www.minimax.io/platform'),
  api('huggingface', 'Hugging Face', 'https://router.huggingface.co/v1', '#ffd21e', 'huggingface-color', 'https://huggingface.co/settings/tokens'),
  api('nvidia', 'NVIDIA NIM', 'https://integrate.api.nvidia.com/v1', '#76b900', 'nvidia-color', 'https://build.nvidia.com'),
  api('deepinfra', 'DeepInfra', 'https://api.deepinfra.com/v1/openai', '#5b8def', 'deepinfra-color', 'https://deepinfra.com/dash/api_keys'),
  api('sambanova', 'SambaNova', 'https://api.sambanova.ai/v1', '#ee7624', 'sambanova-color', 'https://cloud.sambanova.ai/apis'),
  api('novita', 'Novita', 'https://api.novita.ai/v3/openai', '#26d07c', 'novita-color', 'https://novita.ai/settings/key-management'),
  api('hyperbolic', 'Hyperbolic', 'https://api.hyperbolic.xyz/v1', '#594cff', 'hyperbolic-color', 'https://app.hyperbolic.xyz/settings'),
  api('venice', 'Venice', 'https://api.venice.ai/api/v1', '#dd3300', 'venice-color', 'https://venice.ai/settings/api'),
  api('github', 'GitHub Models', 'https://models.github.ai/inference', '#e5e5e5', 'github', 'https://github.com/settings/tokens'),
  api('vercel', 'Vercel AI Gateway', 'https://ai-gateway.vercel.sh/v1', '#e5e5e5', 'vercel', 'https://vercel.com/dashboard/ai-gateway'),

  // Local runtimes
  local('ollama', 'Ollama', 'http://localhost:11434/v1', '#ffffff', 'ollama'),
  local('lmstudio', 'LM Studio', 'http://localhost:1234/v1', '#8b5cf6', 'lmstudio'),
  local('vllm', 'vLLM', 'http://localhost:8000/v1', '#fdb515', 'vllm-color'),
  local('llamacpp', 'llama.cpp server', 'http://localhost:8080/v1', '#a1a1aa'),
  local('litellm', 'LiteLLM proxy', 'http://localhost:4000/v1', '#a1a1aa'),

  // Anything else
  // One "Custom" entry: paste a URL + key, the API format (OpenAI- or Anthropic-style) is detected on connect.
  { kind: 'custom', label: 'Custom provider', protocol: 'openai', group: 'custom', baseUrl: '', keyRequired: false, color: '#a1a1aa', blurb: 'Any API endpoint — paste its base URL and key. OpenAI- and Anthropic-style APIs are detected automatically.' },
  { kind: 'custom-openai', label: 'Custom (OpenAI-compatible)', protocol: 'openai', group: 'custom', baseUrl: '', keyRequired: false, color: '#a1a1aa', hidden: true },
  { kind: 'custom-anthropic', label: 'Custom (Anthropic-compatible)', protocol: 'anthropic', group: 'custom', baseUrl: '', keyRequired: false, color: '#a1a1aa', hidden: true },
  { kind: 'custom-cli', label: 'Custom CLI (prompt on stdin)', protocol: 'cli', group: 'custom', baseUrl: '', keyRequired: false, color: '#a1a1aa', hidden: true },
];

export const DEMO_PROVIDER_ID = 'sandbox';
export const DEMO_PRESET: ProviderPreset = {
  kind: 'sandbox', label: 'Sandbox (simulated)', protocol: 'demo', group: 'custom', baseUrl: '', keyRequired: false, color: '#b79cff',
};

export function presetOf(kind: string): ProviderPreset {
  if (kind === 'sandbox') return DEMO_PRESET;
  return PRESETS.find((p) => p.kind === kind) ?? PRESETS.find((p) => p.kind === 'custom-openai')!;
}
