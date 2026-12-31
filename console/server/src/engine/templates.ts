import { specToGraph } from './planner.ts';

const SPECS = [
  {
    key: 'competitor-brief',
    name: 'Weekly competitor brief',
    description: 'Research competitors every Monday, write a brief, approve, notify the team.',
    icon: 'radar',
    input: 'Our competitors: Tines, n8n, Zapier, Make. Focus on AI agent features.',
    steps: [
      { id: 't', type: 'trigger', label: 'Schedule', mode: 'schedule', schedule: { every: 'weekly', day: 'Mon', time: '09:00' } },
      {
        id: 'research', type: 'agent', label: 'Research', agentName: 'Competitive Researcher', after: ['t'], tools: ['web_fetch'],
        instruction: 'Check competitor websites and changelogs. Find new features, pricing changes, and launches from the last 7 days. Include source links.',
        workers: [
          { name: 'Changelog scout', instruction: 'Scan changelogs and release notes.' },
          { name: 'Pricing watcher', instruction: 'Look for pricing and packaging changes.' },
        ],
      },
      { id: 'brief', type: 'agent', label: 'Brief', agentName: 'Analyst', after: ['research'], instruction: 'Turn the research into a short team brief: 5 key findings, why they matter, and suggested actions.' },
      { id: 'ok', type: 'approval', label: 'Approval', question: 'Is this brief ready to share?', after: ['brief'] },
      { id: 'out', type: 'output', label: 'Notification', kind: 'notification', title: 'Weekly competitor brief is ready', after: ['ok'] },
    ],
  },
  {
    key: 'landing-page',
    name: 'Landing page builder',
    description: 'Strategist + copywriter + designer spec a page, an engineer live-codes it in the preview browser.',
    icon: 'globe',
    input: 'A landing page for "Orbit", a habit tracker app for remote teams. Dark, playful, modern.',
    steps: [
      { id: 't', type: 'trigger', label: 'Trigger', mode: 'manual' },
      {
        id: 'spec', type: 'agent', label: 'Product spec', agentName: 'Product Strategist', after: ['t'],
        instruction: 'Write a concise build spec: audience, sections, tone, palette, and final copy for every section.',
        workers: [
          { name: 'Copywriter', instruction: 'Write headline, subheadline, feature blurbs, testimonials and CTA copy.' },
          { name: 'UX Designer', instruction: 'Define layout, typography, colour palette, motion and interaction details.' },
        ],
      },
      { id: 'build', type: 'agent', label: 'Build', agentName: 'Frontend Engineer', outputFormat: 'html', after: ['spec'], instruction: 'Implement the spec as a polished, responsive single-file website with tasteful animations.' },
      { id: 'review', type: 'condition', label: 'QA check', mode: 'llm', value: 'Is this a complete HTML page that implements every section of the spec?', after: ['build'] },
      { id: 'out', type: 'output', label: 'Live preview', kind: 'preview', title: 'Orbit landing page', after: ['review:true'] },
      { id: 'fix', type: 'output', label: 'Needs work', kind: 'report', title: 'QA flagged issues', after: ['review:false'] },
    ],
  },
  {
    key: 'security-recon',
    name: 'Attack-surface recon',
    description: 'Parallel DNS, TLS, header and port probes feed a security analyst; approval before sharing.',
    icon: 'shield',
    input: 'example.com',
    steps: [
      { id: 't', type: 'trigger', label: 'Trigger', mode: 'manual' },
      { id: 'dns', type: 'tool', label: 'DNS records', tool: 'dns_lookup', params: { host: '{{input}}' }, after: ['t'] },
      { id: 'sub', type: 'tool', label: 'Subdomains (CT logs)', tool: 'subdomain_enum', params: { domain: '{{input}}' }, after: ['t'] },
      { id: 'tls', type: 'tool', label: 'TLS certificate', tool: 'tls_inspect', params: { host: '{{input}}' }, after: ['t'] },
      { id: 'hdr', type: 'tool', label: 'Security headers', tool: 'security_headers', params: { url: 'https://{{input}}' }, after: ['t'] },
      { id: 'ports', type: 'tool', label: 'Common ports', tool: 'port_scan', params: { host: '{{input}}', ports: '21,22,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443' }, after: ['t'] },
      {
        id: 'analyst', type: 'agent', label: 'Findings', agentName: 'Security Analyst', after: ['dns', 'sub', 'tls', 'hdr', 'ports'], tools: ['http_request', 'security_headers'],
        instruction: 'Correlate all recon output into a prioritised findings report: severity (Critical→Info), evidence, impact and remediation. Finish with an executive summary.',
        workers: [
          { name: 'Exposure reviewer', instruction: 'Assess exposed services, subdomains and DNS hygiene (SPF/DMARC/CAA).' },
          { name: 'Web hardening reviewer', instruction: 'Assess TLS configuration and HTTP security headers.' },
        ],
      },
      { id: 'ok', type: 'approval', label: 'Approval', question: 'Share this security report with the team?', after: ['analyst'] },
      { id: 'out', type: 'output', label: 'Report', kind: 'report', title: 'Attack-surface report — {{input}}', after: ['ok'] },
    ],
  },
  {
    key: 'app-builder',
    name: 'Mini app builder',
    description: 'Architect plans an interactive app, engineer ships it as a single file you can use in the browser.',
    icon: 'app',
    input: 'A kanban board app with drag & drop, local storage persistence and a dark theme.',
    steps: [
      { id: 't', type: 'trigger', label: 'Trigger', mode: 'manual' },
      { id: 'arch', type: 'agent', label: 'Architecture', agentName: 'Software Architect', after: ['t'], instruction: 'Design the app: features, state model, components, interactions and edge cases. Keep it buildable as one HTML file.' },
      { id: 'build', type: 'agent', label: 'Build', agentName: 'Senior Engineer', outputFormat: 'html', after: ['arch'], instruction: 'Build the complete working app as one self-contained HTML file (vanilla JS). It must be fully interactive.' },
      { id: 'out', type: 'output', label: 'App preview', kind: 'preview', title: 'Your app', after: ['build'] },
    ],
  },
  {
    key: 'content-pipeline',
    name: 'Content pipeline',
    description: 'Research → outline → draft → editor review with a quality gate.',
    icon: 'pen',
    input: 'Blog post: why multi-agent workflows beat single prompts for complex tasks.',
    steps: [
      { id: 't', type: 'trigger', label: 'Trigger', mode: 'manual' },
      { id: 'outline', type: 'agent', label: 'Outline', agentName: 'Content Strategist', after: ['t'], instruction: 'Create a detailed outline with angle, audience, key arguments and examples.' },
      { id: 'draft', type: 'agent', label: 'Draft', agentName: 'Writer', after: ['outline'], instruction: 'Write the full article from the outline. Vivid, concrete, no fluff.' },
      { id: 'edit', type: 'agent', label: 'Edit', agentName: 'Editor', after: ['draft'], instruction: 'Tighten the draft, fix structure and tone, and return the final article.' },
      { id: 'out', type: 'output', label: 'Article', kind: 'report', title: 'Final article', after: ['edit'] },
    ],
  },
];

export function templates(userId: string) {
  return SPECS.map((s) => ({ key: s.key, name: s.name, description: s.description, icon: s.icon, input: s.input, graph: specToGraph(s, userId) }));
}
