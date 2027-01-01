import { specToGraph } from './planner.ts';

/*
 * What an engagement usually starts as.
 *
 * Every one of these names a scope and ends in something a client reads. The recon template touches
 * nothing; the rest are gated, which is why each has an approval before the step that does anything
 * intrusive — a template that skipped it would be teaching the wrong shape.
 */
const SPECS = [
  {
    key: 'security-recon',
    name: 'Attack-surface recon',
    description: 'DNS, subdomains, TLS, headers and common ports in parallel, read by an analyst. Nothing is touched beyond looking.',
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
        agents: ['tech-fingerprint', 'waf-cdn-detection'],
        instruction: 'Correlate the recon into a prioritised surface report: what is exposed, what it runs, and what is worth testing next. Say plainly what you could not see. Nothing here is a finding yet — recon says where to look, not what is wrong.',
        workers: [
          { name: 'Exposure reviewer', instruction: 'Assess exposed services, subdomains and DNS hygiene (SPF/DMARC/CAA).' },
          { name: 'Web hardening reviewer', instruction: 'Assess TLS configuration and HTTP security headers.' },
        ],
      },
      { id: 'out', type: 'output', label: 'Surface report', kind: 'report', title: 'Attack surface — {{input}}', after: ['analyst'] },
    ],
  },
  {
    key: 'web-app-test',
    name: 'Web application test',
    description: 'Recon, then authorization, injection and configuration testing in parallel, then an independent validator drops what nobody proved.',
    icon: 'shield',
    input: 'https://staging.example.com',
    steps: [
      { id: 'eng', type: 'engagement', label: 'Authorization', after: [] },
      { id: 'recon', type: 'recon', label: 'Recon', agentName: 'Recon', after: ['eng'], agents: ['api-discovery', 'content-discovery', 'parameter-discovery'], instruction: 'Map {{input}} within the authorized scope: endpoints, parameters, technologies, authentication. Touch nothing beyond reading.' },
      { id: 'authz', type: 'agent', label: 'Authorization', agentName: 'Authorization Tester', after: ['recon'], agents: ['bola', 'broken-function-level-authz'], instruction: 'Against what recon found, test every object id and every role. Report only what you can demonstrate, with the exchange that demonstrates it.' },
      { id: 'inject', type: 'agent', label: 'Injection', agentName: 'Injection Tester', after: ['recon'], agents: ['sqli-error-based', 'ssrf'], instruction: 'Test injection and SSRF on the parameters recon found. A database error is not proof; data you should not be able to read is.' },
      { id: 'conf', type: 'agent', label: 'Configuration', agentName: 'Configuration Tester', after: ['recon'], agents: ['security-misconfiguration'], instruction: 'Headers, cookies, CORS, exposed files and debug surfaces. Say what each one actually lets an attacker do.' },
      { id: 'valid', type: 'agent', label: 'Validate', agentName: 'Validator', after: ['authz', 'inject', 'conf'], agents: ['exploit-validator', 'false-positive-filter'], instruction: 'Re-prove each candidate yourself, from a fresh session. Drop whatever you cannot reproduce and say why you dropped it.' },
      { id: 'out', type: 'output', label: 'Report', kind: 'report', title: 'Web application test — {{input}}', after: ['valid'] },
    ],
  },
  {
    key: 'ad-assessment',
    name: 'Active Directory assessment',
    description: 'Domain enumeration, credential paths and delegation, with approval before anything intrusive.',
    icon: 'shield',
    input: 'corp.example.com',
    steps: [
      { id: 'eng', type: 'engagement', label: 'Authorization', after: [] },
      { id: 'enum', type: 'recon', label: 'Enumerate', agentName: 'Domain Recon', after: ['eng'], agents: ['ad-recon-enum'], instruction: 'Enumerate {{input}}: domain controllers, users, groups, trusts, policy. Read only — nothing that could lock an account.' },
      { id: 'ok', type: 'approval', label: 'Approve credential work', question: 'Recon is done. Approve credential access (roasting and spraying within the lockout policy)?', after: ['enum'] },
      { id: 'creds', type: 'agent', label: 'Credentials', agentName: 'Credential Access', after: ['ok'], agents: ['ad-kerberoasting', 'ad-asreproasting'], instruction: 'Within the lockout policy and never past it. Record every account you touch.' },
      { id: 'paths', type: 'agent', label: 'Paths', agentName: 'Path Finder', after: ['creds'], agents: ['ad-bloodhound-paths', 'ad-acl-delegation-abuse'], instruction: 'From what you hold, find the shortest paths to domain admin. Mark each edge as proved or as a hypothesis.' },
      { id: 'out', type: 'output', label: 'Report', kind: 'report', title: 'Active Directory — {{input}}', after: ['paths'] },
    ],
  },
  {
    key: 'retest',
    name: 'Retest',
    description: 'Re-run the proof of each confirmed finding and say which are fixed, which are not, and which changed.',
    icon: 'shield',
    input: 'The confirmed findings from the last engagement.',
    steps: [
      { id: 'eng', type: 'engagement', label: 'Authorization', after: [] },
      { id: 'rt', type: 'retest', label: 'Retest', agentName: 'Retester', after: ['eng'], instruction: 'For each confirmed finding, run its original proof again and show what you sent and what came back. Fixed, not fixed, or changed — and a path that is closed while another reaches the same thing is changed, not fixed.' },
      { id: 'out', type: 'output', label: 'Retest report', kind: 'report', title: 'Retest', after: ['rt'] },
    ],
  },
];

export function templates(userId: string) {
  return SPECS.map((s) => ({ key: s.key, name: s.name, description: s.description, icon: s.icon, input: s.input, graph: specToGraph(s, userId) }));
}
