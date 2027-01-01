/**
 * Português (Brasil).
 *
 * The key is the English string. A string that is not here renders in English, which is why this file
 * can grow one screen at a time without anything breaking.
 *
 * Two rules when adding to it:
 *
 * 1. **A screen is translated whole or not at all.** Half a screen in each language reads worse than
 *    one language, and for the screens that describe what this instance may do to somebody's systems
 *    it is worse than that: a sentence in two languages is a sentence nobody reads carefully.
 * 2. **Do not translate what is typed.** `/skill`, `@name`, `$name`, `run_tool`, tool and playbook
 *    names, and settings keys are things a person writes into a box. Translating them breaks them.
 */
import { register } from '../i18n.ts';

register('pt-BR', {
  // ---- navigation
  Chat: 'Chat',
  Workflows: 'Fluxos',
  Engagements: 'Engajamentos',
  Findings: 'Achados',
  Runs: 'Execuções',
  Schedules: 'Agendamentos',
  Skills: 'Skills',
  Arsenal: 'Arsenal',
  Toolbox: 'Ferramentas',
  Activity: 'Atividade',
  Usage: 'Consumo',
  Providers: 'Provedores',
  'MCP servers': 'Servidores MCP',
  Settings: 'Configurações',
  Docs: 'Documentação',

  // ---- engagements: the authorization, and what it allows
  'What each piece of work may touch, and who said so. A run outside one of these reaches nothing.':
    'O que cada trabalho pode tocar, e quem autorizou. Uma execução fora de um destes não alcança nada.',
  'New engagement': 'Novo engajamento',
  'Open in draft': 'Abrir como rascunho',
  Name: 'Nome',
  Objective: 'Objetivo',
  'What this work is for, in your own words.': 'Para que serve este trabalho, nas suas palavras.',
  'In scope': 'No escopo',
  'One per line. A host, *.a.wildcard.com, or a network like 10.0.0.0/8.':
    'Um por linha. Um host, *.um.coringa.com, ou uma rede como 10.0.0.0/8.',
  'Out of scope': 'Fora do escopo',
  'An exclusion always wins. Nobody can approve past one, not even you.':
    'Uma exclusão sempre vence. Ninguém passa por cima dela, nem você.',
  'Authorization letter (optional)': 'Carta de autorização (opcional)',
  'The signed statement of work, order or permission-to-test, if you have the file. It cannot be replaced later — a letter that can be swapped is not evidence.':
    'A proposta assinada, a ordem de serviço ou a permissão de teste, se você tiver o arquivo. Não pode ser trocada depois — uma carta que se troca não prova nada.',
  'Choose a file': 'Escolher arquivo',
  'Authorization letter': 'Carta de autorização',
  'Attach the signed document': 'Anexar o documento assinado',
  'Optional, and it cannot be replaced once attached: a letter that can be swapped is not evidence.':
    'Opcional, e não pode ser trocada depois de anexada: uma carta que se troca não prova nada.',
  'Not authorized': 'Não autorizado',
  Cancel: 'Cancelar',
  Download: 'Baixar',

  // ---- proof: what this instance will call a finding
  Proof: 'Prova',
  'What this instance is willing to call a finding. Every rule here costs time and tokens and buys a report that holds up — none of them makes the work safer or less safe. They apply to findings, not to chat or to the shape of a workflow: an agent still answers you the same way, and the planner still designs what you ask for.':
    'O que esta instância aceita chamar de achado. Cada regra aqui custa tempo e tokens e compra um laudo que se sustenta — nenhuma torna o trabalho mais ou menos seguro. Valem para achados, não para o chat nem para o formato de um fluxo: o agente responde igual, e o planner desenha o que você pedir.',
  'A finding carries the exchange that proves it': 'Um achado carrega a troca que o prova',
  'The request, the response, the marker that was placed. A claim without one is reported as not demonstrated rather than as a finding.':
    'A requisição, a resposta, o marcador deixado. Uma alegação sem isso é reportada como não demonstrada, não como achado.',
  'Re-prove independently': 'Re-provar de forma independente',
  "A candidate is proved a second time, by different means, without reusing the first attempt's state.":
    'Um candidato é provado uma segunda vez, por outro caminho, sem reaproveitar o estado da primeira tentativa.',
  'Run the skeptic': 'Rodar o cético',
  'An adversarial pass drops whatever it cannot see demonstrated. It errs towards dropping: a missed finding costs less than one that is not real.':
    'Uma passada adversarial descarta o que não vê demonstrado. Ela erra para o lado de descartar: um achado perdido custa menos que um que não é real.',
  'Agents that must reproduce it': 'Agentes que precisam reproduzir',
  'A finding stays a candidate until this many agents have each run the step and obtained it themselves. This is reproduction, not opinion: an agent that cannot reproduce it says so rather than voting against it. One means the first agent to prove it is enough.':
    'Um achado continua candidato até que esta quantidade de agentes tenha rodado o passo e obtido o mesmo resultado. Isto é reprodução, não opinião: um agente que não consegue reproduzir diz isso, em vez de votar contra. Um significa que o primeiro agente que provar basta.',
  'Most requests one run may send': 'Máximo de requisições por execução',
  "A ceiling on traffic to the targets, counted across the whole run. It is a courtesy to the target's operations team as much as a safeguard.":
    'Um teto de tráfego aos alvos, contado na execução inteira. É tanto cortesia com a equipe de operações do alvo quanto salvaguarda.',

  // ---- the engagement requirement, which is the one switch that changes what may be touched
  'Local Toolbox': 'Ferramentas locais',
  'Run Quality': 'Qualidade da execução',
  'Network Access': 'Acesso à rede',
  'Remote Access': 'Acesso remoto',
  'API Keys': 'Chaves de API',
  Updates: 'Atualizações',
  Appearance: 'Aparência',
  Models: 'Modelos',
  'Code Execution': 'Execução de código',
  Notifications: 'Notificações',
  Actions: 'Ações',
  'Run Limits': 'Limites de execução',
  'Profile & Password': 'Perfil e senha',

  // ---- toolbox
  'What the engine can run, and what this machine actually has. Checking asks the engine; nothing here installs anything on its own.':
    'O que o motor sabe rodar, e o que esta máquina realmente tem. Verificar pergunta ao motor; nada aqui instala nada por conta própria.',
  'Search name, binary or category': 'Buscar nome, binário ou categoria',
  'Every category': 'Todas as categorias',
  'not checked': 'não verificado',
  here: 'aqui',
  'not on this machine': 'não está nesta máquina',
  'Asking the engine…': 'Perguntando ao motor…',
  Retry: 'Tentar de novo',
  'Re-read': 'Reler',
  'Stop checking': 'Parar de verificar',
  'checking…': 'verificando…',
  'No tool matches.': 'Nenhuma ferramenta corresponde.',

  'Check these':
    'Verificar estas',
  'Check these ({n})':
    'Verificar estas ({n})',
  'All {n}':
    'Todas {n}',
  'Here {n}':
    'Aqui {n}',
  'Missing {n}':
    'Faltando {n}',
  'Unchecked {n}':
    'Sem verificar {n}',
  "One check could not be made. That is not the same as the tool being missing — the reason is on the card.":
    'Uma verificação não pôde ser feita. Isso não é o mesmo que a ferramenta não existir — o motivo está no card.',
  '{n} checks could not be made. That is not the same as the tool being missing — the reason is on the card.':
    '{n} verificações não puderam ser feitas. Isso não é o mesmo que as ferramentas não existirem — o motivo está em cada card.',
  'Nothing has been checked yet — press “Check these”.':
    'Nada foi verificado ainda — aperte “Verificar estas”.',

  // ---- arsenal and vault
  "Your own files and credentials, reachable from a chat. A file by @name, a secret by $name — and the secret's value never reaches the agent that uses it.":
    'Seus próprios arquivos e credenciais, alcançáveis de um chat. Um arquivo por @nome, um segredo por $nome — e o valor do segredo nunca chega ao agente que o usa.',
  Artefacts: 'Artefatos',
  Vault: 'Cofre',
  'Add artefact': 'Adicionar artefato',
  'Add secret': 'Adicionar segredo',
  'Nothing in the arsenal yet': 'Nada no arsenal ainda',
  'The vault is empty': 'O cofre está vazio',
  Reference: 'Referência',
  Kind: 'Tipo',
  'The secret': 'O segredo',
  'Note (optional)': 'Observação (opcional)',
  Remove: 'Remover',
});
