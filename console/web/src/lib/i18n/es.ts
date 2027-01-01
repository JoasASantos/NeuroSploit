/**
 * Español.
 *
 * Machine-assisted and not reviewed by a native speaker; the picker says so. Several of these
 * strings describe what the instance will and will not do to somebody's systems, and a
 * mistranslated control is worse than an untranslated one.
 *
 * The key is the English string; anything missing renders in English. Do not translate what a person
 * types: `/skill`, `@name`, `$name`, `run_tool`, tool and playbook names.
 *
 * Corrections welcome — see issue #168.
 */
import { register } from '../i18n.ts';

register('es', {
  // ---- navigation
  'Chat': 'Chat',
  'Workflows': 'Flujos',
  'Engagements': 'Autorizaciones',
  Findings: 'Hallazgos',
  'Runs': 'Ejecuciones',
  'Schedules': 'Programaciones',
  'Skills': 'Habilidades',
  'Arsenal': 'Arsenal',
  'Toolbox': 'Herramientas',
  'Activity': 'Actividad',
  'Usage': 'Consumo',
  'Providers': 'Proveedores',
  'MCP servers': 'Servidores MCP',
  'Settings': 'Ajustes',
  'Docs': 'Documentación',

  // ---- engagements
  'What each piece of work may touch, and who said so. A run outside one of these reaches nothing.': 'Qué puede tocar cada trabajo, y quién lo autorizó. Una ejecución fuera de una de estas no alcanza nada.',
  'New engagement': 'Nueva autorización',
  'Open in draft': 'Crear borrador',
  'Name': 'Nombre',
  'Objective': 'Objetivo',
  'What this work is for, in your own words.': 'Para qué es este trabajo, en tus palabras.',
  'In scope': 'En alcance',
  'One per line. A host, *.a.wildcard.com, or a network like 10.0.0.0/8.': 'Uno por línea. Un host, *.un.comodin.com o una red como 10.0.0.0/8.',
  'Out of scope': 'Fuera de alcance',
  'An exclusion always wins. Nobody can approve past one, not even you.': 'Una exclusión siempre gana. Nadie puede aprobar más allá de ella, ni siquiera tú.',
  'Authorization letter (optional)': 'Carta de autorización (opcional)',
  'The signed statement of work, order or permission-to-test, if you have the file. It cannot be replaced later — a letter that can be swapped is not evidence.': 'El contrato firmado, la orden o el permiso de pruebas, si tienes el archivo. No se puede reemplazar después: una carta intercambiable no es prueba.',
  'Choose a file': 'Elegir archivo',
  'Authorization letter': 'Carta de autorización',
  'Attach the signed document': 'Adjuntar el documento firmado',
  'Optional, and it cannot be replaced once attached: a letter that can be swapped is not evidence.': 'Opcional, y no se puede reemplazar una vez adjunta: una carta intercambiable no es prueba.',
  'Not authorized': 'Sin autorizar',
  'Cancel': 'Cancelar',
  'Download': 'Descargar',

  // ---- proof
  'Proof': 'Pruebas',
  'What this instance is willing to call a finding. Every rule here costs time and tokens and buys a report that holds up — none of them makes the work safer or less safe. They apply to findings, not to chat or to the shape of a workflow: an agent still answers you the same way, and the planner still designs what you ask for.': 'Qué está dispuesta esta instancia a llamar hallazgo. Cada regla aquí cuesta tiempo y tokens y compra un informe que se sostiene; ninguna hace el trabajo más o menos seguro. Se aplican a los hallazgos, no al chat ni a la forma de un flujo: un agente te responde igual, y el planificador sigue diseñando lo que le pidas.',
  'A finding carries the exchange that proves it': 'Un hallazgo lleva el intercambio que lo demuestra',
  'The request, the response, the marker that was placed. A claim without one is reported as not demonstrated rather than as a finding.': 'La petición, la respuesta, la marca que se dejó. Una afirmación sin eso se reporta como no demostrada, no como hallazgo.',
  'Re-prove independently': 'Volver a probar de forma independiente',
  "A candidate is proved a second time, by different means, without reusing the first attempt's state.": 'Un candidato se prueba una segunda vez, por otro medio, sin reutilizar el estado del primer intento.',
  'Run the skeptic': 'Ejecutar al escéptico',
  'An adversarial pass drops whatever it cannot see demonstrated. It errs towards dropping: a missed finding costs less than one that is not real.': 'Una pasada adversaria descarta todo lo que no ve demostrado. Se inclina a descartar: un hallazgo perdido cuesta menos que uno que no es real.',
  'Agents that must reproduce it': 'Agentes que deben reproducirlo',
  'A finding stays a candidate until this many agents have each run the step and obtained it themselves. This is reproduction, not opinion: an agent that cannot reproduce it says so rather than voting against it. One means the first agent to prove it is enough.': 'Un hallazgo sigue siendo candidato hasta que esta cantidad de agentes haya ejecutado el paso y lo haya obtenido por su cuenta. Esto es reproducción, no opinión: un agente que no logra reproducirlo lo dice, no vota en contra. Uno significa que basta el primero que lo demuestre.',
  'Most requests one run may send': 'Máximo de peticiones por ejecución',
  "A ceiling on traffic to the targets, counted across the whole run. It is a courtesy to the target's operations team as much as a safeguard.": 'Un techo al tráfico hacia los objetivos, contado en toda la ejecución. Es tanto una cortesía con el equipo de operaciones del objetivo como una salvaguarda.',

  // ---- settings sections
  'Local Toolbox': 'Herramientas locales',
  'Run Quality': 'Calidad de la ejecución',
  'Network Access': 'Acceso a la red',
  'Remote Access': 'Acceso remoto',
  'API Keys': 'Claves de API',
  'Updates': 'Actualizaciones',
  'Appearance': 'Apariencia',
  'Models': 'Modelos',
  'Code Execution': 'Ejecución de código',
  'Notifications': 'Notificaciones',
  'Actions': 'Acciones',
  'Run Limits': 'Límites de ejecución',
  'Profile & Password': 'Perfil y contraseña',

  // ---- toolbox
  'What the engine can run, and what this machine actually has. Checking asks the engine; nothing here installs anything on its own.': 'Lo que el motor puede ejecutar y lo que esta máquina realmente tiene. Verificar le pregunta al motor; aquí nada se instala por su cuenta.',
  'Search name, binary or category': 'Buscar nombre, binario o categoría',
  'Every category': 'Todas las categorías',
  'not checked': 'sin verificar',
  'here': 'aquí',
  'not on this machine': 'no está en esta máquina',
  'Asking the engine…': 'Consultando al motor…',
  'Retry': 'Reintentar',
  'Re-read': 'Releer',
  'Stop checking': 'Detener la verificación',
  'checking…': 'verificando…',
  'No tool matches.': 'Ninguna herramienta coincide.',
  'Check these': 'Verificar estas',
  'Check these ({n})': 'Verificar estas ({n})',
  'All {n}': 'Todas {n}',
  'Here {n}': 'Aquí {n}',
  'Missing {n}': 'Faltan {n}',
  'Unchecked {n}': 'Sin verificar {n}',
  'One check could not be made. That is not the same as the tool being missing — the reason is on the card.': 'No se pudo hacer una verificación. Eso no es lo mismo que la herramienta no exista: el motivo está en la tarjeta.',
  '{n} checks could not be made. That is not the same as the tool being missing — the reason is on the card.': 'No se pudieron hacer {n} verificaciones. Eso no es lo mismo que las herramientas no existan: el motivo está en cada tarjeta.',
  'Nothing has been checked yet — press “Check these”.': 'Aún no se ha verificado nada: pulsa “Verificar estas”.',

  // ---- arsenal and vault
  "Your own files and credentials, reachable from a chat. A file by @name, a secret by $name — and the secret's value never reaches the agent that uses it.": 'Tus propios archivos y credenciales, alcanzables desde un chat. Un archivo con @nombre, un secreto con $nombre, y el valor del secreto nunca llega al agente que lo usa.',
  'Artefacts': 'Artefactos',
  'Vault': 'Bóveda',
  'Add artefact': 'Añadir artefacto',
  'Add secret': 'Añadir secreto',
  'Nothing in the arsenal yet': 'Aún no hay nada en el arsenal',
  'The vault is empty': 'La bóveda está vacía',
  'Reference': 'Referencia',
  'Kind': 'Tipo',
  'The secret': 'El secreto',
  'Note (optional)': 'Nota (opcional)',
  'Remove': 'Eliminar',
});
