/**
 * Русский.
 *
 * Machine-assisted and not reviewed by a native speaker. That is said in the language picker too,
 * because several of these strings describe what the instance will and will not do to somebody's
 * systems, and a mistranslated control is worse than an untranslated one.
 *
 * The key is the English string; anything missing renders in English. Do not translate what a person
 * types: `/skill`, `@name`, `$name`, `run_tool`, tool and playbook names.
 *
 * Corrections welcome — see issue #168.
 */
import { register } from '../i18n.ts';

register('ru', {
  // ---- navigation
  Chat: 'Чат',
  Workflows: 'Сценарии',
  Engagements: 'Разрешения',
  Runs: 'Запуски',
  Schedules: 'Расписания',
  Skills: 'Навыки',
  Arsenal: 'Арсенал',
  Toolbox: 'Инструменты',
  Activity: 'Активность',
  Usage: 'Расход',
  Providers: 'Провайдеры',
  'MCP servers': 'Серверы MCP',
  Settings: 'Настройки',
  Docs: 'Документация',

  // ---- engagements
  'What each piece of work may touch, and who said so. A run outside one of these reaches nothing.':
    'Что каждая работа может затрагивать и кто это разрешил. Запуск вне такого разрешения не достигает ничего.',
  'New engagement': 'Новое разрешение',
  'Open in draft': 'Создать черновик',
  Name: 'Название',
  Objective: 'Цель',
  'What this work is for, in your own words.': 'Для чего эта работа, своими словами.',
  'In scope': 'В области',
  'One per line. A host, *.a.wildcard.com, or a network like 10.0.0.0/8.':
    'По одному в строке. Хост, *.a.wildcard.com или сеть вида 10.0.0.0/8.',
  'Out of scope': 'Вне области',
  'An exclusion always wins. Nobody can approve past one, not even you.':
    'Исключение всегда сильнее. Обойти его не может никто, включая вас.',
  'Authorization letter (optional)': 'Письмо-разрешение (необязательно)',
  'The signed statement of work, order or permission-to-test, if you have the file. It cannot be replaced later — a letter that can be swapped is not evidence.':
    'Подписанное техническое задание, заказ или разрешение на тестирование, если файл есть. Заменить его позже нельзя: письмо, которое можно подменить, ничего не доказывает.',
  'Choose a file': 'Выбрать файл',
  'Authorization letter': 'Письмо-разрешение',
  'Attach the signed document': 'Прикрепить подписанный документ',
  'Optional, and it cannot be replaced once attached: a letter that can be swapped is not evidence.':
    'Необязательно, и заменить его после прикрепления нельзя: письмо, которое можно подменить, ничего не доказывает.',
  'Not authorized': 'Не разрешено',
  Cancel: 'Отмена',
  Download: 'Скачать',

  // ---- proof
  Proof: 'Доказательства',
  'What this instance is willing to call a finding. Every rule here costs time and tokens and buys a report that holds up — none of them makes the work safer or less safe. They apply to findings, not to chat or to the shape of a workflow: an agent still answers you the same way, and the planner still designs what you ask for.':
    'Что этот экземпляр согласен называть находкой. Каждое правило здесь стоит времени и токенов и покупает отчёт, который выдержит проверку; ни одно из них не делает работу безопаснее или опаснее. Они касаются находок, а не чата и не формы сценария: агент отвечает так же, а планировщик проектирует то, что вы просите.',
  'A finding carries the exchange that proves it': 'Находка несёт обмен, который её доказывает',
  'The request, the response, the marker that was placed. A claim without one is reported as not demonstrated rather than as a finding.':
    'Запрос, ответ, оставленный маркер. Утверждение без этого сообщается как недоказанное, а не как находка.',
  'Re-prove independently': 'Доказать повторно и независимо',
  "A candidate is proved a second time, by different means, without reusing the first attempt's state.":
    'Кандидат доказывается второй раз, другим способом, без повторного использования состояния первой попытки.',
  'Run the skeptic': 'Запускать скептика',
  'An adversarial pass drops whatever it cannot see demonstrated. It errs towards dropping: a missed finding costs less than one that is not real.':
    'Состязательный проход отбрасывает всё, что не видит доказанным. Он склоняется к отбрасыванию: пропущенная находка стоит меньше, чем ненастоящая.',
  'Agents that must reproduce it': 'Сколько агентов должны воспроизвести',
  'A finding stays a candidate until this many agents have each run the step and obtained it themselves. This is reproduction, not opinion: an agent that cannot reproduce it says so rather than voting against it. One means the first agent to prove it is enough.':
    'Находка остаётся кандидатом, пока столько агентов не выполнят шаг и не получат тот же результат сами. Это воспроизведение, а не мнение: агент, который не смог воспроизвести, говорит об этом, а не голосует против. Единица означает, что достаточно первого, кто доказал.',
  'Most requests one run may send': 'Предел запросов на один запуск',
  "A ceiling on traffic to the targets, counted across the whole run. It is a courtesy to the target's operations team as much as a safeguard.":
    'Потолок трафика к целям, считается за весь запуск. Это и предохранитель, и вежливость по отношению к эксплуатационной команде цели.',

  // ---- settings sections
  'Local Toolbox': 'Локальные инструменты',
  'Run Quality': 'Качество запуска',
  'Network Access': 'Доступ к сети',
  'Remote Access': 'Удалённый доступ',
  'API Keys': 'Ключи API',
  Updates: 'Обновления',
  Appearance: 'Оформление',
  Models: 'Модели',
  'Code Execution': 'Выполнение кода',
  Notifications: 'Уведомления',
  Actions: 'Действия',
  'Run Limits': 'Ограничения запуска',
  'Profile & Password': 'Профиль и пароль',

  // ---- toolbox
  'What the engine can run, and what this machine actually has. Checking asks the engine; nothing here installs anything on its own.':
    'Что умеет запускать движок и что на самом деле есть на этой машине. Проверка спрашивает движок; ничего здесь не устанавливается само.',
  'Search name, binary or category': 'Поиск по имени, бинарю или категории',
  'Every category': 'Все категории',
  'not checked': 'не проверено',
  here: 'есть',
  'not on this machine': 'нет на этой машине',
  'Asking the engine…': 'Спрашиваем движок…',
  Retry: 'Повторить',
  'Re-read': 'Перечитать',
  'Stop checking': 'Остановить проверку',
  'checking…': 'проверяем…',
  'No tool matches.': 'Ничего не найдено.',

  'Check these':
    'Проверить',
  'Check these ({n})':
    'Проверить ({n})',
  'All {n}':
    'Все {n}',
  'Here {n}':
    'Есть {n}',
  'Missing {n}':
    'Нет {n}',
  'Unchecked {n}':
    'Не проверено {n}',
  "One check could not be made. That is not the same as the tool being missing — the reason is on the card.":
    'Одну проверку выполнить не удалось. Это не то же самое, что отсутствие инструмента — причина указана на карточке.',
  '{n} checks could not be made. That is not the same as the tool being missing — the reason is on the card.':
    'Проверок выполнить не удалось: {n}. Это не то же самое, что отсутствие инструментов — причина указана на каждой карточке.',
  'Nothing has been checked yet — press “Check these”.':
    'Пока ничего не проверено — нажмите «Проверить».',

  // ---- arsenal and vault
  "Your own files and credentials, reachable from a chat. A file by @name, a secret by $name — and the secret's value never reaches the agent that uses it.":
    'Ваши файлы и учётные данные, доступные из чата. Файл по @имя, секрет по $имя — и значение секрета никогда не попадает к агенту, который им пользуется.',
  Artefacts: 'Артефакты',
  Vault: 'Хранилище',
  'Add artefact': 'Добавить артефакт',
  'Add secret': 'Добавить секрет',
  'Nothing in the arsenal yet': 'В арсенале пока пусто',
  'The vault is empty': 'Хранилище пусто',
  Reference: 'Ссылка',
  Kind: 'Тип',
  'The secret': 'Секрет',
  'Note (optional)': 'Примечание (необязательно)',
  Remove: 'Удалить',
});
