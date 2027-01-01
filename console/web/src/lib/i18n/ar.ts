/**
 * العربية (Arabic). Written right to left: the console turns the page around for it, and the
 * Latin fragments people type — /skill, @name, $name, hosts, CIDR — are wrapped so they do not
 * scramble inside an Arabic sentence.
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

register('ar', {
  // ---- navigation
  'Chat': 'المحادثة',
  'Workflows': 'سير العمل',
  'Engagements': 'التفويضات',
  Findings: 'النتائج',
  'Runs': 'عمليات التشغيل',
  'Schedules': 'الجدولة',
  'Skills': 'المهارات',
  'Arsenal': 'الترسانة',
  'Toolbox': 'الأدوات',
  'Activity': 'النشاط',
  'Usage': 'الاستهلاك',
  'Providers': 'المزودون',
  'MCP servers': 'خوادم MCP',
  'Settings': 'الإعدادات',
  'Docs': 'التوثيق',

  // ---- engagements
  'What each piece of work may touch, and who said so. A run outside one of these reaches nothing.': 'ما الذي يجوز لكل عمل أن يمسّه، ومن أذن بذلك. أي تشغيل خارج أحد هذه التفويضات لا يصل إلى شيء.',
  'New engagement': 'تفويض جديد',
  'Open in draft': 'إنشاء مسودة',
  'Name': 'الاسم',
  'Objective': 'الهدف',
  'What this work is for, in your own words.': 'الغرض من هذا العمل، بكلماتك أنت.',
  'In scope': 'ضمن النطاق',
  'One per line. A host, *.a.wildcard.com, or a network like 10.0.0.0/8.': 'واحد في كل سطر. مضيف، أو ‎*.a.wildcard.com‎، أو شبكة مثل ‎10.0.0.0/8‎.',
  'Out of scope': 'خارج النطاق',
  'An exclusion always wins. Nobody can approve past one, not even you.': 'الاستثناء يغلب دائمًا. لا أحد يستطيع الموافقة على تجاوزه، ولا أنت.',
  'Authorization letter (optional)': 'خطاب التفويض (اختياري)',
  'The signed statement of work, order or permission-to-test, if you have the file. It cannot be replaced later — a letter that can be swapped is not evidence.': 'بيان العمل الموقَّع أو أمر الشراء أو إذن الاختبار، إن كان الملف لديك. لا يمكن استبداله لاحقًا — خطابٌ قابل للتبديل ليس دليلًا.',
  'Choose a file': 'اختيار ملف',
  'Authorization letter': 'خطاب التفويض',
  'Attach the signed document': 'أرفق المستند الموقَّع',
  'Optional, and it cannot be replaced once attached: a letter that can be swapped is not evidence.': 'اختياري، ولا يمكن استبداله بعد الإرفاق: خطابٌ قابل للتبديل ليس دليلًا.',
  'Not authorized': 'غير مفوَّض',
  'Cancel': 'إلغاء',
  'Download': 'تنزيل',

  // ---- proof
  'Proof': 'الإثبات',
  'What this instance is willing to call a finding. Every rule here costs time and tokens and buys a report that holds up — none of them makes the work safer or less safe. They apply to findings, not to chat or to the shape of a workflow: an agent still answers you the same way, and the planner still designs what you ask for.': 'ما الذي توافق هذه النسخة على تسميته نتيجة. كل قاعدة هنا تكلّف وقتًا ورموزًا، وتشتري تقريرًا يصمد؛ ولا واحدة منها تجعل العمل أأمن أو أقل أمانًا. تنطبق على النتائج فقط، لا على المحادثة ولا على شكل سير العمل: الوكيل يجيبك بالطريقة نفسها، والمخطِّط يصمم ما تطلبه.',
  'A finding carries the exchange that proves it': 'النتيجة تحمل معها التبادل الذي يثبتها',
  'The request, the response, the marker that was placed. A claim without one is reported as not demonstrated rather than as a finding.': 'الطلب، والاستجابة، والعلامة التي تُركت. أي ادعاء بلا ذلك يُسجَّل بوصفه غير مُثبَت، لا بوصفه نتيجة.',
  'Re-prove independently': 'إعادة الإثبات باستقلال',
  "A candidate is proved a second time, by different means, without reusing the first attempt's state.": 'يُثبَت المرشَّح مرة ثانية بوسيلة مختلفة، دون إعادة استخدام حالة المحاولة الأولى.',
  'Run the skeptic': 'تشغيل المُشكِّك',
  'An adversarial pass drops whatever it cannot see demonstrated. It errs towards dropping: a missed finding costs less than one that is not real.': 'مراجعة خصومية تُسقط كل ما لا ترى إثباته. وهي تميل إلى الإسقاط: نتيجة فائتة أقل كلفة من نتيجة غير حقيقية.',
  'Agents that must reproduce it': 'عدد الوكلاء الذين يجب أن يُعيدوا إنتاجها',
  'A finding stays a candidate until this many agents have each run the step and obtained it themselves. This is reproduction, not opinion: an agent that cannot reproduce it says so rather than voting against it. One means the first agent to prove it is enough.': 'تبقى النتيجة مرشَّحة حتى ينفّذ هذا العدد من الوكلاء الخطوة ويحصل كل منهم عليها بنفسه. هذه إعادة إنتاج لا تصويت: الوكيل الذي لا يستطيع إعادة إنتاجها يقول ذلك بدل التصويت ضدها. القيمة واحد تعني أن أول وكيل يُثبتها يكفي.',
  'Most requests one run may send': 'الحد الأقصى للطلبات في التشغيل الواحد',
  "A ceiling on traffic to the targets, counted across the whole run. It is a courtesy to the target's operations team as much as a safeguard.": 'سقفٌ لحركة البيانات نحو الأهداف، يُحسب على التشغيل كله. هو مجاملة لفريق تشغيل الهدف بقدر ما هو إجراء وقائي.',

  // ---- settings sections
  'Local Toolbox': 'الأدوات المحلية',
  'Run Quality': 'جودة التشغيل',
  'Network Access': 'الوصول إلى الشبكة',
  'Remote Access': 'الوصول عن بُعد',
  'API Keys': 'مفاتيح API',
  'Updates': 'التحديثات',
  'Appearance': 'المظهر',
  'Models': 'النماذج',
  'Code Execution': 'تنفيذ الشيفرة',
  'Notifications': 'التنبيهات',
  'Actions': 'الإجراءات',
  'Run Limits': 'حدود التشغيل',
  'Profile & Password': 'الملف الشخصي وكلمة المرور',

  // ---- toolbox
  'What the engine can run, and what this machine actually has. Checking asks the engine; nothing here installs anything on its own.': 'ما يستطيع المحرك تشغيله، وما يوجد فعلًا على هذا الجهاز. الفحص يسأل المحرك؛ ولا شيء هنا يُثبِّت شيئًا من تلقاء نفسه.',
  'Search name, binary or category': 'ابحث بالاسم أو الملف التنفيذي أو الفئة',
  'Every category': 'كل الفئات',
  'not checked': 'لم يُفحص',
  'here': 'موجودة',
  'not on this machine': 'غير موجودة على هذا الجهاز',
  'Asking the engine…': 'جارٍ سؤال المحرك…',
  'Retry': 'إعادة المحاولة',
  'Re-read': 'إعادة القراءة',
  'Stop checking': 'إيقاف الفحص',
  'checking…': 'جارٍ الفحص…',
  'No tool matches.': 'لا توجد أداة مطابقة.',
  'Check these': 'افحص هذه',
  'Check these ({n})': 'افحص هذه ({n})',
  'All {n}': 'الكل {n}',
  'Here {n}': 'موجودة {n}',
  'Missing {n}': 'ناقصة {n}',
  'Unchecked {n}': 'غير مفحوصة {n}',
  'One check could not be made. That is not the same as the tool being missing — the reason is on the card.': 'تعذّر إجراء فحص واحد. هذا ليس كعدم وجود الأداة — والسبب مذكور في البطاقة.',
  '{n} checks could not be made. That is not the same as the tool being missing — the reason is on the card.': 'تعذّر إجراء {n} من الفحوص. هذا ليس كعدم وجود الأدوات — والسبب مذكور في كل بطاقة.',
  'Nothing has been checked yet — press “Check these”.': 'لم يُفحص شيء بعد — اضغط «افحص هذه».',

  // ---- arsenal and vault
  "Your own files and credentials, reachable from a chat. A file by @name, a secret by $name — and the secret's value never reaches the agent that uses it.": 'ملفاتك وبيانات اعتمادك، في متناول المحادثة. الملف بـ ‎@الاسم‎، والسر بـ ‎$الاسم‎ — وقيمة السر لا تصل أبدًا إلى الوكيل الذي يستخدمه.',
  'Artefacts': 'المُخرجات',
  'Vault': 'الخزنة',
  'Add artefact': 'إضافة مُخرَج',
  'Add secret': 'إضافة سر',
  'Nothing in the arsenal yet': 'لا شيء في الترسانة بعد',
  'The vault is empty': 'الخزنة فارغة',
  'Reference': 'الإشارة',
  'Kind': 'النوع',
  'The secret': 'قيمة السر',
  'Note (optional)': 'ملاحظة (اختياري)',
  'Remove': 'حذف',
});
