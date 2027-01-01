/**
 * 简体中文 (Simplified Chinese).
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

register('zh', {
  // ---- navigation
  'Chat': '对话',
  'Workflows': '工作流',
  'Engagements': '授权',
  Findings: '发现',
  'Runs': '运行',
  'Schedules': '计划任务',
  'Skills': '技能',
  'Arsenal': '武器库',
  'Toolbox': '工具箱',
  'Activity': '活动',
  'Usage': '用量',
  'Providers': '模型提供方',
  'MCP servers': 'MCP 服务器',
  'Settings': '设置',
  'Docs': '文档',

  // ---- engagements
  'What each piece of work may touch, and who said so. A run outside one of these reaches nothing.': '每项工作可以触及什么，以及由谁批准。不在任何授权之内的运行，什么都触及不到。',
  'New engagement': '新建授权',
  'Open in draft': '创建草稿',
  'Name': '名称',
  'Objective': '目标',
  'What this work is for, in your own words.': '用你自己的话说明这项工作的目的。',
  'In scope': '范围之内',
  'One per line. A host, *.a.wildcard.com, or a network like 10.0.0.0/8.': '每行一条。一个主机、*.a.wildcard.com，或 10.0.0.0/8 这样的网段。',
  'Out of scope': '范围之外',
  'An exclusion always wins. Nobody can approve past one, not even you.': '排除项始终优先。没有人能越过它批准，你也不能。',
  'Authorization letter (optional)': '授权书（可选）',
  'The signed statement of work, order or permission-to-test, if you have the file. It cannot be replaced later — a letter that can be swapped is not evidence.': '已签署的工作说明书、订单或测试许可，如果你有文件的话。之后无法替换——可以被调换的授权书不算证据。',
  'Choose a file': '选择文件',
  'Authorization letter': '授权书',
  'Attach the signed document': '附上已签署的文件',
  'Optional, and it cannot be replaced once attached: a letter that can be swapped is not evidence.': '可选，且一经附上便无法替换：可以被调换的授权书不算证据。',
  'Not authorized': '未授权',
  'Cancel': '取消',
  'Download': '下载',

  // ---- proof
  'Proof': '证据',
  'What this instance is willing to call a finding. Every rule here costs time and tokens and buys a report that holds up — none of them makes the work safer or less safe. They apply to findings, not to chat or to the shape of a workflow: an agent still answers you the same way, and the planner still designs what you ask for.': '这个实例愿意把什么称为发现。这里的每一条规则都要花费时间和 token，换来一份经得起推敲的报告；它们不会让工作更安全或更不安全。它们只作用于发现，不作用于对话，也不改变工作流的形状：智能体回答你的方式不变，规划器依然按你的要求设计。',
  'A finding carries the exchange that proves it': '发现必须附带能证明它的那次交互',
  'The request, the response, the marker that was placed. A claim without one is reported as not demonstrated rather than as a finding.': '请求、响应、留下的标记。没有这些的说法会被记为未经证实，而不是发现。',
  'Re-prove independently': '独立复证',
  "A candidate is proved a second time, by different means, without reusing the first attempt's state.": '候选项以另一种方式被第二次证明，且不复用第一次尝试的状态。',
  'Run the skeptic': '运行怀疑者',
  'An adversarial pass drops whatever it cannot see demonstrated. It errs towards dropping: a missed finding costs less than one that is not real.': '对抗性复核会丢弃一切它看不到被证明的东西。它倾向于丢弃：漏掉一个发现，代价小于报出一个不存在的发现。',
  'Agents that must reproduce it': '需要复现的智能体数量',
  'A finding stays a candidate until this many agents have each run the step and obtained it themselves. This is reproduction, not opinion: an agent that cannot reproduce it says so rather than voting against it. One means the first agent to prove it is enough.': '在这么多智能体各自执行该步骤并自行得到同样结果之前，发现始终是候选项。这是复现，不是投票：无法复现的智能体会如实说明，而不是投反对票。设为 1 表示第一个证明它的智能体就足够。',
  'Most requests one run may send': '单次运行的请求上限',
  "A ceiling on traffic to the targets, counted across the whole run. It is a courtesy to the target's operations team as much as a safeguard.": '对目标流量的上限，按整次运行计算。这既是一道保险，也是对目标运维团队的尊重。',

  // ---- settings sections
  'Local Toolbox': '本地工具',
  'Run Quality': '运行质量',
  'Network Access': '网络访问',
  'Remote Access': '远程访问',
  'API Keys': 'API 密钥',
  'Updates': '更新',
  'Appearance': '外观',
  'Models': '模型',
  'Code Execution': '代码执行',
  'Notifications': '通知',
  'Actions': '动作',
  'Run Limits': '运行限制',
  'Profile & Password': '账户与密码',

  // ---- toolbox
  'What the engine can run, and what this machine actually has. Checking asks the engine; nothing here installs anything on its own.': '引擎能运行什么，以及这台机器上实际有什么。检查会询问引擎；这里不会自行安装任何东西。',
  'Search name, binary or category': '搜索名称、可执行文件或类别',
  'Every category': '全部类别',
  'not checked': '未检查',
  'here': '已安装',
  'not on this machine': '这台机器上没有',
  'Asking the engine…': '正在询问引擎…',
  'Retry': '重试',
  'Re-read': '重新读取',
  'Stop checking': '停止检查',
  'checking…': '检查中…',
  'No tool matches.': '没有匹配的工具。',
  'Check these': '检查这些',
  'Check these ({n})': '检查这些（{n}）',
  'All {n}': '全部 {n}',
  'Here {n}': '已有 {n}',
  'Missing {n}': '缺少 {n}',
  'Unchecked {n}': '未检查 {n}',
  'One check could not be made. That is not the same as the tool being missing — the reason is on the card.': '有一项检查无法完成。这与工具不存在不是一回事——原因写在卡片上。',
  '{n} checks could not be made. That is not the same as the tool being missing — the reason is on the card.': '有 {n} 项检查无法完成。这与工具不存在不是一回事——原因写在各自的卡片上。',
  'Nothing has been checked yet — press “Check these”.': '还没有检查过任何东西——请点击“检查这些”。',

  // ---- arsenal and vault
  "Your own files and credentials, reachable from a chat. A file by @name, a secret by $name — and the secret's value never reaches the agent that uses it.": '你自己的文件和凭据，可以从对话里取用。文件用 @名称，密钥用 $名称——而密钥的值永远不会传到使用它的智能体手里。',
  'Artefacts': '制品',
  'Vault': '保险库',
  'Add artefact': '添加制品',
  'Add secret': '添加密钥',
  'Nothing in the arsenal yet': '武器库里还没有东西',
  'The vault is empty': '保险库是空的',
  'Reference': '引用方式',
  'Kind': '类型',
  'The secret': '密钥内容',
  'Note (optional)': '备注（可选）',
  'Remove': '删除',
});
