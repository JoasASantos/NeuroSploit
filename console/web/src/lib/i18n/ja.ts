/**
 * 日本語 (Japanese).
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

register('ja', {
  // ---- navigation
  'Chat': 'チャット',
  'Workflows': 'ワークフロー',
  'Engagements': '実施許可',
  Findings: '指摘',
  'Runs': '実行',
  'Schedules': 'スケジュール',
  'Skills': 'スキル',
  'Arsenal': 'アーセナル',
  'Toolbox': 'ツール',
  'Activity': 'アクティビティ',
  'Usage': '使用量',
  'Providers': 'プロバイダー',
  'MCP servers': 'MCP サーバー',
  'Settings': '設定',
  'Docs': 'ドキュメント',

  // ---- engagements
  'What each piece of work may touch, and who said so. A run outside one of these reaches nothing.': 'それぞれの作業が何に触れてよいか、そして誰がそれを認めたか。いずれの許可にも属さない実行は、何にも到達しません。',
  'New engagement': '実施許可を作成',
  'Open in draft': '下書きで作成',
  'Name': '名称',
  'Objective': '目的',
  'What this work is for, in your own words.': 'この作業が何のためのものか、ご自身の言葉で。',
  'In scope': '対象範囲',
  'One per line. A host, *.a.wildcard.com, or a network like 10.0.0.0/8.': '1 行に 1 件。ホスト、*.a.wildcard.com、または 10.0.0.0/8 のようなネットワーク。',
  'Out of scope': '対象外',
  'An exclusion always wins. Nobody can approve past one, not even you.': '除外は常に優先されます。それを超えて承認できる人はいません。あなたも含めて。',
  'Authorization letter (optional)': '実施許可書（任意）',
  'The signed statement of work, order or permission-to-test, if you have the file. It cannot be replaced later — a letter that can be swapped is not evidence.': '署名済みの作業範囲記述書、発注書、またはテスト許可書のファイルがあれば。後から差し替えることはできません。入れ替え可能な許可書は証拠になりません。',
  'Choose a file': 'ファイルを選択',
  'Authorization letter': '実施許可書',
  'Attach the signed document': '署名済みの文書を添付',
  'Optional, and it cannot be replaced once attached: a letter that can be swapped is not evidence.': '任意です。一度添付すると差し替えられません。入れ替え可能な許可書は証拠になりません。',
  'Not authorized': '未承認',
  'Cancel': 'キャンセル',
  'Download': 'ダウンロード',

  // ---- proof
  'Proof': '立証',
  'What this instance is willing to call a finding. Every rule here costs time and tokens and buys a report that holds up — none of them makes the work safer or less safe. They apply to findings, not to chat or to the shape of a workflow: an agent still answers you the same way, and the planner still designs what you ask for.': 'このインスタンスが「指摘」と呼んでよいとする基準です。ここにある規則はいずれも時間とトークンを費やし、その代わりに後から覆らない報告書を得ます。作業の安全性そのものを上げ下げするものではありません。適用されるのは指摘に対してだけで、チャットやワークフローの形には及びません。エージェントの答え方は変わらず、プランナーは依頼どおりに設計します。',
  'A finding carries the exchange that proves it': '指摘には、それを証明するやり取りを添える',
  'The request, the response, the marker that was placed. A claim without one is reported as not demonstrated rather than as a finding.': '送ったリクエスト、返ってきたレスポンス、残したマーカー。それがない主張は、指摘ではなく「未実証」として報告されます。',
  'Re-prove independently': '独立して再実証する',
  "A candidate is proved a second time, by different means, without reusing the first attempt's state.": '候補を別の手段でもう一度証明します。最初の試行の状態は再利用しません。',
  'Run the skeptic': '懐疑役を走らせる',
  'An adversarial pass drops whatever it cannot see demonstrated. It errs towards dropping: a missed finding costs less than one that is not real.': '敵対的な見直しが、実証を確認できないものをすべて落とします。判断は落とす側に倒します。見落とした指摘より、実在しない指摘のほうが高くつくからです。',
  'Agents that must reproduce it': '再現が必要なエージェント数',
  'A finding stays a candidate until this many agents have each run the step and obtained it themselves. This is reproduction, not opinion: an agent that cannot reproduce it says so rather than voting against it. One means the first agent to prove it is enough.': 'この人数のエージェントがそれぞれ同じ手順を実行し、自分で同じ結果を得るまで、指摘は候補のままです。これは多数決ではなく再現です。再現できなかったエージェントは反対票を投じるのではなく、そう述べます。1 なら、最初に証明したエージェントだけで足ります。',
  'Most requests one run may send': '1 回の実行で送れるリクエストの上限',
  "A ceiling on traffic to the targets, counted across the whole run. It is a courtesy to the target's operations team as much as a safeguard.": '対象への通信量の上限で、実行全体で数えます。安全装置であると同時に、対象の運用チームへの配慮でもあります。',

  // ---- settings sections
  'Local Toolbox': 'ローカルツール',
  'Run Quality': '実行の品質',
  'Network Access': 'ネットワークアクセス',
  'Remote Access': 'リモートアクセス',
  'API Keys': 'API キー',
  'Updates': 'アップデート',
  'Appearance': '外観',
  'Models': 'モデル',
  'Code Execution': 'コード実行',
  'Notifications': '通知',
  'Actions': 'アクション',
  'Run Limits': '実行の上限',
  'Profile & Password': 'プロフィールとパスワード',

  // ---- toolbox
  'What the engine can run, and what this machine actually has. Checking asks the engine; nothing here installs anything on its own.': 'エンジンが実行できるものと、このマシンに実際にあるもの。確認はエンジンに問い合わせるだけで、ここが勝手に何かをインストールすることはありません。',
  'Search name, binary or category': '名前・バイナリ・カテゴリで検索',
  'Every category': 'すべてのカテゴリ',
  'not checked': '未確認',
  'here': 'あり',
  'not on this machine': 'このマシンにはありません',
  'Asking the engine…': 'エンジンに問い合わせ中…',
  'Retry': '再試行',
  'Re-read': '読み直す',
  'Stop checking': '確認を中止',
  'checking…': '確認中…',
  'No tool matches.': '該当するツールはありません。',
  'Check these': '確認する',
  'Check these ({n})': '確認する（{n}）',
  'All {n}': 'すべて {n}',
  'Here {n}': 'あり {n}',
  'Missing {n}': 'なし {n}',
  'Unchecked {n}': '未確認 {n}',
  'One check could not be made. That is not the same as the tool being missing — the reason is on the card.': '確認できなかったものが 1 件あります。ツールが存在しないことと同じではありません。理由はカードに記載しています。',
  '{n} checks could not be made. That is not the same as the tool being missing — the reason is on the card.': '確認できなかったものが {n} 件あります。ツールが存在しないことと同じではありません。理由はそれぞれのカードに記載しています。',
  'Nothing has been checked yet — press “Check these”.': 'まだ何も確認していません。「確認する」を押してください。',

  // ---- arsenal and vault
  "Your own files and credentials, reachable from a chat. A file by @name, a secret by $name — and the secret's value never reaches the agent that uses it.": 'あなた自身のファイルと認証情報を、チャットから参照できます。ファイルは @名前、シークレットは $名前 で指定します。シークレットの値が、それを使うエージェントに渡ることはありません。',
  'Artefacts': 'アーティファクト',
  'Vault': '保管庫',
  'Add artefact': 'アーティファクトを追加',
  'Add secret': 'シークレットを追加',
  'Nothing in the arsenal yet': 'アーセナルはまだ空です',
  'The vault is empty': '保管庫は空です',
  'Reference': '参照名',
  'Kind': '種類',
  'The secret': 'シークレットの値',
  'Note (optional)': 'メモ（任意）',
  'Remove': '削除',
});
