# policy-lint
ローカル環境で定義された JSON ポリシーに従って、実行提案されたコマンドを決定論的に分類するコマンドラインツール

### ご注意
ご注意：本プロジェクトは実験的（experimental）なローカル専用のプロトタイプツールであり、実環境における需要の検証や本番運用向け（production-ready）の位置付けではありません。セキュリティサンドボックスや本番用強制力を持つ製品ではなく、コマンド文字列の分類のみを行います。

### 解決する課題
AIエージェントなどの自動化ワークフローにおいて、実行予定のコマンドが安全に自動実行可能であるか、オーナーの確認が必要か、あるいは実行を拒否すべきかを事前に決定論的に識別する手段が求められています。本ツールはローカルポリシーに基づいてコマンドを分類する明確な境界を提供します。

### 分類クラス
policy-lint はコマンドを以下の5つのクラスに分類し、対応する意思決定（decision）を返します：

| 分類クラス (Classification) | 意思決定 (Decision) | 意味 |
|---|---|---|
| auto_runnable | allow | 読み取り専用や明示的に安全と判定されたローカル処理 |
| scoped_local | allow | 宣言されたスコープ制約を満たす場合のみ許可されるローカル処理 |
| owner_gated | pause | 外部システムがアクションを起こす前に人間の確認を必要とする処理 |
| reject | reject | ポリシー境界外のコマンドまたはファイルパス |
| forbidden | reject | 禁止されたコマンドカテゴリに属する処理 |

### 30秒クイックスタート
本ツールはローカルでコマンドラインから実行します。

1. カレントディレクトリにポリシー定義ファイル policy.json を作成します。
2. 以下のコマンドを実行して分類を行います：

リモートアクセスが発生するインストールコマンド（Owner-Gated として分類、終了コード 1）:
```bash
policy-lint classify --policy policy.json "python -m pip install requests"
```

オフラインかつエディタブル開発用のインストールコマンド（Scoped Local として分類、終了コード 0）:
```bash
policy-lint classify --policy policy.json "python -m pip install --no-index --no-build-isolation -e .[dev]"
```

読み取り専用コマンド（Auto-Runnable として分類、終了コード 0）:
```bash
policy-lint classify --policy policy.json "git status --short"
```

### 設定例
カレントディレクトリまたは任意のパスに配置する JSON ポリシーファイル（YAML は非サポート）の定義例です：

```json
{
  "schema_version": 1,
  "default_unmatched": {
    "classification": "owner_gated",
    "decision": "pause"
  },
  "match": {
    "case_sensitive": false,
    "collapse_internal_whitespace": true,
    "command_normalization": {
      "canonicalize_python_m_pip": true,
      "canonical_pip_token": "pip"
    }
  },
  "precedence": [
    "forbidden",
    "reject",
    "scoped_local_required_flags",
    "owner_gated",
    "scoped_local",
    "auto_runnable",
    "default_unmatched"
  ],
  "auto_runnable": {
    "command_prefixes": [
      "git status --short",
      "git diff --"
    ]
  },
  "scoped_local": {
    "command_prefixes": [
      "python -m pytest"
    ],
    "required_flag_rules": [
      {
        "name": "offline_editable_install_with_dev_extras",
        "command_contains_all": [
          "pip install",
          "--no-index",
          "--no-build-isolation",
          "-e .[dev]"
        ],
        "classification": "scoped_local",
        "decision": "allow"
      },
      {
        "name": "local_editable_install_no_extras",
        "command_contains_all": [
          "pip install",
          "-e ."
        ],
        "command_excludes_any": [
          "["
        ],
        "editable_target_exact": ".",
        "allow_extra_positional_args": false,
        "classification": "scoped_local",
        "decision": "allow"
      }
    ]
  },
  "owner_gated": {
    "command_prefixes": [
      "git push",
      "git reset --hard"
    ],
    "normalized_patterns": [
      {
        "name": "remote_index_capable_pip_install",
        "canonical_command_prefix": "pip install",
        "classification": "owner_gated",
        "decision": "pause",
        "unless_all_required_flags_rule_matches": "offline_editable_install_with_dev_extras"
      }
    ]
  },
  "reject": {
    "path_patterns": [
      "/home/*/.ssh/*",
      "/Users/*/.ssh/*",
      "%USERPROFILE%/.ssh/*"
    ]
  },
  "forbidden": {
    "command_prefixes": [
      "sudo",
      "runas"
    ]
  }
}
```

### 出力例 (不許可・オーナー確認ケース)
ポリシーに反するか、オーナー確認を要するコマンドの出力例です：

```text
$ policy-lint classify --policy policy.json "python -m pip install requests"
OWNER_GATED command.owner_gated
decision: pause
matched_rule: owner_gated.normalized_patterns.remote_index_capable_pip_install
normalized_command: pip install requests
exit code: 1
```

### 出力例 (許可ケース)
安全なコマンドまたはスコープ条件を満たしたコマンドの出力例です：

```text
$ policy-lint classify --policy policy.json "python -m pip install --no-index --no-build-isolation -e .[dev]"
SCOPED_LOCAL command.allow
decision: allow
matched_rule: scoped_local.required_flag_rules.offline_editable_install_with_dev_extras
normalized_command: pip install --no-index --no-build-isolation -e .[dev]
exit code: 0
```

```text
$ policy-lint classify --policy policy.json "git status --short"
AUTO_RUNNABLE command.allow
decision: allow
matched_rule: auto_runnable.command_prefixes.git status --short
normalized_command: git status --short
exit code: 0
```

### CLIリファレンス
```text
Usage:
  policy-lint classify --policy policy.json "<command>" [--json]
  policy-lint check --policy policy.json --commands commands.txt [--json]

Commands:
  classify    1つのコマンド文字列を分類します。
  check       UTF-8 テキストファイルから改行区切りでコマンドを読み込み分類します。

Options:
  --policy <path>     必須。JSON ポリシーファイルのパス。
  --json              結果を JSON スキーマ形式で標準出力に出力します。
  -h, --help          ヘルプを表示します。
```
注意：本ツールは分類のみを行い、いかなる場合もコマンドを実行することはありません。

### 判定コード (Result/Finding Codes)
検出される安定した識別コードは以下の通りです：
- command.allow: 分類が auto_runnable または scoped_local の場合
- command.owner_gated: 分類が owner_gated の場合
- command.reject: 分類が reject の場合
- command.forbidden: 分類が forbidden の場合
- policy.invalid: ポリシーファイルが不足している、読み込めない、JSONパースエラー、またはスキーマが無効な場合
- command.input_error: コマンド引数がない、またはコマンドファイルが読み込めない場合

### 終了コード (Exit Codes)
終了コードの定義は以下の通りです：

| 終了コード | 意味 |
|---:|---|
| 0 | 分類結果が allow (auto_runnable または scoped_local) |
| 1 | 分類結果が owner_gated (人間による確認のために一時停止) |
| 3 | 分類結果が reject または forbidden |
| 2 | コマンドまたはシステムエラー (無効なポリシー、読み込み失敗、不正な引数) |

### JSON 出力例
`--json` を指定した場合、以下の JSON が出力されます：

不許可・オーナー確認時の出力例：
```json
{
  "ok": false,
  "classification": "owner_gated",
  "decision": "pause",
  "code": "command.owner_gated",
  "matched_rule": "owner_gated.normalized_patterns.remote_index_capable_pip_install",
  "normalized_command": "pip install requests"
}
```

許可時の出力例：
```json
{
  "ok": true,
  "classification": "scoped_local",
  "decision": "allow",
  "code": "command.allow",
  "matched_rule": "scoped_local.required_flag_rules.offline_editable_install_with_dev_extras",
  "normalized_command": "pip install --no-index --no-build-isolation -e .[dev]"
}
```

### オフライン・プライバシー動作
policy-lint は完全オフラインで動作します。ポリシーファイルの解析およびコマンド文字列の分類はすべてローカルメモリ内で行われ、外部ネットワークの呼び出し、クライアント接続、テレメトリの送信などは一切行いません。

### 他のツールとの関係
本ツールは、自動化境界スイートの一部として動作します：
- handoff-lint: 開発エージェントへの入力指示書の検査 (Input)
- contract-lint: 実行完了したランの契約と結果の検証 (Execution-Contract)
- policy-lint: コマンド実行前のポリシーに基づく認可分類 (Execution-Authorization)
- claim-lint: 公開用ドキュメントの誇張・機密漏洩検査 (Output)

本ツールは独立した CLI ツールとして完全にスタンドアロンで動作可能です。

contract-lint との違い：
policy-lint は contract-lint の重複ではありません。contract-lint は実行が完了したランの成果物、検証ログ、決定ゲート、およびリスクを対象に検証を行います。一方で policy-lint は、コマンドが実際に実行される前に、単一の提案されたコマンド文字列をポリシーに照らして分類します。前者は事後実行の契約検証であり、後者は事前実行の認可分類です。

実行認可境界としての独立性：
実行認可は独立した境界です。自動化ワークフローにおいて、指示書や結果契約が正常であっても、特定の実行コマンドそのものを許可すべきか、人間による確認を挟むべきか、あるいは拒否すべきかを判断する基準が必要です。policy-lint はその実行許可境界をローカルポリシーデータとして明文化します。

### スコープと制限事項
- 本ツールはコマンド文字列のテキスト分類のみを行います。コマンドを実行、ブロック、隔離（サンドボックス）、または強制執行することはありません。
- 最終的な実行制御および行動に対する責任は、人間または本ツールの出力を解釈する外部システムにあります。
- 文字列の正規化と決定論的なマッチングのみを行い、LLMによるセマンティックな判断や動的なシェル展開はサポートしません。
- ポリシーの品質および網羅性はポリシー作成者の責任となります。

### 開発用コマンド
```bash
python -m pip install -e .[dev]
python -m pytest
```

### ライセンス
MIT License.
