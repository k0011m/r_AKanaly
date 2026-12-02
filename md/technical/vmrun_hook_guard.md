# Codexからのvmrun直接起動の拒否

2026-12-02更新。

`hookrules/hooks/malware_guard.py`は、Codexのコマンド実行要求に含まれるvmrun起動を拒否します。Host Agent内部の正規VM操作は維持します。

- 直接起動、絶対パス、cmd/PowerShell経由、Start-Process、複合コマンド、EncodedCommandを検査します。
- ログ検索や引用された説明文中のvmrunという文字列だけでは拒否しません。
- `PreToolUse`には`permissionDecision=deny`、`PermissionRequest`には`decision.behavior=deny`をJSONで返します。終了コード1だけには依存しません。
- 拒否記録はguard設定ファイルと同じフォルダの`vmrun_denials.jsonl`です。日時・理由・コマンドSHA-256を保存し、コマンド本文や認証情報は保存しません。記録失敗時も拒否を維持します。
- Hookの承認と有効化が必要です。既存の`codex_malware_guard.enabled=false`では本検査も無効です。

これは既知のコマンド表現に対する補助防御です。改名した実行ファイル、変数展開、任意プログラムからの間接起動まで完全に阻止するOS権限制御ではありません。過剰なシェルの入れ子・不正なEncodedCommandは保守的に拒否します。

ビルドは既存の`r_AKanaly.spec`を使用します。本体と付属guardを更新し、次回の解析PJ準備でHook資材を配置します。実行中セッションのHookを自動更新するものではありません。

検証：`python -m unittest discover -s tests -p test_vmrun_guard.py -v`。製品SDKでの実セッションでも、通常コマンドの成功・代替vmrun.exe起動要求のPreToolUse拒否・監査ハッシュ一致を確認しました。代替exeは無害なコマンドプロセッサで、実VMを操作していません。PermissionRequestは単体検証済みですが、実セッションではPreToolUseによる先行拒否のため未発火です。

変更対象：`hookrules/hooks.json`、`hookrules/hooks/malware_guard.py`、`tests/test_vmrun_guard.py`。公式の応答形式は[Codex Hooks](https://learn.chatgpt.com/docs/hooks)を参照してください。
