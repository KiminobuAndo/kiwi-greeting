# アプリの概要(案)

`requirements.md` v0.2 と `CLAUDE.md` から、AIが下書きした。**利用者は未確認**。最初の機能に入る前に確認する。

1. **目的**: HTML / CSS / JavaScript、SQLとRLS、Claude Codeの操作を学ぶ。キウイのイラストを見せ、訪問数とボタン押下数を公開する。
2. **扱うデータ**

   | データ | 区分 | 扱い |
   |---|---|---|
   | イベント(種別、ボタン識別子、画面、日時) | 公開可(集計値のみ) | Supabaseに保存。1件ごとの行は公開しない |
   | 氏名、メール、IPアドレス | 個人データ | 記録しない(FR-02) |
   | anon key | 公開可 | ブラウザに置く前提の鍵 |
   | service_role key、DBのパスワード | 機密 | 作業フォルダにも置かない(NFR-02) |

3. **危険な機能**: 外部送信(FR-02、FR-03)、公開(GitHub Pages)。この2つは手順を簡略化しない。
4. **環境**: WSL2(Ubuntu 24.04)。素のHTML / CSS / JS、Supabase、GitHub Pages。開発用と本番用のDBの分け方は**未決**。
5. **機能一覧**: `learning/progress.md`
