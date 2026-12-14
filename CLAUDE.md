# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## プロジェクト概要

HTML・CSS・JavaScript 学習用の静的サイト「キウイ画像Webサイト（つぐもも）」。キウイのイラストを表示し、訪問数とボタン押下数を集計して訪問者に公開する。

- 仕様の正は `requirements.md`（要件定義書、現在 v0.2 ドラフト）。実装・変更の前に該当する要件 ID（FR / NFR / OI / R）を確認すること。
- 要件と食い違う変更が必要な場合は、先に `requirements.md` の改訂（版数・最終更新日・改訂履歴の更新）を提案する。
- 現時点で実装コードはなく、ビルドツール・パッケージマネージャ・テストフレームワークも未導入。素の HTML / CSS / JavaScript で構成する。

## 開発の方向性

### 目的
このプロジェクトは学習用であり、完成品の品質よりも「自分で理解して作ること」を優先する。学ぶ対象は次の 3 つ。
1. HTML / CSS / JavaScript（バンドラやフレームワークを使わず、ES Modules で書く）
2. SQL と RLS（Supabase のテーブル・VIEW・ポリシーを自分で書く）
3. Claude Code の操作（プランモードから承認、実装、テスト、レビュー、PR までの流れ）

### 導入するもの・しないもの（決定事項）
| 対象 | 判断 | 理由 |
|---|---|---|
| Docker | 導入しない | 配信するのは静的ファイルだけ。Supabase は手元で動かさず、無料のクラウドプロジェクトを直接使う |
| Terraform | 導入しない | 管理するリソースは Pages と Supabase の 2 つだけ。ただし DB の定義（テーブル・RLS・VIEW）は SQL ファイルでリポジトリに残す |
| MCP | 導入しない | Claude に DB の管理権限を渡さない。SQL を自分で学ぶという目的に合わない |
| Claude Code ハーネス（`.claude/`） | 導入予定 | 許可リスト、service_role key 等の書き込みを止める hook、編集後にテストを走らせる hook |
| Vitest（＋jsdom） | 導入予定 | 訪問の判定、集計値の整形、接続できないときの挙動（NFR-05）をテストする。見た目はブラウザで目視確認する |
| GitHub Actions で `npm test` | 任意・後回し | PR ごとにテストを走らせる |

これらを後から勝手に追加・削除しない。変える場合はユーザーに確認する。

### コードの分け方
- ブラウザ用のコードは、**DOM・Supabase に依存しない純粋なロジック**と、**DOM・ネットワークに触る薄い部分**に分ける。
- Supabase クライアントと `sessionStorage` は引数で渡し、テストでは偽物（モック）に差し替える。
- `js/foo.js` のテストは `tests/foo.test.js` に置く。
- `package.json` と `node_modules` は開発専用で、GitHub Pages の配信には関係しない。

### 進め方
- FR-01〜05 を 1 つずつ実装する。FR ごとに「プランモードで計画 → ユーザーが承認 → 実装 → テスト → レビュー（`/code-review`・`/security-review`）→ PR」の順で進める。
- 学習用なので、変更のたびに「何を・なぜそうしたか」を短く説明する。
- Node.js はユーザーが自分で導入する（現在の環境には未導入）。

## アーキテクチャ（確定事項）

```
[ブラウザ] ──HTTPS──▶ GitHub Pages（HTML / CSS / JS / 画像を配信）
     └─────────────▶ Supabase（イベント INSERT ／ 集計値 SELECT）
```

- **ホスティング**: GitHub Pages。サーバーサイド処理は実行できないため、永続化はすべて Supabase で行う（C-01, C-02）。
- **画面構成（MPA、FR-01）**:
  | ファイル | 画面 | 画像 | 内容 |
  |---|---|---|---|
  | `index.html` | SCR-01 トップ | `IMG_1820.png`（文字なし） | キウイ画像と計測対象ボタン。ボタンは `<a href="thanks.html">` で遷移 |
  | `thanks.html` | SCR-02 謝辞 | `IMG_1819.png`（「つぐもも」文字あり） | 謝辞文言、集計結果、SNS リンク |

  画像ファイル名は `kiwi-plain.png` / `kiwi-logo.png` のような内容を表す名前への変更が推奨されている。
- **アイコン**: Simple Icons の SVG（X、GitHub、Qiita、Zenn）。各ブランドの規約に従う（FR-05）。

## 計測・集計の仕様（FR-02, FR-03, 6章）

`events` テーブル（論理モデル案）:

| カラム | 型 | 制約 |
|---|---|---|
| id | bigint | PK、自動採番 |
| event_type | text | NOT NULL、CHECK で `page_view` / `visit` / `button_click` のみ |
| target | text | NULL 可。ボタン識別子（例 `btn-kawaii`） |
| page | text | NOT NULL。`SCR-01` / `SCR-02` |
| created_at | timestamptz | NOT NULL、既定値 `now()` |

- `page_view`: 各ページ読み込み時に記録。
- `visit`: ページ読み込み時、`sessionStorage` に訪問済みフラグがなければ記録してフラグを立てる。UU は計測しない（別タブ・別ブラウザ・後日は別訪問になる）。
- `button_click`: SCR-01 の計測対象ボタン押下時に記録。遷移と同時に起こるため、送信が遷移で中断されないよう注意する。
- 集計は VIEW または集計関数で行い、クライアントには集計値のみ公開する。全訪問者の累計をボタン別に SCR-02 に表示する。

## 実装時に守るべき制約

- **鍵の扱い**: anon（公開）key はクライアントに置いてよいが、service_role key はコード・リポジトリに絶対に含めない（C-03, NFR-02）。
- **RLS**: 有効化し、匿名ロールには INSERT と集計値の SELECT のみ許可。UPDATE / DELETE は禁止（NFR-01）。
- **グレースフルデグラデーション**: Supabase に接続できない場合（無料プランの一時停止 R-01 を含む）でも、画面表示と遷移は継続させる。計測・集計の失敗で UI を壊さない（NFR-05）。
- **プライバシー**: 氏名・メール・IP アドレス等は記録しない。計測内容と外部送信先をサイト上に明示する（FR-02, NFR-04）。
- **表記**: 画面上は「訪問者数」ではなく「訪問数」と書く（R-02）。集計値は水増しを防げないため参考値として扱う（NFR-03, R-03）。
- **外部リンク**: `target="_blank" rel="noopener noreferrer"`、アイコンのみのリンクには `aria-label`（FR-05）。
- **アクセシビリティ**: 画像に `alt`、アニメーションは `prefers-reduced-motion` に対応（NFR-06）。
- **互換性**: Chrome / Edge / Firefox / Safari の最新版で動作させる（NFR-07）。

## 未決事項（勝手に決めずユーザーに確認する）

- OI-04: 謝辞文言の表記。推奨は `Thank you for coming!`（原案は `Thank you for coming !`）。
- OI-05: 計測対象ボタンの数・名称・文言・計測目的。
- OI-06: 集計値の表示形式（累計のみ／期間別）と更新タイミング。
- OI-07: Supabase 無料プランで一時停止したときの運用方針。
