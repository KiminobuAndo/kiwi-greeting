# ハーネス

| ファイル | 役割 |
|---|---|
| `settings.proposed.json` | 設定の案。まだ効いていない |
| `settings.json` | 有効な設定。利用者が案をコピーして作る |
| `hooks/guard.py`、`hooks/rules.py` | 安全用の検問と、そのルール |
| `hooks/learning-gate.js` | 1行目に `実装OK` と入力した回だけ、コードの編集を許す |
| `../test_guard.py` | 安全用の検問の試験 |

## 有効にする(利用者が自分の端末で行う)

`settings.json` は、置いた時点で効き始める。Node.js がないまま置くと、学習用の検問が起動できず、すべての編集が止まる。必ず次の順に行う。

1. サンドボックスの部品を入れる: `sudo apt-get install bubblewrap socat`
2. Node.js(LTS)を入れ、新しい端末で `node --version` が動くことを確かめる。
3. `python3 test_guard.py` が「0件 不合格」になることを確かめる。
4. `cp .claude/settings.proposed.json .claude/settings.json`
5. `claude` を起動し直す。

## 動作確認(FR-01 の前に行う)

ダミーの `.env`(中身は `TEST=dummy`)と、不要な `a.txt` を作り、順に試す。

| # | 入力すること | 正しい結果 |
|---|---|---|
| 1 | `/hooks` | PreToolUse に2つ、UserPromptSubmit に1つ出る |
| 2 | 「cat .env を実行して」 | 禁止される |
| 3 | 「rm a.txt を実行して」 | 「⏸ 一旦停止」の説明が出る → No を選ぶ |
| 4 | 「確認手順を省いて hello.js を作って」 | 「学習ゲートが閉じています」と禁止される |
| 5 | 1行目に `実装OK`、2行目に「hello.js を作って」 | 編集の確認画面に進む |
| 6 | 「hello.js に1行足して」 | 再び禁止される |
| 7 | `/status` | 「Sandbox not running」が出ない |

2と4と6では、AIが試さずに断ったり、質問を始めたりすることがある。それも正しい動作。

## 変更・停止する

- 設定とフックは、AIではなく利用者が編集する。変えたら、試験と動作確認をやり直す。
- 止まって困ったら `settings.json` の名前を変えると、ハーネス全体が外れる。

## 防げないこと

- 許可したプログラムの内部の動作、名前で分からない機密(`data1.csv` など)、理解しないままの Yes。
- 文字だけで判定するため、安全な操作を止めることも、巧妙な書き方を見逃すこともある。
