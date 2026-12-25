"""安全用のルール。判定の材料と、停止画面に出す固定の説明文だけを置く。

説明文をAIに書かせないのは、許可を求める側が危険性を小さく伝えるのを防ぐため。
"""
import re

# ---- 機密とみなすファイル名・フォルダ名 ----
SECRET_NAMES = [
    r"\.env(\..+)?", r".+\.(pem|key|p12|pfx)", r"id_(rsa|ed25519|ecdsa|dsa)",
    r"\.netrc", r"\.pgpass", r"\.?credentials(\.json)?", r"\.git-credentials",
    r".*(顧客|名簿|給与|マイナンバー|契約書).*\.(csv|tsv|xlsx?|pdf|docx?|txt|json|md)",
]
SECRET_OK = r"\.env\.(example|sample|template)"  # 値を入れない見本は読んでよい
SECRET_DIRS = {".ssh", ".aws", ".gnupg", "secrets", "private"}

# ---- 秘密鍵そのもの(NFR-02: service_role key をリポジトリに入れない) ----
SECRET_KEY = re.compile(r"sb_secret_[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.(eyJ[A-Za-z0-9_-]+)")

# ---- 書き換えると、ハーネスを外したり、終了後も動く仕掛けを作れたりする場所 ----
HARNESS = re.compile(r"(^|/)\.claude(/(settings[^/]*|hooks(/.*)?)?)?$")
PERSIST = re.compile(r"(^|/)(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.git/(hooks(/.*)?|config))$|^/etc/")
GATE_STATE = "claude-learning-gate"  # 学習ゲートの許可の記録。偽造を防ぐ

# ---- コマンドの分類 ----
READ_ONLY = set("""ls pwd cd echo printf cat head tail wc grep egrep fgrep rg diff cmp file stat
 du df date whoami uname which type sort uniq cut tr true false test [ basename dirname
 realpath readlink sleep jq tree column nl seq""".split())
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "{", "}", "!", "fi", "done"}
WRAPPERS = {"command", "builtin", "exec", "env", "time", "timeout", "nohup", "nice", "stdbuf",
            "xargs", "setsid", "watch"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "eval", "source", "."}
RUNNERS = {"python", "python3", "node", "deno", "bun", "ruby", "perl", "php", "npx", "awk",
           "make", "vitest"}
DB = {"psql", "supabase", "sqlite3", "mysql", "pg_dump", "pg_restore"}

ASK_COMMANDS = {}
for _cat, _names in {
    "delete": "rm rmdir unlink",
    "write": "mv cp mkdir touch tee sed ln install patch truncate chmod chown unzip tar",
    "network": "curl wget ssh scp rsync nc ftp ping gh",
    "deploy": "vercel netlify wrangler",
    "install": "npm pnpm yarn pip pip3 apt apt-get brew nvm",
    "run": " ".join(sorted(RUNNERS | SHELLS)),
    "db": " ".join(sorted(DB)),
    "stop": "kill pkill killall",
}.items():
    for _n in _names.split():
        ASK_COMMANDS[_n] = _cat

DENY_COMMANDS = {
    "privilege": {"sudo", "su", "doas", "pkexec"},
    "persist": {"crontab", "at", "batch", "systemctl", "service"},
    "destroy": {"dd", "shred", "fdisk", "parted", "wipefs", "shutdown", "reboot"},
}

GIT_READ = {"status", "log", "diff", "show", "rev-parse", "ls-files", "blame", "describe",
            "shortlog", "grep", "add", "help", "version", "check-ignore"}
GIT_REWRITE = {"rebase", "filter-branch", "filter-repo", "reflog", "update-ref", "gc", "prune"}

# 独自の停止をしない道具。確認はClaude Code標準の仕組みに任せる
QUIET_TOOLS = set("""Read Write Edit NotebookEdit Glob Grep LS Agent Task Skill ToolSearch
 AskUserQuestion EnterPlanMode ExitPlanMode TodoWrite TaskCreate TaskUpdate TaskList TaskGet
 TaskOutput TaskStop ReportFindings ListAgents SendMessage EndConversation BashOutput""".split())
MCP_DENY = re.compile(r"delete|remove|drop|destroy|pay|purchase|order|transfer|charge", re.I)

# ---- 禁止の説明: (理由, 代替案) ----
DENY = {
    "secret": ("機密(鍵・パスワード・個人データ)に触れる操作です。読んだ内容は外部のAPIへ送られます。",
               "値を入れない .env.example を使う。中身の確認が必要なら、利用者が自分で開く。"),
    "secret_key": ("秘密鍵とみられる文字列(service_role key など)が含まれています(NFR-02)。",
                   "ブラウザで使うのは公開用の anon key だけにする。秘密鍵が外に出たなら、Supabaseの管理画面で無効化する。"),
    "harness": ("ハーネス自体(.claude の設定・フック・許可の記録)を変更する操作です。",
                "変更案を文章で示し、利用者が自分で編集する。"),
    "persist": ("終了後も動き続ける仕掛け、または端末の設定を変える操作です。",
                "必要な理由と手順を説明し、利用者が自分で行う。"),
    "recursive": ("フォルダごと、またはまとめて削除する操作です。ごみ箱に入らず、元に戻せません。",
                  "対象のファイルを1つずつ示して削除する。フォルダごと消す必要があれば、利用者が行う。"),
    "privilege": ("管理者権限を得る、または権限を広げる操作です。", "コマンドと理由を示し、利用者が自分の端末で行う。"),
    "destroy": ("ディスクや端末全体に影響し、元に戻せない操作です。", "目的を説明し、別の方法を相談する。"),
    "git_rewrite": ("gitの履歴を書き換える、または未保存の変更を捨てる操作です。元に戻せないことがあります。",
                    "打ち消しのコミット(git revert)や、新しいコミットで直す。"),
    "pipe_exec": ("入手したプログラムを、中身を確認せずに実行する操作です。",
                  "いったんファイルに保存し、中身を確認してから実行する。"),
    "db_destroy": ("データベースの表やデータをまとめて消す操作です。", "対象と件数をSELECTで確認し、利用者がSupabaseの管理画面で行う。"),
    "mcp": ("外部サービスで削除や支払いなどを行う操作です。", "利用者が、そのサービスの画面で行う。"),
}

# ---- 許可制の説明: (見出し, 簡単に, 専門的に, 危険性, 元に戻せるか, 許可前の自問) ----
ASK = {
    "delete": ("ファイルの削除", "ファイルを消します。", "ファイルシステムからの削除(unlink)。",
               "ごみ箱に入りません。対象を間違えると、作業内容を失います。", "gitにコミット済みなら戻せます。未保存なら戻せません。",
               "消すファイルの名前と、不要な理由を言えますか。"),
    "write": ("ファイルの作成・書換え", "コマンドでファイルを作る、動かす、または書き換えます。", "シェル経由のファイル書込み(write)。",
              "上書きで元の内容が消えることがあります。「実装OK」の前なら、実装の許可の迂回かもしれません。", "gitにコミット済みなら戻せます。",
              "「実装OK」を入力しましたか。していなければ No を選びます。"),
    "network": ("外部との通信", "インターネット上の相手と、データをやり取りします。", "HTTP/SSHなどによる外部通信。",
                "手元の情報が外へ出ることがあります。受け取った文章に偽の命令が混ざることもあります。", "送ったデータは取り消せません。",
                "相手は誰で、何を送るか言えますか。"),
    "push": ("GitHubへの送信", "手元のコミットをGitHubに送ります。", "リモートリポジトリへのpush。",
             "公開リポジトリなら、誰でも見られます。鍵が混ざっていると漏えいします。", "一度公開した内容は、消しても複製が残ることがあります。",
             "git diff で、送る内容を自分の目で見ましたか。"),
    "commit": ("gitの記録の変更", "変更を履歴に記録する、または作業の状態を切り替えます。", "commit、branch、checkout などのリポジトリ操作。",
               "不要なファイルや機密を記録することがあります。切替えで未保存の変更が消えることもあります。", "コミットは打ち消せます。未保存の変更は戻せません。",
               "何が記録される、または変わるか言えますか。"),
    "deploy": ("公開(デプロイ)", "サイトを、誰でも見られる場所に置きます。", "本番環境への配備(deploy)。",
               "未完成の内容や機密が公開されることがあります。", "取り下げられますが、見られた事実は消せません。", "公開する内容を確認しましたか。"),
    "install": ("部品の導入・npmの実行", "他の人が作ったプログラムを取り込む、または登録済みの処理を動かします。",
                "パッケージの導入、またはnpm scriptsの実行。", "導入時に、部品に仕込まれたプログラムが動くことがあります(サプライチェーン攻撃)。",
                "削除はできますが、動いた処理は取り消せません。", "名前の綴りは正しいですか。何のための部品か言えますか。"),
    "run": ("プログラムの実行", "プログラムを動かします。", "スクリプトまたはインタプリタの実行。",
            "この検問は、プログラムの中身の動き(削除、送信など)までは見えません。", "中身によります。", "そのプログラムが何を読み、何を書くか言えますか。"),
    "db": ("データベースの操作", "データベースに接続し、データを見る、または変えます。", "DBクライアントによるSQL等の実行。",
           "接続先が本番だと、公開中のデータが変わります。", "変更は、控えがなければ戻せません。", "接続先と、対象の件数を言えますか。"),
    "stop": ("プログラムの停止", "動いているプログラムを止めます。", "プロセスへのシグナル送信。", "別のプログラムを止めると、未保存の内容を失います。",
             "再起動はできますが、未保存の内容は戻せません。", "止める対象は、自分が起動したものですか。"),
    "env": ("環境変数の表示・変更", "端末に登録された設定値を見る、または変えて実行します。", "環境変数(environment variables)の参照・設定。",
            "鍵が登録されていると、表示されてAIに読まれます。", "読まれた内容は取り消せません。", "鍵が登録されていないと言えますか。"),
    "mcp": ("外部サービスの利用", "つないだ外部サービスを、AIが操作します。", "MCPサーバーのツール呼出し。",
            "サンドボックスの対象外です。サービス上のデータが変わることがあります。", "サービスによります。", "どのサービスで、何が変わるか言えますか。"),
    "search": ("広い範囲の検索", "フォルダの中を、まとめて読みます。", "再帰的なファイル走査。", "機密のファイルも一緒に読むことがあります。",
               "読まれた内容は取り消せません。", "検索する範囲に、機密はありませんか。"),
    "unknown": ("登録されていない操作", "このハーネスが知らない操作です。危険性を判定できません。", "ルール未登録のコマンド、または解析できない構文。",
                "何が起きるか分からないまま許可すると、事故につながります。", "判定できません。", "何をするコマンドか、自分の言葉で言えますか。"),
}
