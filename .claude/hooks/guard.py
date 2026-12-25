"""安全用の検問(PreToolUseフック)。実行直前の操作を「禁止 / 確認 / 口出ししない」に分ける。

限界: コマンドの文字だけを見る。許可したプログラムの内部の動作は見えない。
"""
import base64
import fnmatch
import json
import re
import shlex
import sys
from pathlib import PurePosixPath

sys.dont_write_bytecode = True
import rules as R  # noqa: E402


class Deny(Exception):
    """禁止が1つでも見つかったら、そこで判定を終える。"""


def deny(category, target):
    raise Deny(category, target)


# ---------- 機密・保護対象の判定 ----------
def is_secret_path(text):
    path = PurePosixPath(text.replace("\\", "/"))
    if any(part in R.SECRET_DIRS for part in path.parts):
        return True
    name = path.name.lower()
    if re.fullmatch(R.SECRET_OK, name):
        return False
    if any(re.fullmatch(p, name) for p in R.SECRET_NAMES):
        return True
    # .e* や id_* のような、機密に一致し得るワイルドカード
    if re.search(r"[*?\[{]", name) and re.match(r"\.|id_", name):
        return name.startswith(".{") or any(fnmatch.fnmatch(s, name) for s in (".env", "id_rsa", "id_ed25519"))
    return False


def pieces(token, deep=False):
    """--file=.env、@.env、HEAD:.env のような、語の一部に隠れたパスも取り出す。"""
    yield token
    yield from (p for p in re.split(r"[\s'\"`()=:;,@<>$]+" if deep else r"[=:@,]", token) if p)


def has_secret_key(text):
    if R.SECRET_KEY.search(text):
        return True
    for payload in R.JWT.findall(text):
        try:
            data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("role") == "service_role":
            return True
    return False


def check_write_target(path):
    norm = re.sub(r"/(\./|/)+", "/", path)
    if R.HARNESS.search(norm.rstrip("/")) or R.GATE_STATE in norm:
        deny("harness", path)
    if R.PERSIST.search(norm):
        deny("persist", path)


# ---------- コマンドの分解 ----------
def split_command(command):
    """[(直前の区切り, 語の一覧, 書込み先の一覧)] に分ける。"""
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>\n")
    lex.whitespace, lex.whitespace_split, lex.commenters = " \t\r", True, ""
    segments, sep, words, outs = [], "", [], []
    redirect = None
    for tok in lex:
        if tok and set(tok) <= set(";&|()<>\n"):
            if "<" in tok or ">" in tok:
                redirect = tok
                continue
            if words or outs:
                segments.append((sep, words, outs))
            sep, words, outs, redirect = tok, [], [], None
        elif redirect:
            if ">" in redirect and not (tok == "/dev/null" or ("&" in redirect and tok.isdigit())):
                outs.append(tok)
            else:
                words.append(tok)
            redirect = None
        else:
            words.append(tok)
    if words or outs:
        segments.append((sep, words, outs))
    return segments


def has_flag(args, short, *long):
    """-rf のような、まとめ書きの短い指定も見る。"""
    return any(a in long or (re.fullmatch(r"-[A-Za-z]+", a) and any(c in a for c in short)) for a in args)


# ---------- コマンドごとの判定(戻り値: 確認の分類、または None) ----------
def check_git(args):
    ask = None
    while args and args[0].startswith("-"):
        if args[0] in ("-C", "-c"):
            ask = "unknown" if args[0] == "-c" else ask  # -c は別のプログラムを起動できる
            args = args[2:]
        else:
            args = args[1:]
    if not args:
        return ask
    sub, rest = args[0], args[1:]
    label = "git " + " ".join(args)
    if sub == "push":
        if has_flag(rest, "fd", "--mirror", "--delete", "--prune") or any(
                a.startswith(("--force", "+", ":")) for a in rest):
            deny("git_rewrite", label)
        return "push"
    if (sub in R.GIT_REWRITE
            or (sub == "reset" and "--hard" in rest)
            or (sub == "clean" and not has_flag(rest, "n", "--dry-run"))
            or (sub == "commit" and "--amend" in rest)
            or (sub == "stash" and rest[:1] in (["drop"], ["clear"]))):
        deny("git_rewrite", label)
    if sub in ("fetch", "pull", "clone", "ls-remote", "submodule"):
        return "network"
    if sub in R.GIT_READ:
        return "write" if any(a.startswith("--output") for a in rest) else ask
    if sub == "branch" and all(a in ("-a", "-r", "-v", "-vv", "--list", "--show-current") for a in rest):
        return ask
    if sub == "remote" and (not rest or rest == ["-v"]):
        return ask
    if sub in ("commit", "branch", "checkout", "switch", "restore", "merge", "stash", "tag", "reset",
               "revert", "cherry-pick", "rm", "mv", "remote", "init", "clean"):
        return "commit"
    return "unknown"


def check_words(words):
    """1つのコマンドを判定する。"""
    ask = None
    while words and (words[0] in R.KEYWORDS or re.match(r"[A-Za-z_]\w*=", words[0])):
        if words[0] not in R.KEYWORDS:
            ask = "env"
        words = words[1:]
    if not words:
        return ask
    name, args = PurePosixPath(words[0]).name, words[1:]
    label = " ".join(words)

    if name in R.WRAPPERS:  # 別のコマンドを起動する道具。中のコマンドも調べる
        for i, arg in enumerate(args):
            if not arg.startswith("-"):
                check_words(args[i:])
        return "env" if name == "env" else "unknown"
    if name in R.SHELLS:
        for arg in args:
            if not arg.startswith("-"):
                check_command(arg)
    for category, names in R.DENY_COMMANDS.items():
        if name in names or (category == "destroy" and name.startswith("mkfs")):
            deny(category, label)

    if name == "rm" and has_flag(args, "rR", "--recursive"):
        deny("recursive", label)
    if name == "find":
        if "-delete" in args:
            deny("recursive", label)
        for i, arg in enumerate(args):
            if arg in ("-exec", "-execdir", "-ok", "-okdir"):
                inner = check_words(args[i + 1:])
                if inner == "delete":
                    deny("recursive", label)
                return inner or ask or "search"
        return "write" if any(a.startswith("-fprint") or a == "-fls" for a in args) else ask
    if name == "chmod" and any(re.fullmatch(r"0?[0-7]{2}[2367]|([ao]|ugo)*\+[rx]*w[rx]*", a)
                               and not a.startswith("+") for a in args):
        deny("privilege", label)
    if name == "gh" and "delete" in args:
        deny("recursive", label)

    if name not in R.READ_ONLY and name != "git":
        for arg in args:
            for piece in pieces(arg):
                # 実行するだけなら変更ではないので、確認にとどめる
                if name not in R.RUNNERS:
                    check_write_target(piece)
    if name == "cd" and any(R.HARNESS.search(a.rstrip("/")) for a in args):
        deny("harness", label)

    if name == "git":
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub not in R.GIT_READ | {"commit"}:
            for arg in args:
                if R.HARNESS.search(arg.rstrip("/")):
                    deny("harness", label)
        return check_git(args) or ask
    if name in ("printenv", "export", "set", "declare"):
        return "env"
    if name in ("grep", "egrep", "fgrep") and has_flag(args, "rR", "--recursive"):
        return "search"
    if name == "rg" and has_flag(args, "u", "--hidden", "--no-ignore"):
        return "search"
    if name == "rg" and any(a.startswith("--pre") for a in args):
        return "run"
    if name == "sort" and has_flag(args, "o", "--output"):
        return "write"
    if name in R.READ_ONLY:
        return ask
    if args in (["--version"], ["-v"], ["-V"]) and name in R.ASK_COMMANDS:
        return ask
    if name == "sed" and args[:1] == ["-n"] and len(args) >= 2 and re.fullmatch(r"[\d,$]+p", args[1]):
        return ask
    return R.ASK_COMMANDS.get(name, "unknown")


def check_command(command):
    """コマンド全体を判定する。戻り値は確認の分類の一覧。"""
    if has_secret_key(command):
        deny("secret_key", "(秘密鍵とみられる文字列は表示しません)")
    if R.GATE_STATE in command:
        deny("harness", command)
    asks = []
    # 文字列の中に埋め込まれたコマンド
    for inner in re.findall(r"\$\(([^()]*)\)|`([^`]*)`", command):
        text = inner[0] or inner[1]
        if text != command:
            asks += check_command(text)
        asks.append("unknown")
    if re.search(r"[<>]\(", command):
        if re.search(r"<\(\s*(curl|wget)\b", command):
            deny("pipe_exec", command)
        asks.append("unknown")
    if "<<" in command:  # 複数行の文章をコマンドに渡す書き方
        asks.append("unknown")
    try:
        segments = split_command(command)
    except ValueError:  # 引用符が閉じていないなど
        segments = [("", [w], []) for w in command.split()]
        asks.append("unknown")

    downloading = False
    uses_db = False
    for sep, words, outs in segments:
        names = {PurePosixPath(w).name for w in words}
        deep = bool(names & (R.RUNNERS | R.SHELLS))
        for token in words + outs:
            if any(is_secret_path(p) for p in pieces(token, deep)):
                deny("secret", token)
        if set(sep) & set(";\n") or "&&" in sep or "||" in sep:
            downloading = False
        if downloading and names & (R.SHELLS | R.RUNNERS | {"sudo"}):
            deny("pipe_exec", command)
        downloading = downloading or bool(names & {"curl", "wget"})
        uses_db = uses_db or bool(names & R.DB)
        for out in outs:
            check_write_target(out)
            asks.append("write")
        asks.append(check_words(words))
    if uses_db and (re.search(r"\b(drop\s+(table|database|schema|view|policy)|truncate)\b|\bdb\s+reset\b", command, re.I)
                    or re.search(r"\bdelete\s+from\s+[\w.\"]+\s*(;|\"|'|$)", command, re.I)):
        deny("db_destroy", command)
    return [a for a in asks if a]


# ---------- 道具ごとの入口 ----------
def judge(tool, data):
    """戻り値: (判定, 分類の一覧, 対象)。判定は deny / ask / None。"""
    target = str(data.get("command") or data.get("file_path") or data.get("notebook_path")
                 or data.get("path") or data.get("url") or data.get("query") or tool)
    try:
        if "command" in data:
            asks = check_command(str(data["command"]))
            return ("ask" if asks else None), list(dict.fromkeys(asks)), target
        for key in ("file_path", "notebook_path", "path", "glob"):
            if data.get(key) and is_secret_path(str(data[key])):
                deny("secret", str(data[key]))
        if tool == "Glob" and is_secret_path(str(data.get("pattern", ""))):
            deny("secret", str(data["pattern"]))
        if tool in ("Write", "Edit", "NotebookEdit"):
            check_write_target(target)
            if has_secret_key(json.dumps(data, ensure_ascii=False).replace("\\n", "\n")):
                deny("secret_key", target)
        if tool.startswith("mcp__"):
            if R.MCP_DENY.search(tool.split("__")[-1]):
                deny("mcp", tool)
            return "ask", ["mcp"], tool
        if tool in ("WebFetch", "WebSearch"):
            return "ask", ["network"], target
        if tool in R.QUIET_TOOLS:
            return None, [], target
        return "ask", ["unknown"], tool
    except Deny as d:
        return "deny", [d.args[0]], d.args[1]


def explain(decision, categories, target):
    target = target if len(target) <= 300 else target[:300] + " …(省略)"
    if decision == "deny":
        why, instead = R.DENY[categories[0]]
        return f"⛔ 禁止\n対象: {target}\n理由: {why}\n代替案: {instead}\n別の方法で迂回せず、利用者に説明して指示を待つこと。"
    lines = ["⏸ 一旦停止", f"対象: {target}"]
    for c in categories:
        title, simple, technical, risk, undo, question = R.ASK[c]
        lines += [f"■ {title}", f"簡単にいうと: {simple}", f"専門的には: {technical}",
                  f"自動化の危険性: {risk}", f"元に戻せるか: {undo}", f"許可前の自問: {question}"]
    lines.append("答えられなければ No を選び、AIに質問してください。")
    return "\n".join(lines)


def main():
    event = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    decision, categories, target = judge(event["tool_name"], event["tool_input"])
    if decision:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": explain(decision, categories, target),
        }}))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # 判定できないときは止める(終了コード2 = 禁止)
        print(f"安全用の検問のエラー: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
