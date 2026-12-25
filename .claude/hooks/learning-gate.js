// 学習ゲート: 利用者が「実装OK」と入力した回だけ、コードの編集を許可する。
const fs = require("fs");
const os = require("os");
const path = require("path");

const STATE_DIR = path.join(os.tmpdir(), "claude-learning-gate");

function isInside(root, target) {
  const rel = path.relative(root, target);
  return rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel);
}

function main() {
  const input = JSON.parse(fs.readFileSync(0, "utf8"));
  const session = String(input.session_id).replace(/[^\w-]/g, "_");
  const flag = path.join(STATE_DIR, session);

  // 1. 利用者の入力時: 1行目が「実装OK」なら開き、それ以外なら閉じる。
  if (input.hook_event_name === "UserPromptSubmit") {
    const firstLine = String(input.prompt || "").normalize("NFKC").trim().split(/\r?\n/)[0].trim();
    if (/^実装ok$/i.test(firstLine)) {
      fs.mkdirSync(STATE_DIR, { recursive: true });
      fs.writeFileSync(flag, "approved");
      console.log("学習ゲート: 開。直前に確認した1機能だけを実装すること。");
    } else {
      fs.rmSync(flag, { force: true });
      console.log("学習ゲート: 閉。コードを変更する場合は、先にCLAUDE.mdの確認手順を行うこと。");
    }
    return;
  }

  // 2. ファイル編集の直前: 許可がなければ拒否する。
  if (input.permission_mode === "plan") return; // プランモードの計画書は対象外
  const cwd = input.cwd || process.cwd();
  const root = process.env.CLAUDE_PROJECT_DIR || cwd;
  const file = input.tool_input.file_path || input.tool_input.notebook_path;
  const target = path.resolve(cwd, file);

  const isState = isInside(STATE_DIR, target);
  const isProject = isInside(root, target) || isInside(cwd, target);
  if (!isState && !isProject) return; // プロジェクト外は通常の権限確認に任せる

  const isNote = isInside(path.join(root, "learning"), target) && target.endsWith(".md");
  if (isNote) return; // 復習ファイルと進捗表は常に書ける
  if (!isState && fs.existsSync(flag)) return;

  console.log(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason:
        "学習ゲートが閉じています。CLAUDE.mdの手順でA〜Eを確認し、利用者に「実装OK」の入力を依頼して止まってください。Bashなどで回避しないこと。",
    },
  }));
}

try {
  main();
} catch (e) {
  console.error("学習ゲートのエラー: " + e.message);
  process.exit(2); // 判定できないときは止める
}
