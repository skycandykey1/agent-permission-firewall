# Agent Permission Firewall

**A policy firewall for Claude Code tool calls.** One Python file + one JSON policy, pure stdlib. It hooks `PreToolUse`, inspects every tool call *before it runs*, and answers **allow / ask / deny** — with a full audit log.

Claude Code's built-in permissions decide *which tools* may run. This firewall decides *which specific actions* may run — by regex-matching the actual command, file path, and payload. Fun fact: while open-sourcing this repo, the firewall (running on the author's machine) blocked the AI agent's own attempt to write a file containing dangerous command patterns. It works.

## How it works

1. Claude Code is about to run a tool → it pipes the hook JSON into `firewall.py` via stdin.
2. `firewall.py` matches it against `policy.json` — **first matching rule wins**.
3. It answers:
   - `allow` → stay silent, defer to Claude Code's own permission system
   - `ask` → Claude Code prompts you, with the rule's reason
   - `deny` → hard block, the tool call never executes
4. Every decision is appended to `firewall.log` (JSONL) as an audit trail.

**Fail-open by design:** unparseable input, a missing policy, or a broken regex never blocks your session. The firewall adds a safety layer; it can't lock you out.

## Default rules (edit `policy.json`)

| Rule | Decision | Catches |
|------|----------|---------|
| `recursive-delete` | deny | recursive deletes of home/root/wildcards, disk formats — on any shell |
| `pipe-to-shell` | deny | downloading a script and piping it straight into a shell |
| `live-trading-order` | deny | placing real trading orders via exchange APIs (keep agents signal-only) |
| `git-history-rewrite` | ask | force-push, hard reset, force clean |
| `secrets-access` | ask | touching SSH keys, dot-env files, API keys, credential files |

Adding a rule = adding one object: `{"name", "tool", "match" (regex), "decision", "reason"}`. `"tool": "*"` matches every tool. The regex scans the command, file path, URL, content, and the full JSON of the tool input.

## Install

1. Clone this repo (or just grab `firewall.py` + `policy.json`).
2. Add to your project's `.claude/settings.json` (or `settings.local.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "python path/to/firewall.py" }
        ]
      }
    ]
  }
}
```

3. Restart your Claude Code session to load the hook.

## Test

```bash
python test_firewall.py   # OK - all firewall rules behave as expected
```

## Design notes

- **First match wins** — put your most specific rules first.
- **`ask` beats `deny` for anything you sometimes legitimately do** (force-push, reading key files). Reserve `deny` for things an agent should never do unattended.
- The audit log (`firewall.log`) records allowed calls too — useful for reviewing what an agent actually did during a long session.

## License

MIT
