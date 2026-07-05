#!/usr/bin/env python3
"""Agent Permission Firewall — a PreToolUse gate for Claude Code.

Reads the hook JSON from stdin, matches it against policy.json, and prints an
allow/ask/deny decision. First matching rule wins; no match -> `default`.
Every decision is appended to firewall.log (jsonl) as an audit trail.

Pure stdlib. Unparseable input / missing policy / broken regex -> fail-open,
by design: the firewall must never lock you out of your own session.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY = os.path.join(HERE, "policy.json")
LOG = os.path.join(HERE, "firewall.log")


def haystack(tool_name, tool_input):
    """The string the regexes scan: command + paths + full JSON dump."""
    parts = [tool_name]
    if isinstance(tool_input, dict):
        for k in ("command", "file_path", "path", "url", "content"):
            v = tool_input.get(k)
            if isinstance(v, str):
                parts.append(v)
    parts.append(json.dumps(tool_input, ensure_ascii=False))
    return "\n".join(parts)


def decide(tool_name, tool_input, policy):
    hs = haystack(tool_name, tool_input)
    for rule in policy.get("rules", []):
        if "tool" in rule and rule["tool"] != "*" and rule["tool"] != tool_name:
            continue
        try:
            if re.search(rule["match"], hs, re.IGNORECASE):
                return rule.get("decision", "ask"), rule.get("name", "?"), rule.get("reason", "")
        except re.error:
            continue  # broken regex rule -> skip it, never crash the firewall
    return policy.get("default", "allow"), "default", policy.get("default_reason", "")


def log(entry):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main():
    raw = sys.stdin.read()
    try:
        event = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return  # can't parse input -> fail-open (stay silent)

    tool_name = event.get("tool_name", "")
    tool_input = event.get("tool_input", {})

    try:
        with open(POLICY, encoding="utf-8") as f:
            policy = json.load(f)
    except (OSError, ValueError):
        return  # no policy -> fail-open

    decision, rule_name, reason = decide(tool_name, tool_input, policy)
    msg = f"[firewall:{rule_name}] {reason}".strip()

    log({"tool": tool_name, "decision": decision, "rule": rule_name,
         "input": tool_input})

    if decision == "allow":
        return  # silence = let Claude Code's own permission system decide

    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,   # "deny" or "ask"
            "permissionDecisionReason": msg,
        }
    }))


if __name__ == "__main__":
    main()
