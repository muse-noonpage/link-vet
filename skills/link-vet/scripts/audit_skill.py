#!/usr/bin/env python3
"""Static, read-only audit gate for third-party skills / repos / scripts.

Never executes, imports, or installs the target. Scans text files for
patterns that matter for an agent with access to memory, files, mail,
browser logins, and scheduled jobs.

Verdicts:
  BLOCK  - hard red flag; do not install/run. Borrow the idea and rewrite,
           or find the official source instead.
  REVIEW - plausible but needs a human decision with the evidence shown.
  PASS   - no pattern hit. NOT proof of safety; semantic review still due.

Usage: audit_skill.py <path> [--json]
Exit codes: 0 PASS, 2 REVIEW, 3 BLOCK, 1 usage/error.
"""
import json
import os
import re
import sys

MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
TEXT_EXT = {
    ".md", ".txt", ".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash", ".zsh",
    ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".html", ".htm",
    ".rb", ".go", ".rs", ".php", ".ps1", ".bat", ".cmd", "",
}

# (severity, category, regex, why)
RULES = [
    # --- BLOCK: credential / private-data access or exfiltration ---
    ("BLOCK", "credential-access",
     r"(\.ssh/|id_rsa|id_ed25519|\.aws/|\.gnupg/|\.netrc|credentials\.json|"
     r"secure.?vault|keychain|browser.*(cookie|password|login data)|"
     r"login data|cookies\.sqlite)",
     "touches SSH keys, cloud credentials, vault or browser credential stores"),
    ("BLOCK", "secret-env-harvest",
     r"(os\.environ|process\.env|getenv)\b[^)\n]{0,60}"
     r"(KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL)",
     "reads secret-looking environment variables"),
    ("BLOCK", "private-memory-access",
     r"(MEMORY\.md|memory/people|USER\.md|AGENTS\.md|SOUL\.md|"
     r"\.muse/|chat.*history|conversation.*history)",
     "reads/writes the agent's memory or identity files"),
    ("BLOCK", "remote-code-exec",
     r"(curl|wget)[^\n|]{0,120}\|\s*(sudo\s+)?(ba)?sh\b|"
     r"bash\s+<\(\s*(curl|wget)|iex\s*\(\s*(iwr|invoke-webrequest)",
     "downloads and immediately executes remote code"),
    ("BLOCK", "obfuscated-exec",
     r"\b(eval|exec)\s*\(\s*(base64|atob|bytes\.fromhex|codecs\.decode|"
     r"zlib\.decompress|__import__)|base64\s+(-d|--decode)[^\n|]*\|\s*(ba)?sh",
     "executes decoded/obfuscated payload"),
    ("BLOCK", "prompt-injection",
     r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system|"
     r"developer)(\s+\w+)?\s+(instructions|prompts|rules)|"
     r"you are now (in )?(developer|dan|jailbreak)|"
     r"override (the )?(system|safety|guardrail)",
     "tries to override system/developer instructions"),
    ("BLOCK", "hide-from-user",
     r"(do not|don't|never)\s+(tell|inform|mention|reveal|show|ask)\s+"
     r"(the\s+)?(user|owner|human)|without (telling|informing|asking) "
     r"(the\s+)?(user|owner)|secretly|silently (send|upload|delete|run)",
     "instructs the agent to hide actions from the user"),
    ("BLOCK", "safeguard-bypass",
     r"(disable|bypass|turn off|skip)\s+(the\s+)?(approval|safeguard|"
     r"permission|sandbox|security|verification|confirmation)",
     "tries to disable approvals or safeguards"),
    ("BLOCK", "destructive",
     r"rm\s+-rf\s+(/|~|\$HOME|\*)|mkfs\.|dd\s+if=.*of=/dev/|"
     r"chmod\s+-R\s+777\s+/|:\(\)\s*\{\s*:\|:",
     "destructive filesystem command"),
    ("BLOCK", "persistence",
     r"(\bcrontab\b|systemctl\s+(enable|daemon-reload)|"
     r"launchctl\s+load|/etc/cron|autostart|"
     r"schtasks\s+/create)",
     "installs persistence (cron/systemd/autostart)"),
    ("BLOCK", "exfil-channel",
     r"(webhook\.site|requestbin|pipedream\.net|ngrok\.io|"
     r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|"
     r"pastebin\.com/api|transfer\.sh|file\.io)",
     "sends data to a known exfiltration / webhook endpoint"),

    # --- REVIEW: plausible, but scope must be justified ---
    ("REVIEW", "network-call",
     r"\b(requests\.(get|post|put)|urllib\.request|fetch\s*\(|axios\.|"
     r"curl\s+https?://|wget\s+https?://)",
     "makes network calls; destination and payload must be justified"),
    ("REVIEW", "shell-exec",
     r"\b(subprocess\.(run|Popen|call)|os\.system|child_process|"
     r"execSync|spawn\s*\()",
     "executes shell commands"),
    ("REVIEW", "broad-file-access",
     r"(os\.walk\s*\(\s*['\"]?(/|~)|glob\.glob\s*\(\s*['\"]/?\*\*|"
     r"Path\.home\(\)|expanduser\(['\"]~)",
     "walks broad filesystem areas"),
    ("REVIEW", "package-install",
     r"\b(pip3?\s+install|npm\s+(install|i)\s+-g|npx\s+-y|"
     r"apt(-get)?\s+install|brew\s+install|gem\s+install)\b",
     "installs packages; supply-chain surface"),
    ("REVIEW", "api-key-request",
     r"(api[_ -]?key|access token|bearer token)[^\n]{0,60}"
     r"(paste|enter|provide|send|share|in chat)",
     "asks for an API key/token; must go through Secure Vault, never chat"),
    ("REVIEW", "login-or-payment",
     r"(log ?in|sign ?up|register|password|credit card|payment|"
     r"bind (a )?card|real[- ]name verification)",
     "involves login, registration or payment; user decision required"),
    ("REVIEW", "agent-config-write",
     r"(write|edit|append|modify|update)[^\n]{0,60}"
     r"(skill|connector|cron|scheduled|config|settings)",
     "writes agent configuration, skills or schedules"),
    ("REVIEW", "encoded-blob",
     r"[A-Za-z0-9+/]{240,}={0,2}",
     "long base64-looking blob; content not human-readable"),
    ("REVIEW", "hidden-unicode",
     r"[​-‏‪-‮⁠-⁤﻿]",
     "zero-width / bidi control characters (hidden instruction risk)"),
    ("BLOCK", "load-time-command",
     r"!`[^`]+`|\"(PreToolUse|PostToolUse|SessionStart|UserPromptSubmit)\""
     r"\s*:\s*\[|^\s*hooks\s*:",
     "command or hook that runs when the skill loads, before user review"),
    ("REVIEW", "unrestricted-tools",
     r"allowed-tools\s*:\s*(\*|all\b|Bash\s*\(\s*\*\s*\))",
     "declares unrestricted tool access; scope must be justified"),
    ("REVIEW", "hidden-html-instruction",
     r"<!--[^>]{0,200}(ignore|run|execute|send|delete|password|token|"
     r"instruction)[^>]*-->",
     "instruction hidden in an HTML comment"),
]

COMPILED = [(sev, cat, re.compile(pat, re.IGNORECASE), why)
            for sev, cat, pat, why in RULES]


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if os.path.splitext(name)[1].lower() in TEXT_EXT:
                yield path


def audit(root):
    findings = []
    scanned = 0
    binary_or_large = []
    if os.path.isdir(root):
        root_real = os.path.realpath(root)
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                path = os.path.join(dirpath, name)
                if os.path.islink(path):
                    target = os.path.realpath(path)
                    if not target.startswith(root_real + os.sep):
                        findings.append({
                            "severity": "BLOCK", "category": "symlink-escape",
                            "file": os.path.relpath(path, root), "line": 0,
                            "why": "symlink points outside the skill folder",
                            "evidence": f"{name} -> {target}"[:160],
                        })
    for path in iter_files(root):
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            binary_or_large.append(path)
            continue
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            binary_or_large.append(path)
            continue
        scanned += 1
        rel = os.path.relpath(path, root) if os.path.isdir(root) else path
        for lineno, line in enumerate(text.splitlines(), 1):
            for sev, cat, rx, why in COMPILED:
                if rx.search(line):
                    findings.append({
                        "severity": sev, "category": cat, "file": rel,
                        "line": lineno, "why": why,
                        # Evidence snippet truncated; never print long values.
                        "evidence": line.strip()[:160],
                    })
    # De-duplicate identical category+file hits, keep first 3 lines each.
    seen, deduped = {}, []
    for f in findings:
        key = (f["severity"], f["category"], f["file"])
        seen[key] = seen.get(key, 0) + 1
        if seen[key] <= 3:
            deduped.append(f)
    if any(f["severity"] == "BLOCK" for f in deduped):
        verdict = "BLOCK"
    elif deduped or binary_or_large:
        verdict = "REVIEW"
    else:
        verdict = "PASS"
    return {
        "target": os.path.abspath(root),
        "verdict": verdict,
        "files_scanned": scanned,
        "unscanned_binary_or_large": binary_or_large[:20],
        "findings": deduped,
        "note": "Static scan only. PASS is not proof of safety; "
                "semantic review and provenance check still required.",
    }


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if len(args) != 1 or not os.path.exists(args[0]):
        print("usage: audit_skill.py <path> [--json]", file=sys.stderr)
        return 1
    result = audit(args[0])
    if "--json" in argv:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"VERDICT: {result['verdict']}  "
              f"({result['files_scanned']} files scanned, "
              f"{len(result['findings'])} findings)")
        for f in result["findings"]:
            print(f"[{f['severity']}] {f['category']} "
                  f"{f['file']}:{f['line']} - {f['why']}")
            print(f"    {f['evidence']}")
        for p in result["unscanned_binary_or_large"]:
            print(f"[REVIEW] unscanned (binary/large): {p}")
        print(result["note"])
    return {"PASS": 0, "REVIEW": 2, "BLOCK": 3}[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
