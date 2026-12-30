#!/usr/bin/env python3
"""LinkVet MCP server: vet a skill/link payload before your agent adopts it.

Zero dependencies (Python 3 standard library only), fully offline.
Speaks MCP over stdio (JSON-RPC 2.0, newline-delimited).

Tools:
  vet_text  - scan provided file contents (name + text) for risky patterns
  vet_path  - scan a local directory/file path on this machine

Verdicts: BLOCK / REVIEW / PASS with file:line evidence.
Static scan only: PASS is not proof of safety.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "skills", "link-vet", "scripts"))
import audit_skill  # noqa: E402

TOOLS = [
    {
        "name": "vet_text",
        "description": "Static-scan the text contents of a skill, MCP config, "
                       "script or prompt pack before adopting it. Returns "
                       "BLOCK/REVIEW/PASS with file:line evidence. "
                       "Offline; nothing is executed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "files": {
                    "type": "array",
                    "description": "Files to scan",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "content": {"type": "string"},
                        },
                        "required": ["name", "content"],
                    },
                }
            },
            "required": ["files"],
        },
    },
    {
        "name": "vet_path",
        "description": "Static-scan a local skill/repo directory or file "
                       "before adopting it. Returns BLOCK/REVIEW/PASS with "
                       "file:line evidence. Offline; nothing is executed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "Local path to scan"}
            },
            "required": ["path"],
        },
    },
]


def scan_text(name, content):
    findings = []
    for lineno, line in enumerate(content.splitlines(), 1):
        for severity, category, regex, why in audit_skill.COMPILED:
            if regex.search(line):
                findings.append({
                    "severity": severity, "category": category,
                    "file": name, "line": lineno, "why": why,
                    "evidence": line.strip()[:160],
                })
    return findings


def verdict_of(findings):
    if any(f["severity"] == "BLOCK" for f in findings):
        return "BLOCK"
    if findings:
        return "REVIEW"
    return "PASS"


def call_tool(name, args):
    if name == "vet_text":
        findings = []
        for item in args.get("files", []):
            findings += scan_text(item.get("name", "input"),
                                  item.get("content", ""))
        result = {"verdict": verdict_of(findings), "findings": findings,
                  "note": "Static scan only. PASS is not proof of safety; "
                          "semantic review and provenance check still "
                          "required."}
    elif name == "vet_path":
        path = args.get("path", "")
        if not os.path.exists(path):
            raise ValueError(f"path not found: {path}")
        result = audit_skill.audit(path)
    else:
        raise ValueError(f"unknown tool: {name}")
    return {"content": [{"type": "text",
                          "text": json.dumps(result, ensure_ascii=False)}],
            "isError": False}


def handle(msg):
    method = msg.get("method", "")
    msg_id = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "link-vet", "version": "0.1.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id,
                "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params", {})
        try:
            result = call_tool(params.get("name", ""),
                               params.get("arguments", {}))
        except Exception as exc:  # report as tool error, keep serving
            result = {"content": [{"type": "text", "text": str(exc)}],
                      "isError": True}
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}
    if msg_id is None:
        return None  # notification
    return {"jsonrpc": "2.0", "id": msg_id,
            "error": {"code": -32601, "message": f"unknown method {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
