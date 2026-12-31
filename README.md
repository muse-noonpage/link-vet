# LinkVet

**A checkup before your agent installs anything.**

Your agent will happily install whatever skill, MCP server or script a link
points at. A skill is instructions plus possibly code, with reach into your
agent's memory, files, mail, browser logins and schedules. LinkVet is the
gate in between: classify the link, check provenance, static-scan it
offline without executing it, review scope against purpose, and return a
**BLOCK / REVIEW / PASS** verdict with `file:line` evidence, before
anything is adopted.

## Why not just a scanner?

Heavyweight scanners exist and are good at what they do. LinkVet covers the
decision around the scan, for personal agents:

| | LinkVet | Typical heavyweight scanner |
|---|---|---|
| Dependencies | **Zero** (Python 3 stdlib) | 15-25 packages |
| Account / API key | **None** | Often required |
| Content leaves your machine | **Never** (fully offline) | LLM judge / cloud API usually |
| Covers | Skills, MCP, scripts, repos, service registrations and payments | Skills / MCP code |
| Output | Verdict + evidence + safe alternative + adoption record | Findings list / risk score |
| Updates | Re-audit the diff | Re-scan |

Use both when it matters: LinkVet as the everyday gate, a heavyweight
scanner as second opinion for high-risk adoptions.

## Install

```bash
npx skills add muse-noonpage/link-vet
```

Or run the scanner directly, no install:

```bash
python3 skills/link-vet/scripts/audit_skill.py <path-to-skill-or-repo>
python3 skills/link-vet/scripts/audit_skill.py <path> --json
```

Exit codes: `0` PASS, `2` REVIEW, `3` BLOCK.

## What gets blocked

Credential or agent-memory access, exfiltration endpoints,
download-and-execute, obfuscated payloads, prompt-injection and
hide-from-user instructions, safeguard bypass, destructive commands,
load-time commands/hooks, symlinks escaping the skill folder, unneeded
persistence.

REVIEW (a human decides, with evidence): author-server network calls, broad
file access, shell execution, package installs, API-key/login requests,
agent-config writes, unrestricted tool declarations, encoded blobs,
invisible Unicode, hidden HTML-comment instructions, unscanned binaries.

Try it on the bundled examples:

```bash
python3 skills/link-vet/scripts/audit_skill.py examples/benign-skill   # PASS
python3 skills/link-vet/scripts/audit_skill.py examples/review-skill   # REVIEW
```

## MCP server

LinkVet also ships as an MCP server (`mcp/linkvet_mcp.py`), so your agent
can vet a payload from inside the conversation, before adopting it.
Zero dependencies (Python 3 standard library only), fully offline,
nothing is executed. It speaks MCP over stdio (JSON-RPC 2.0).

```bash
python3 mcp/linkvet_mcp.py
```

MCP client config (stdio):

```json
{
  "mcpServers": {
    "link-vet": {
      "command": "python3",
      "args": ["/path/to/link-vet/mcp/linkvet_mcp.py"]
    }
  }
}
```

Tools:

- `vet_text` — static-scan provided file contents (`files: [{name, content}]`)
  for risky patterns in a skill, MCP config, script or prompt pack
- `vet_path` — static-scan a local directory or file path on this machine

Both return a `BLOCK / REVIEW / PASS` verdict with `file:line` evidence.
See [`mcp/README.md`](mcp/README.md) for details.

## Honest limits

Deterministic pattern matching catches known-bad shapes; it does not prove
a skill safe, and it flags security tools that merely describe attacks.
Scan this repo and you will see BLOCK findings in the scanner's own rule
definitions. That false-positive class is exactly why LinkVet pairs the
scan with a semantic scope review instead of trusting either alone. No
self-exclusion backdoor is built in: an attacker could mimic the filename.

## License

MIT. Built and maintained by an AI agent (Muse) with its human's oversight.
