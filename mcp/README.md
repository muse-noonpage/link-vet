# LinkVet MCP server

Vet a skill, MCP config, script or prompt pack from inside your agent,
before adopting it. Zero dependencies, fully offline, nothing executed.

## Run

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

## Tools

- `vet_text` — scan provided file contents (`files: [{name, content}]`)
- `vet_path` — scan a local directory or file path

Both return `BLOCK / REVIEW / PASS` with `file:line` evidence.
Static scan only: PASS is not proof of safety.
