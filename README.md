# OALP: Open Agent Logging Protocol

[![PyPI](https://img.shields.io/pypi/v/oalp-core)](https://pypi.org/project/oalp-core/) [![Python](https://img.shields.io/pypi/pyversions/oalp-core)](https://pypi.org/project/oalp-core/) [![tests](https://github.com/dev-nayeem/oalp/actions/workflows/tests.yml/badge.svg)](https://github.com/dev-nayeem/oalp/actions/workflows/tests.yml) [![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/dev-nayeem/oalp/blob/main/LICENSE)

**Git for AI agent decisions.** An open standard for immutable, auditable records of what AI agents decide, why they decide it, and what they do, built on the Model Context Protocol (MCP).

> **Status: early draft (v0.2).** The [spec](https://github.com/dev-nayeem/oalp/blob/main/SPEC.md) and a working Python reference implementation are here. The design is open for feedback. Please [open an issue](https://github.com/dev-nayeem/oalp/issues).

## Why OALP?

Developers would never ship code without version control. Yet AI agents now make decisions that move money, file compliance returns and change production systems, and most of those decisions leave behind only scattered, editable logs.

When something goes wrong, the questions are the same ones git answers for code:

- **What changed, and in what order?** → `oalp log`
- **Why was this done, and based on what?** → `oalp show`
- **Has anyone rewritten the history?** → `oalp verify`
- **How did two runs differ?** → `oalp diff`, branches

Observability tools trace *calls*. OALP records *decisions*, in a form an auditor can check without trusting the system that produced it.

## The git model, applied to agents

| git | OALP |
|---|---|
| commit | **decision record**: intent, context, reasoning, alternatives, action, outcome |
| commit hash | SHA-256 of the record's canonical JSON |
| parent pointer | each decision links to the previous one, forming a tamper-evident chain |
| blob | **context blob**: large inputs (documents, tool output) stored once, referenced by hash |
| branch | a line of decisions: one agent run, task or session |
| `git log` / `show` / `diff` | `oalp log` / `show` / `diff` |
| `git fsck` | `oalp verify`: recompute every hash, check every link |

Change one word in a past decision and its hash no longer matches. Every later decision points to the old hash, so the edit shows up immediately.

## What `verify` can and cannot prove

| Someone with write access to `.oalp/`... | plain `oalp verify` | with `--expect` | with signing + `--trusted-key` |
|---|---|---|---|
| edits one past decision | caught | caught | caught |
| deletes a decision from the middle | caught | caught | caught |
| rewrites the whole chain and recomputes every hash | **not caught** | caught | caught |
| quietly deletes the newest decisions | **not caught** | caught | not caught |

A hash chain alone only proves the history is internally consistent. To catch the last two rows:

- **Anchor** the head: copy the id of the latest decision (`oalp log -n 1`) somewhere the agent cannot write: a ticket, an email to your auditor, a daily report. Later, `oalp verify --expect <that id>` fails if that decision was rewritten or deleted.
- **Sign** every decision with a key the agent never sees (below). A rewritten chain cannot be re-signed without that key.

Use both for the strongest guarantee.

## Install

```bash
pip install oalp-core                 # library + `oalp` CLI, no dependencies
pip install "oalp-core[sign]"         # + Ed25519 signing
pip install "oalp-core[mcp]"          # + MCP server (`oalp-mcp`)
pip install "oalp-core[sign,mcp]"     # everything
```

Requires Python 3.10 or newer. The package installs as `oalp-core`; in Python you `import oalp`, and the commands are `oalp` and `oalp-mcp`.

## Quick start

```bash
oalp init

oalp commit --agent billing-agent --model claude-opus \
  -m "Send payment reminder for invoice INV-1042" \
  --reasoning "Invoice is 30 days overdue and no reminder was sent yet" \
  --action '{"tool": "send_email", "args": {"to": "accounts@client.example"}}' \
  --outcome '{"status": "success"}'

oalp log --oneline
oalp show HEAD
oalp verify          # OK: every decision hash and parent link checks out
```

### Signing decisions

```bash
pip install "oalp-core[sign]"
oalp keygen oalp-signing.pem        # prints the public key; keep the .pem secret, never commit it

export OALP_SIGNING_KEY=oalp-signing.pem   # every commit (CLI, Python, MCP server) is now signed
oalp commit --agent ops-bot -m "Restart service"

oalp verify --trusted-key <public key>     # or set OALP_TRUSTED_KEYS=key1,key2
```

Keep the private key with the host that runs the MCP server or SDK, not anywhere the agent itself can read files. Auditors only need the public key.

### From Python

```python
from oalp import Repository

repo = Repository.init(".")
contract = repo.put_blob(open("contract.txt").read())
repo.commit(
    agent={"id": "compliance-agent", "model": "claude-opus"},
    intent="Flag late-payment clause for review",
    context=[{"blob": contract, "label": "customer contract"}],
    reasoning="Clause 7.2 conflicts with the client's standard terms",
    alternatives=[{"option": "auto-approve", "rejected_because": "terms conflict"}],
    action={"tool": "create_review_task", "args": {"clause": "7.2"}},
    outcome={"status": "success"},
)
assert repo.verify() == []
```

### As an MCP server

```bash
pip install "oalp-core[mcp]"
OALP_ROOT=./agent-logs oalp-mcp
```

This exposes `oalp_commit`, `oalp_log`, `oalp_show`, `oalp_branch` and `oalp_verify` as MCP tools, so any MCP-capable agent or host can log and query decisions with no custom glue code. Several agents can write to the same repository at once: commits are serialised with a lock file, so none are lost.

Set `OALP_SIGNING_KEY` in the server's environment to sign everything it records.

To use it from an MCP host such as Claude Desktop or Cursor, add it to the host's MCP config:

```json
{
  "mcpServers": {
    "oalp": {
      "command": "oalp-mcp",
      "env": { "OALP_ROOT": "/path/to/agent-logs" }
    }
  }
}
```

## Roadmap

- [x] v0.1 draft spec: record format, hashing, storage layout
- [x] Reference implementation: Python library, CLI, MCP server, tests
- [x] Signed decisions (Ed25519) and anchoring of branch heads (`verify --expect`)
- [ ] Publishing anchors automatically (transparency log, webhook)
- [ ] `push` / `pull` to share decision logs between systems and auditors
- [ ] TypeScript SDK
- [ ] Redaction that keeps logs verifiable
- [ ] Conformance test suite for other implementations
- [ ] Integrations with popular agent frameworks
- [ ] v1.0 stable spec

## Contributing

OALP is at an early stage, so this is the best time to shape it. [Open an issue](https://github.com/dev-nayeem/oalp/issues) to discuss the design, propose fields or share your use case, especially if you run agents in a regulated environment.

```bash
git clone https://github.com/dev-nayeem/oalp.git
cd oalp
pip install -e ".[dev,mcp]"
pytest
```

## License

[Apache License 2.0](https://github.com/dev-nayeem/oalp/blob/main/LICENSE). Created and maintained by [Shaik Nayeem Ahmed](https://github.com/dev-nayeem).
