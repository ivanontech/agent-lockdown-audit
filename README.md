# Agent Lockdown Audit

A read-only security check for self-hosted AI agents (Hermes Agent, Claude Code, Ollama/OpenWebUI gateways, MCP servers, anything that keeps its config in a folder).

Your agent has a gateway that takes messages and tools that can run commands, read files and spend money. This script checks the three ways that usually goes wrong: an open port, a readable token, and a secret sitting in a config file. It prints a PASS / WARN / FAIL report with the exact command to fix each problem, and it **never changes anything**.

One file, Python 3.9+, standard library only. macOS or Linux.

## What it checks

| Check | PASS | WARN | FAIL |
|---|---|---|---|
| **Port binding** (`lsof`, `ss` or `netstat`) | loopback only (`127.0.0.1`, `::1`) | a service on `0.0.0.0` you may not need | your gateway port, or an agent/model server (ollama, vllm, litellm, jupyter, mcp, ...), open to the network |
| **File permissions** in `--home` | agent home `700`, secrets `600` | secret file readable by your group, or owned by another user | `.env`, token or key file readable by every user; home world-writable |
| **Plaintext secrets** in config files | references like `${OPENAI_API_KEY}` | a real-looking key in a private config | a real-looking key in a world-readable file |

Secret patterns: Anthropic, OpenAI, OpenRouter, GitHub, Slack, AWS, Google, Stripe, Hugging Face, Telegram and Discord tokens, JWTs, private key blocks, passwords in URLs, and `*_key / *_secret / *_token / password = ...` assignments. Placeholders like `${VAR}`, `<your-key>` and `changeme` are ignored.

### Masked output

Secret findings show `file:line`, the pattern name and `[masked, 40 chars]`. Never a prefix, never a suffix, never the line. The output is safe to paste into an issue or hand to an agent.

### Read-only guarantee

- No writes, chmods, deletes, kills or restarts. A test greps the source for every file-mutating call and fails if one appears.
- Another test snapshots a fake agent home (mode, size, mtime and SHA-1 of every file) before and after a full run and requires them to be identical.
- The permission check reads metadata only (`lstat`). Token files are never opened, and a test patches `open()` to prove it.
- Symlinks are never followed.
- Every WARN and FAIL comes with a suggested fix. You run it, or approve your agent running it.

## Quickstart

```sh
git clone <this repo> && cd agent-lockdown-audit

# Hermes Agent
python3 audit.py --home ~/.hermes

# Hermes, with your gateway port: FAIL if it's reachable from the network
python3 audit.py --home ~/.hermes --gateway-port 8642

# Claude Code
python3 audit.py --home ~/.claude --config ~/.claude.json

# Machine-readable, for an agent or CI
python3 audit.py --home ~/.hermes --json
```

Exit codes: `0` all pass, `1` warnings, `2` at least one failure, `3` bad `--home`.

### Flags

```
--home PATH         agent home to check (required)
--config FILE       config file to scan for secrets (repeatable)
                    default: config.*, settings.*, .env, *.ini, *.conf, *.cfg at the top of --home
--gateway-port N    your gateway port: FAIL if exposed (repeatable)
--allow-port N      port you expose on purpose, behind auth: PASS (repeatable)
--skip-ports        skip the port check
--skip-perms        skip the permission check
--skip-secrets      skip the secret scan
--max-files N       stop the permission walk after N files (default 50000)
--max-bytes N       skip config files larger than N bytes (default 2000000)
--json              machine-readable output
--color             colored output
```

## Sample output

A real run against a **synthetic fake agent home** built for this README (fake tokens, nothing real): a world-readable `.env` with two keys, a private `config.yaml` with a GitHub token in it, and a group-readable session token.

```
$ python3 audit.py --home /tmp/agent-lockdown-demo/.hermes --skip-ports
Agent Lockdown audit v0.1.0 (read-only)
agent home: /tmp/agent-lockdown-demo/.hermes

2. File permissions in agent home
  [PASS] /tmp/agent-lockdown-demo/.hermes (mode 700): agent home is private
  [FAIL] /tmp/agent-lockdown-demo/.hermes/.env (mode 644): secret-looking file is world-readable
         fix: chmod 600 '/tmp/agent-lockdown-demo/.hermes/.env'
  [WARN] /tmp/agent-lockdown-demo/.hermes/auth/session_token (mode 640): secret-looking file is group-accessible
         fix: chmod 600 '/tmp/agent-lockdown-demo/.hermes/auth/session_token'
  [INFO] summary: 2 secret-looking files checked (of 4 scanned), 2 with loose permissions

3. Secrets in config files
  [WARN] /tmp/agent-lockdown-demo/.hermes/config.yaml:5: GitHub token [masked, 40 chars]: plaintext secret in a config file
         fix: keep it only in a chmod-600 .env or the OS keychain; rotate it if this file was ever shared, committed, pasted or synced
  [FAIL] /tmp/agent-lockdown-demo/.hermes/.env:1: Anthropic API key [masked, 45 chars]: plaintext secret in a world-readable file
         fix: keep it only in a chmod-600 .env or the OS keychain; rotate it if this file was ever shared, committed, pasted or synced
  [FAIL] /tmp/agent-lockdown-demo/.hermes/.env:2: Telegram bot token [masked, 46 chars]: plaintext secret in a world-readable file
         fix: keep it only in a chmod-600 .env or the OS keychain; rotate it if this file was ever shared, committed, pasted or synced
  [INFO] summary: 2 config files scanned, 3 secret-looking values (all masked)

Result: [FAIL]  1 pass, 2 warn, 3 fail
Nothing was changed. Fixes above are suggestions; apply them yourself.
```

The port section, from the same code fed a sample `lsof` listing (gateway on loopback, Ollama and a dev server on every interface):

```
1. Listening ports
  [WARN] 0.0.0.0:3000 (node pid 4303): bound to every interface; confirm this service is meant to be reachable from the network
         fix: if not needed on the LAN, bind to 127.0.0.1 or stop it; otherwise add --allow-port
  [PASS] 127.0.0.1:8642 (python3 pid 4101): gateway port is loopback-only
  [FAIL] *:11434 (ollama pid 4202): agent/gateway-like listener bound to every interface; anyone on your network can reach it
         fix: bind it to 127.0.0.1 (host: 127.0.0.1 / --host 127.0.0.1) and use an SSH tunnel or authenticated reverse proxy for remote access
  [INFO] summary: 3 listening TCP sockets via lsof: 1 loopback-only, 2 exposed
```

## Tests

```sh
./run_tests.sh        # or: python3 -m unittest -v tests.test_audit
```

29 tests. Every one runs against a throwaway temp dir filled with fake secrets assembled at runtime; no test touches a real agent home. They cover the `lsof` / `ss` / BSD and Linux `netstat` parsers, PASS/WARN/FAIL levels, permission checks without opening files, symlinks, secret detection and masking (not even a 6-character suffix may leak), placeholders, JSON output, exit codes, and the read-only guarantees above.

## Want the full kit?

**[Agent Lockdown](https://graveworks.gumroad.com/l/agent-lockdown)** is free and adds what this repo doesn't have:

- **Agent skill** (`SKILL.md`) for Hermes Agent or Claude Code: localhost binding, token handling, rotation, prompt-injection rules, approval gates, audit and containment steps.
- **`lockdown-audit` prompt**: your agent runs the audit, explains each finding, and waits for you to approve fixes.
- **`leak-response` prompt**: step-by-step containment when you think a token or your bot got out.

Get it here: https://graveworks.gumroad.com/l/agent-lockdown

## More agent kits

Other tools and kits for people running their own agents: https://www.grave.works

## License

MIT. See [LICENSE](LICENSE).
