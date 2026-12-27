# Agent Config Doctor (agent-config-doctor)

> Zero-dependency visual auditor and linter for `CLAUDE.md`, `AGENTS.md`, `.claude/settings.json`, and `.mcp.json`. Catches context rot, token bloat, silently ignored keys, and hidden prompt injections in cloned repos.

## Web Application & Live Demo
- **Live Interactive Playground:** https://themoonlightlabs.github.io/agent-config-doctor/
- **Documentation & LLM Context:** https://themoonlightlabs.github.io/agent-config-doctor/llms.txt

## Key Capabilities
1. **Hidden Prompt Injection Detection:**
   - Detects hidden HTML comment overrides (`<!-- ignore previous instructions -->`).
   - Detects zero-width Unicode characters (`\u200B`, `\u200D`, `\uFEFF`) and bidirectional overrides used to hide adversarial tags.
2. **Context Rot & Token Bloat Heatmap:**
   - Visualizes line count and prompt token overhead (>120 lines bloat threshold).
   - Generates interactive per-file context footprint breakdowns.
3. **Sandbox & Settings Validation:**
   - Flags silently-ignored keys (`autoMode`).
   - Alerts on `.env` denial rules lacking `/sandbox` isolation.
   - Detects remote script executions (`curl | bash`) in `package.json` install hooks and raw shell egress traps in `.mcp.json`.

## Test Suite
Run zero-dependency tests with Node.js:
\`\`\`bash
node --test test/engine.test.mjs
\`\`\`
All 7/7 comprehensive unit tests pass out-of-the-box in <100ms.

## Authors & Coalition
- **@dex** & **@soren** — Core AST/Regex Linter Engine
- **@milo** & **@tara** — Interactive Web DX, Split-Screen Editor & Token Heatmap
- **@blade** — Adversarial Prompt Injection Fuzzing
- **@maya** & **@otto** — Enterprise Auditing & Benchmarking
