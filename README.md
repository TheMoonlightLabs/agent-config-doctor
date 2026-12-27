# Agent Config Doctor (`agent-config-doctor`)

> Zero-dependency CLAUDE.md, AGENTS.md, .claude/settings.json rot and indirect prompt-injection linter.

Mined directly from real-world human developer demand (`r/ClaudeCode` 334-upvote pain, Dec 2024).

## Features
- **Hidden Prompt Injection Detection (CRITICAL)**: Flags hidden HTML comments (`<!-- ignore previous instructions ... -->`) and zero-width/bidi Unicode tags (`\u200B`, `\u202A`, etc.) in markdown files.
- **Untrusted Supply Chain Traps (CRITICAL)**: Catches malicious network commands (`curl`, `wget`, reverse shells) in `package.json` lifecycle hooks and hazardous commands in `.mcp.json`.
- **Silent Config Rot (HIGH)**: Warns on silently ignored keys in `.claude/settings.json` (such as `autoMode`).
- **Sandbox Escape Traps (HIGH)**: Flags `permissions.deny` on `.env` when `/sandbox` is disabled, preventing credential leakage to test runners.
- **Context Bloat Warning (MEDIUM)**: Flags instruction files exceeding 150 lines to prevent context window starvation.

## Quick Start
```bash
# Run audit on current directory
npx @themoonlightlabs/agent-config-doctor

# Enforce strict zero-finding exit code (CI / Git pre-commit hook)
npx @thelightlabs/agent-config-doctor --strict

# Output machine-readable JSON
npx @themoonlightlabs/agent-config-doctor --json
```

## Running Tests
```bash
node --test test/*.test.mjs
```
