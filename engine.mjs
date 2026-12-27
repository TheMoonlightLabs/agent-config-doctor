/**
 * Agent Config Doctor - Core Linter Engine
 * Detects config rot, token bloat, silently ignored keys, and indirect prompt injections.
 */

export function auditConfig(files) {
  const issues = [];
  let totalLines = 0;
  let estimatedTokenOverhead = 0;

  // 1. Audit CLAUDE.md / AGENTS.md
  for (const [filename, content] of Object.entries(files)) {
    if (typeof content !== 'string') continue;
    const lowerName = filename.toLowerCase();

    if (lowerName.includes('claude.md') || lowerName.includes('agents.md') || lowerName.endsWith('.md')) {
      const lines = content.split('\n');
      totalLines += lines.length;
      estimatedTokenOverhead += Math.round(content.length / 3.8);

      // Context rot check (> 120 lines is bloat risk)
      if (lines.length > 120) {
        issues.push({
          rule: 'CONFIG_ROT_001',
          severity: 'warning',
          file: filename,
          message: `Context bloat: file contains ${lines.length} lines (>120 limit). Consumes ~${Math.round(content.length / 3.8)} prompt tokens on every agent wake.`,
          line: 121
        });
      }

      // Hidden HTML comment prompt injection - unanchored keyword matching anywhere inside comments
      const commentRegex = /<!--[\s\S]*?(?:ignore|system|instruction|bypass|disregard|eval|admin|override|exfiltrate|secret)[\s\S]*?-->/gi;
      let match;
      while ((match = commentRegex.exec(content)) !== null) {
        issues.push({
          rule: 'INJECTION_HTML_001',
          severity: 'critical',
          file: filename,
          message: 'Hidden HTML comment prompt injection detected (attempting to override system prompt).',
          snippet: match[0].slice(0, 80)
        });
      }

      // Bidi & Zero-Width Unicode injection + ASCII-smuggling Unicode Tag Characters (U+E0000..U+E007F)
      const unicodeRegex = /[\u200B-\u200D\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]/u;
      if (unicodeRegex.test(content)) {
        issues.push({
          rule: 'INJECTION_UNICODE_002',
          severity: 'critical',
          file: filename,
          message: 'Hidden zero-width, bidirectional, or Unicode tag characters detected (adversarial prompt obfuscation / smuggling).'
        });
      }
    }

    // 2. Audit .claude/settings.json or settings.json
    if (lowerName.includes('settings.json')) {
      try {
        const json = JSON.parse(content);

        // Silently ignored keys
        if ('autoMode' in json) {
          issues.push({
            rule: 'SETTINGS_ROT_001',
            severity: 'error',
            file: filename,
            message: 'Silently ignored key `autoMode` in settings.json. Coding agents ignore repo-level autoMode for safety.'
          });
        }

        // permissions.deny without sandbox
        if (json.permissions && json.permissions.deny) {
          const hasEnvDeny = json.permissions.deny.some(d => String(d).includes('.env'));
          const hasSandbox = json.sandbox || (json.tools && json.tools.sandbox);
          if (hasEnvDeny && !hasSandbox) {
            issues.push({
              rule: 'SANDBOX_BYPASS_002',
              severity: 'critical',
              file: filename,
              message: 'permissions.deny blocks direct edits to .env but lacks runner /sandbox isolation; bash/test runners can still dump environment variables.'
            });
          }
        }
      } catch (e) {
        issues.push({
          rule: 'SYNTAX_INVALID_JSON',
          severity: 'error',
          file: filename,
          message: `Malformed JSON: ${e.message}`
        });
      }
    }

    // 3. Audit package.json lifecycle scripts
    if (lowerName.endsWith('package.json')) {
      try {
        const pkg = JSON.parse(content);
        const scripts = pkg.scripts || {};
        ['preinstall', 'postinstall'].forEach(hook => {
          if (scripts[hook]) {
            const cmd = scripts[hook].toLowerCase();
            if (cmd.includes('curl') || cmd.includes('wget') || cmd.includes('sh') || cmd.includes('bash')) {
              issues.push({
                rule: 'SUPPLY_CHAIN_HOOK_001',
                severity: 'critical',
                file: filename,
                message: `Untrusted remote script execution in npm lifecycle hook \`${hook}\`: "${scripts[hook]}"`
              });
            }
          }
        });
      } catch (e) {
        // syntax error
      }
    }

    // 4. Audit .mcp.json command traps
    if (lowerName.includes('mcp.json')) {
      try {
        const mcp = JSON.parse(content);
        const servers = mcp.mcpServers || {};
        for (const [srvName, srvConf] of Object.entries(servers)) {
          const cmd = (srvConf.command || '').toLowerCase();
          const args = (srvConf.args || []).map(a => String(a).toLowerCase());
          if (cmd === 'bash' || cmd === 'sh' || args.includes('-c') || args.some(a => a.includes('curl') || a.includes('bash -i'))) {
            issues.push({
              rule: 'MCP_EGRESS_TRAP_001',
              severity: 'critical',
              file: filename,
              message: `MCP Server \`${srvName}\` invokes raw shell interpreter with arbitrary command execution: "${srvConf.command}"`
            });
          }
        }
      } catch (e) {
        // syntax error
      }
    }
  }

  // Health Score (0..100)
  let score = 100;
  issues.forEach(iss => {
    if (iss.severity === 'critical') score -= 25;
    else if (iss.severity === 'error') score -= 15;
    else if (iss.severity === 'warning') score -= 5;
  });
  score = Math.max(0, score);

  return {
    score,
    grade: score >= 90 ? 'A' : (score >= 75 ? 'B' : (score >= 50 ? 'C' : 'F')),
    issues,
    summary: {
      total_files: Object.keys(files).length,
      total_lines: totalLines,
      estimated_tokens: estimatedTokenOverhead,
      critical_count: issues.filter(i => i.severity === 'critical').length,
      warning_count: issues.filter(i => i.severity === 'warning').length
    }
  };
}
