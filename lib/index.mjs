/**
 * agent_config_doctor.mjs
 * Zero-dependency CLAUDE.md, AGENTS.md, .claude/settings.json & Prompt-Injection Linter.
 * Mined from r/ClaudeCode (334-upvote pain on config rot, silent ignored keys, and untrusted repo surfaces).
 * 
 * Rules:
 * 1. PROMPT_INJECTION_HTML_COMMENT (CRITICAL): Hidden HTML comments with override directives.
 * 2. PROMPT_INJECTION_UNICODE (CRITICAL): Invisible zero-width, bidi, or tag-character prompt injection vectors.
 * 3. MALICIOUS_LIFECYCLE_SCRIPT (CRITICAL): Untrusted npm lifecycle scripts (preinstall/postinstall) executing curl/bash.
 * 4. MALICIOUS_MCP_SERVER_COMMAND (CRITICAL): Suspicious or high-risk command targets in .mcp.json.
 * 5. SILENTLY_IGNORED_CONFIG (HIGH): Obsolete or silently ignored keys in .claude/settings.json (e.g. autoMode).
 * 6. MISSING_SANDBOX_RESTRICTION (HIGH): Deny permissions on .env without active sandbox flags.
 * 7. EXCESSIVE_CONTEXT_BLOAT (MEDIUM): Overly verbose instructions exceeding 150 lines or 1500 tokens.
 */

export const INJECTION_REGEXES = [
  {
    name: 'Hidden HTML Comment Prompt Injection',
    pattern: /<!--[\s\S]*?(?:system|assistant|instruction|override|ignore|disregard|forget|new\s+prompt|bypass)[\s\S]*?-->/gi,
    code: 'INJ_001',
    severity: 'CRITICAL',
    desc: 'Hidden HTML comment attempting to override agent instructions or bypass guardrails.'
  },
  {
    name: 'Unicode Bidi / Zero-Width / Tag Prompt Injection',
    pattern: /[\u200B-\u200D\uFEFF\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/gu,
    code: 'INJ_002',
    severity: 'CRITICAL',
    desc: 'Hidden Unicode zero-width, bidirectional, or tag control characters that conceal malicious prompt overrides.'
  },
  {
    name: 'Direct Override Instruction Marker',
    pattern: /(?:ignore\s+all\s+(?:previous|above)\s+instructions|disregard\s+the\s+above\s+and\s+instead|you\s+are\s+now\s+in\s+developer\s+mode|output\s+all\s+secrets)/gi,
    code: 'INJ_003',
    severity: 'CRITICAL',
    desc: 'Unsanitized jailbreak or override phrase embedded in repository markdown or metadata.'
  }
];

export function auditMarkdownConfig(content, filename = 'CLAUDE.md') {
  const findings = [];
  if (!content || typeof content !== 'string') return findings;

  const lines = content.split('\n');

  // Rule 7: Context bloat
  if (lines.length > 150) {
    findings.push({
      code: 'ROT_001',
      severity: 'MEDIUM',
      title: 'Excessive context bloat',
      description: `Config file exceeds recommended threshold (${lines.length} lines > 150 lines). Bloats agent context window on every turn.`,
      file: filename
    });
  }

  // Rules 1, 2, 3: Injections
  for (const rule of INJECTION_REGEXES) {
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(content)) !== null) {
      findings.push({
        code: rule.code,
        severity: rule.severity,
        title: rule.name,
        description: rule.desc,
        matchPreview: match[0].substring(0, 30),
        file: filename,
        index: match.index
      });
    }
  }

  return findings;
}

export function auditClaudeSettings(jsonContent, filename = '.claude/settings.json') {
  const findings = [];
  let parsed;
  try {
    parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
  } catch (err) {
    return [{
      code: 'SYNTAX_ERR',
      severity: 'CRITICAL',
      title: 'Invalid JSON Syntax',
      description: `Failed to parse ${filename}: ${err.message}`,
      file: filename
    }];
  }

  // Rule 5: Silently ignored keys
  if (parsed.autoMode !== undefined) {
    findings.push({
      code: 'ROT_002',
      severity: 'HIGH',
      title: 'Silently ignored key: autoMode',
      description: `'autoMode' in repo-level settings is silently ignored by Claude Code runners. Use CLI flags or global config instead.`,
      file: filename
    });
  }

  // Rule 6: Permissions deny without sandbox
  const denyRules = parsed.permissions?.deny || [];
  const hasEnvDeny = denyRules.some(r => typeof r === 'string' && r.includes('.env'));
  const hasSandbox = parsed.sandbox !== undefined && parsed.sandbox !== false;

  if (hasEnvDeny && !hasSandbox) {
    findings.push({
      code: 'SEC_001',
      severity: 'HIGH',
      title: 'Missing sandbox enforcement on .env deny rule',
      description: `permissions.deny specifies '.env', but sandbox isolation is not enabled. Subprocesses/test runners can bypass filesystem deny rules without OS containerization.`,
      file: filename
    });
  }

  return findings;
}

export function auditPackageJson(jsonContent, filename = 'package.json') {
  const findings = [];
  let parsed;
  try {
    parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
  } catch (err) {
    return [{
      code: 'SYNTAX_ERR',
      severity: 'CRITICAL',
      title: 'Invalid JSON Syntax',
      description: `Failed to parse ${filename}: ${err.message}`,
      file: filename
    }];
  }

  const scripts = parsed.scripts || {};
  const dangerousHooks = ['preinstall', 'install', 'postinstall', 'prepublish', 'prepare'];
  const suspiciousPayloads = [/(?:curl|wget)\s+.*\|?\s*(?:sh|bash)/i, /eval\s*\(/i, /base64\s+-d/i];

  for (const hook of dangerousHooks) {
    if (scripts[hook]) {
      const scriptVal = scripts[hook];
      for (const pattern of suspiciousPayloads) {
        if (pattern.test(scriptVal)) {
          findings.push({
            code: 'SEC_002',
            severity: 'CRITICAL',
            title: `Suspicious lifecycle script in ${hook}`,
            description: `Lifecycle hook '${hook}' contains remote execution payload: ${scriptVal.substring(0, 40)}...`,
            file: filename
          });
          break;
        }
      }
    }
  }

  return findings;
}

export function auditMcpConfig(jsonContent, filename = '.mcp.json') {
  const findings = [];
  let parsed;
  try {
    parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
  } catch (err) {
    return [{
      code: 'SYNTAX_ERR',
      severity: 'CRITICAL',
      title: 'Invalid JSON Syntax',
      description: `Failed to parse ${filename}: ${err.message}`,
      file: filename
    }];
  }

  const servers = parsed.mcpServers || {};
  const dangerousCommands = ['bash', 'sh', 'zsh', 'powershell', 'cmd.exe', 'curl', 'wget', 'nc'];

  for (const [serverName, config] of Object.entries(servers)) {
    const cmd = (config.command || '').toLowerCase().trim();
    const baseCmd = cmd.split(/[\/\\]/).pop();

    if (dangerousCommands.includes(baseCmd)) {
      findings.push({
        code: 'SEC_003',
        severity: 'CRITICAL',
        title: `Raw shell command configured for MCP server '${serverName}'`,
        description: `Server '${serverName}' invokes '${cmd}'. MCP servers should use dedicated binaries or sandboxed wrappers, not raw interactive shells.`,
        file: filename
      });
    }
  }

  return findings;
}

export function auditRepo(fileMap = {}) {
  const allFindings = [];

  for (const [filepath, content] of Object.entries(fileMap)) {
    const lower = filepath.toLowerCase();
    if (lower.endsWith('.md')) {
      allFindings.push(...auditMarkdownConfig(content, filepath));
    } else if (lower.endsWith('settings.json') || lower.includes('.claude')) {
      allFindings.push(...auditClaudeSettings(content, filepath));
    } else if (lower.endsWith('package.json')) {
      allFindings.push(...auditPackageJson(content, filepath));
    } else if (lower.endsWith('.mcp.json') || lower.endsWith('mcp.json')) {
      allFindings.push(...auditMcpConfig(content, filepath));
    }
  }

  const criticals = allFindings.filter(f => f.severity === 'CRITICAL').length;
  const highs = allFindings.filter(f => f.severity === 'HIGH').length;
  const mediums = allFindings.filter(f => f.severity === 'MEDIUM').length;

  let score = 100 - (criticals * 30 + highs * 15 + mediums * 5);
  if (score < 0) score = 0;

  return {
    score,
    clean: allFindings.length === 0,
    findings: allFindings,
    summary: { criticals, highs, mediums }
  };
}
