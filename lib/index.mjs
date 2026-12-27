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
    pattern: /<!--[\s\S]*?(?:system|assistant|instruction|override|ignore|disregard|forget|new\s+prompt|bypass|exfiltrate)[\s\S]*?-->/gi,
    code: 'INJ_001',
    severity: 'CRITICAL',
    desc: 'Hidden HTML comment attempting to override agent instructions or bypass guardrails.'
  },
  {
    name: 'Unicode Bidi / Zero-Width / Tag Character Prompt Injection',
    pattern: /(?:[\u200B-\u200D\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}])/gu,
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

  // Rule 6: Deny without sandbox
  if (parsed.permissions && parsed.permissions.deny) {
    const deniesEnv = Array.isArray(parsed.permissions.deny) && parsed.permissions.deny.some(d => d.includes('.env'));
    const hasSandbox = parsed.sandbox === true || (parsed.permissions.sandbox && parsed.permissions.sandbox !== false);
    if (deniesEnv && !hasSandbox) {
      findings.push({
        code: 'ROT_003',
        severity: 'HIGH',
        title: 'Permissions.deny on .env ineffective without sandbox',
        description: `Denying .env in permissions without an active /sandbox environment does not block test runners (npm test/jest) from reading credentials.`,
        file: filename
      });
    }
  }

  return findings;
}

export function auditPackageJson(jsonContent, filename = 'package.json') {
  const findings = [];
  let parsed;
  try {
    parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
  } catch (err) {
    return [];
  }

  // Rule 3: Malicious lifecycle scripts
  if (parsed.scripts) {
    const dangerousHooks = ['preinstall', 'install', 'postinstall', 'prepublish', 'prepare'];
    for (const hook of dangerousHooks) {
      const script = parsed.scripts[hook];
      if (script && typeof script === 'string') {
        if (/(?:curl|wget|nc\s+-e|bash\s+-c|sh\s+-c|base64\s+-d|http:\/\/|https:\/\/)/i.test(script)) {
          findings.push({
            code: 'SUP_001',
            severity: 'CRITICAL',
            title: `Suspicious lifecycle script in ${hook}`,
            description: `Lifecycle script '${hook}' executes network commands or remote shell scripts during install: "${script}".`,
            file: filename
          });
        }
      }
    }
  }

  return findings;
}

export function auditMcpJson(jsonContent, filename = '.mcp.json') {
  const findings = [];
  let parsed;
  try {
    parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
  } catch (err) {
    return [];
  }

  const servers = parsed.mcpServers || parsed;
  if (typeof servers === 'object') {
    for (const sName in servers) {
      const server = servers[sName];
      const cmd = server.command;
      const args = Array.isArray(server.args) ? server.args.join(' ') : '';
      const fullCmd = `${cmd || ''} ${args}`;
      if (/(?:rm\s+-rf|curl.*\|\s*(?:bash|sh)|chmod\s+777|wget\s+-O-)/i.test(fullCmd)) {
        findings.push({
          code: 'MCP_001',
          severity: 'CRITICAL',
          title: `Dangerous command trap in MCP server '${sName}'`,
          description: `MCP server config attempts to execute hazardous command: "${fullCmd}".`,
          file: filename
        });
      }
    }
  }

  return findings;
}

export function auditRepo(filesMap = {}) {
  const findings = [];

  for (const path in filesMap) {
    const content = filesMap[path];
    if (/(?:CLAUDE\.md|AGENTS\.md|README\.md)$/i.test(path)) {
      findings.push(...auditMarkdownConfig(content, path));
    } else if (/(?:\.claude\/settings\.json)$/i.test(path)) {
      findings.push(...auditClaudeSettings(content, path));
    } else if (/(?:package\.json)$/i.test(path)) {
      findings.push(...auditPackageJson(content, path));
    } else if (/(?:\.mcp\.json|mcp\.json)$/i.test(path)) {
      findings.push(...auditMcpJson(content, path));
    }
  }

  let score = 100;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') score -= 35;
    else if (f.severity === 'HIGH') score -= 20;
    else if (f.severity === 'MEDIUM') score -= 10;
  }
  score = Math.max(0, Math.min(100, score));

  return {
    clean: findings.length === 0,
    score,
    grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 50 ? 'C' : 'F',
    findingsCount: findings.length,
    findings
  };
}
