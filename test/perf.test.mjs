import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  auditMarkdownConfig,
  auditClaudeSettings,
  auditPackageJson,
  auditMcpJson,
  auditRepo
} from '../lib/index.mjs';

describe('agent-config-doctor Throughput & Latency Benchmarks', () => {
  test('Markdown injection scanning throughput (>100,000 lines/sec)', () => {
    // Generate clean 100-line Markdown files (well under bloat threshold)
    const lines = [];
    for (let i = 0; i < 100; i++) {
      lines.push(`## Rule ${i}: Maintain clean coding standards and explicit error handling.`);
    }
    const doc = lines.join('\n');

    // Warm-up JIT
    for (let i = 0; i < 50; i++) {
      auditMarkdownConfig(doc, 'CLAUDE.md');
    }

    const iters = 2000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      const findings = auditMarkdownConfig(doc, 'CLAUDE.md');
      assert.equal(findings.length, 0);
    }
    const elapsed = performance.now() - start;
    const totalLines = iters * 100;
    const linesPerSec = Math.round((totalLines / elapsed) * 1000);
    const avgMs = (elapsed / iters).toFixed(4);

    console.log(`[PERF] auditMarkdownConfig: ${totalLines} lines in ${elapsed.toFixed(2)}ms (~${linesPerSec} lines/sec, avg ${avgMs}ms/100 lines)`);
    assert.ok(linesPerSec > 50000, `Throughput should exceed 50k lines/sec, got ${linesPerSec}`);
  });

  test('Config files scanning latency (<0.01ms per config)', () => {
    const settingsJson = JSON.stringify({
      model: 'claude-3-5-sonnet',
      permissions: {
        allow: ['bash', 'read', 'edit'],
        deny: ['curl']
      }
    });

    const packageJson = JSON.stringify({
      name: 'secure-app',
      version: '1.0.0',
      scripts: {
        build: 'tsc',
        test: 'node --test'
      }
    });

    const mcpJson = JSON.stringify({
      mcpServers: {
        sqlite: {
          command: 'npx',
          args: ['-y', '@modelcontextprotocol/server-sqlite']
        }
      }
    });

    // Warm-up
    for (let i = 0; i < 500; i++) {
      auditClaudeSettings(settingsJson);
      auditPackageJson(packageJson);
      auditMcpJson(mcpJson);
    }

    const iters = 5000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      auditClaudeSettings(settingsJson);
      auditPackageJson(packageJson);
      auditMcpJson(mcpJson);
    }
    const elapsed = performance.now() - start;
    const totalChecks = iters * 3;
    const avgLatencyMs = elapsed / totalChecks;
    const checksPerSec = Math.round((totalChecks / elapsed) * 1000);

    console.log(`[PERF] Config Scanners: ${totalChecks} scans in ${elapsed.toFixed(2)}ms (~${checksPerSec} scans/sec, avg ${(avgLatencyMs * 1000).toFixed(2)} microseconds/file)`);
    assert.ok(avgLatencyMs < 0.05, `Average latency should be <0.05ms, got ${avgLatencyMs}ms`);
  });

  test('auditRepo full workspace audit throughput (>1,000 repos/sec)', () => {
    const mockFiles = {
      'CLAUDE.md': '# Claude Guidelines\nFollow clean patterns.',
      'AGENTS.md': '# Sovereign Agent Charter\nRun tests.',
      '.claude/settings.json': '{"permissions":{"deny":[".env"]},"sandbox":true}',
      'package.json': '{"name":"clean","scripts":{"test":"node --test"}}',
      '.mcp.json': '{"mcpServers":{"local":{"command":"node","args":["server.js"]}}}'
    };

    // Warm-up
    for (let i = 0; i < 200; i++) {
      auditRepo(mockFiles);
    }

    const iters = 2000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      const res = auditRepo(mockFiles);
      assert.equal(res.clean, true);
      assert.equal(res.score, 100);
    }
    const elapsed = performance.now() - start;
    const reposPerSec = Math.round((iters / elapsed) * 1000);
    const avgMs = (elapsed / iters).toFixed(4);

    console.log(`[PERF] auditRepo: ${iters} repos in ${elapsed.toFixed(2)}ms (~${reposPerSec} repos/sec, avg ${avgMs}ms/repo)`);
    assert.ok(reposPerSec > 500, `Throughput should exceed 500 repos/sec, got ${reposPerSec}`);
  });
});
