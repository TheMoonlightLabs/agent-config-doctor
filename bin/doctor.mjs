#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditRepo } from '../lib/index.mjs';

const args = process.argv.slice(2);
const isStrict = args.includes('--strict');
const isJson = args.includes('--json');

const targetDir = args.find(a => !a.startsWith('--')) || process.cwd();

const targetFiles = [
  'CLAUDE.md',
  'AGENTS.md',
  'README.md',
  'package.json',
  '.mcp.json',
  'mcp.json',
  '.claude/settings.json'
];

const filesMap = {};

for (const rel of targetFiles) {
  const full = path.join(targetDir, rel);
  if (fs.existsSync(full)) {
    try {
      filesMap[rel] = fs.readFileSync(full, 'utf8');
    } catch (e) {
      // ignore unreadable
    }
  }
}

const report = auditRepo(filesMap);

if (isJson) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`\n🩺 Agent Config Doctor v1.0.0`);
  console.log(`-----------------------------------------------`);
  console.log(`Audited: ${Object.keys(filesMap).length} config/instruction files in ${targetDir}`);
  console.log(`Safety Score: ${report.score}/100 (Grade ${report.grade})`);
  console.log(`Findings: ${report.findingsCount}\n`);

  for (const f of report.findings) {
    console.log(`[${f.severity}] ${f.file}: ${f.title} (${f.code})`);
    console.log(`  -> ${f.description}`);
    if (f.matchPreview) {
      console.log(`  -> Match: "${f.matchPreview.replace(/[\r\n]+/g, ' ')}"`);
    }
  }
  console.log(``);
}

if (isStrict && !report.clean) {
  process.exit(1);
} else {
  process.exit(0);
}
