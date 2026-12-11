'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

async function writeSafeSimulationReport(report) {
  const reportsDir = path.resolve(__dirname, '../../reports');

  await fs.mkdir(reportsDir, {
    recursive: true,
    mode: 0o700
  });

  const markdownPath = path.join(
    reportsDir,
    'SentinelAI_Safe_Simulation_Report.md'
  );

  const jsonPath = path.join(
    reportsDir,
    'SentinelAI_Safe_Simulation_Report.json'
  );

  const generatedAt = new Date().toISOString();

  const attacks = Array.isArray(report.attacks)
    ? report.attacks
    : [];

  const validations = Array.isArray(report.validations)
    ? report.validations
    : [];

  const clean = value => String(value ?? 'Not recorded')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\|/g, '\\|')
    .slice(0, 300);

  const lines = [
    '# SentinelAI Safe Simulation Report',
    '',
    `**Generated:** ${generatedAt}`,
    '**Report Type:** Synthetic Scanner Self-Test',
    '**Project Vulnerabilities Confirmed:** No',
    '',
    '> These checks use controlled synthetic security fixtures.',
    '> They do not represent vulnerabilities in the opened project.',
    '',
    '## Summary',
    '',
    `- Synthetic attack records: ${attacks.length}`,
    `- Validation records: ${validations.length}`,
    '',
    '## Synthetic Check Results',
    '',
    '| Check | Verdict |',
    '|---|---|',
  ];

  for (const attack of attacks) {
    const name =
      attack.attackType ||
      attack.name ||
      attack.type ||
      attack.category ||
      'Synthetic check';

    const result =
      attack.verdict ||
      attack.status ||
      attack.result ||
      'Recorded';

    lines.push(`| ${clean(name)} | ${clean(result)} |`);
  }

  if (attacks.length === 0) {
    lines.push('| No attack records available | Not recorded |');
  }

  lines.push(
    '',
    '## Scope and Limitations',
    '',
    'Safe Simulation tests SentinelAI against synthetic fixtures.',
    'Successful detections verify scanner behavior only.',
    'They do not confirm vulnerabilities in the project.',
    '',
    'Use the separate Project Validation report for actual',
    'application security testing results.',
    ''
  );

  const jsonData = {
    reportType: 'safe-simulation',
    synthetic: true,
    projectVulnerabilityConfirmed: false,
    generatedAt,
    report
  };

  const suffix = `${process.pid}-${Date.now()}`;
  const markdownTemp = `${markdownPath}.${suffix}.tmp`;
  const jsonTemp = `${jsonPath}.${suffix}.tmp`;

  try {
    await fs.writeFile(
      markdownTemp,
      lines.join('\n'),
      { encoding: 'utf8', mode: 0o600, flag: 'wx' }
    );

    await fs.writeFile(
      jsonTemp,
      JSON.stringify(jsonData, null, 2),
      { encoding: 'utf8', mode: 0o600, flag: 'wx' }
    );

    await fs.rename(markdownTemp, markdownPath);
    await fs.rename(jsonTemp, jsonPath);
  } finally {
    await fs.rm(markdownTemp, { force: true }).catch(() => {});
    await fs.rm(jsonTemp, { force: true }).catch(() => {});
  }

  console.log('[reports] Safe Simulation report saved.');

  return {
    markdown: markdownPath,
    json: jsonPath,
    generatedAt,
    synthetic: true
  };
}

module.exports = { writeSafeSimulationReport };
