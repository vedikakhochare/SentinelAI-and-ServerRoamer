'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createCoverage } = require('../docker/report');
const { filterSourceFiles } = require('../docker-scanner');
const { createMachineReport } = require('../docker/reporting/machine-report');
const { renderMarkdownReport } = require('../docker/reporting/markdown-report');

test('not-applicable probes are counted separately from skipped probes', () => {
  const coverage = createCoverage([
    { id: 'na-1', attackType: 'idor', runtimeVerdict: 'not_applicable', executed: false },
    { id: 'skip-1', attackType: 'csrf', execution: 'skipped', executed: false },
    { id: 'run-1', attackType: 'sqli', execution: 'executed', response: { statusCode: 200 } },
  ]);

  assert.equal(coverage.planned, 3);
  assert.equal(coverage.executed, 1);
  assert.equal(coverage.skipped, 1);
  assert.equal(coverage.notApplicable, 1);
  assert.equal(coverage.unknown, 0);
  assert.deepEqual(coverage.byAttackType.map(row => [row.attackType, row.skipped, row.notApplicable]), [
    ['idor', 0, 1],
    ['csrf', 1, 0],
    ['sqli', 0, 0],
  ]);
});

test('coverage counts a check only after it was explicitly attempted', () => {
  const coverage = createCoverage([
    { id: 'attempted', attackType: 'sqli', attempted: true, runtimeVerdict: 'not_reproduced', executed: false },
    { id: 'unsupported', attackType: 'xxe', attempted: false, runtimeVerdict: 'not_tested', executed: false },
  ]);
  assert.equal(coverage.executed, 1);
  assert.equal(coverage.notTested, 1);
  assert.equal(coverage.byAttackType.find(row => row.attackType === 'sqli').executed, 1);
});

test('not-tested probes are separate from attempted and not-applicable checks', () => {
  const coverage = createCoverage([
    { id: 'probe', attackType: 'xss', attempted: false, runtimeVerdict: 'not_tested', executed: false },
  ]);
  assert.equal(coverage.executed, 0);
  assert.equal(coverage.notTested, 1);
  assert.equal(coverage.notApplicable, 0);
  assert.equal(coverage.byAttackType[0].notTested, 1);
});

test('scanner rejects absolute and traversal source paths before Docker staging', () => {
  const files = filterSourceFiles([
    { path: 'safe/app.js', code: 'ok' },
    { path: '../outside.js', code: 'no' },
    { path: '/tmp/outside.js', code: 'no' },
    { path: 'nested/../../outside.js', code: 'no' },
    { path: 'C:\\outside.js', code: 'no' },
  ]);
  assert.deepEqual(files.map(file => file.path), ['safe/app.js']);
});

test('compiled source-audit report preserves scope and per-tool coverage in JSON and Markdown', () => {
  const report = createMachineReport({
    project: { name: 'SentinelAI backend and extension' },
    scope: {
      description: 'Static source audit only; no runtime application was tested.',
      filesScanned: 113,
      scannerCoverage: { status: 'complete', tools: { semgrep: { status: 'complete', exitCode: 0 }, bandit: { status: 'complete', exitCode: 0 } } },
      limitations: ['Project Validation not run: no authorized app URL supplied.'],
    },
    summary: { findings: 0, confirmed: 0 },
    findings: { all: [], static: [], ai: [], correlated: [] },
    selfTest: { executed: false },
    projectValidation: { executed: false },
    exposures: [],
  });
  assert.equal(report.scope.filesScanned, 113);
  const markdown = renderMarkdownReport(report);
  assert.match(markdown, /Static source audit only; no runtime application was tested/);
  assert.match(markdown, /semgrep: complete \(exit 0\); bandit: complete \(exit 0\)/);
  assert.match(markdown, /Project Validation not run: no authorized app URL supplied/);
});

test('compiled runtime report preserves explicit attempted state and verdict', () => {
  const report = createMachineReport({
    mode: 'project-validation',
    target: { url: 'http://localhost:5173/', status: 'completed' },
    summary: { confirmed: 0 },
    findings: { all: [], static: [], ai: [], correlated: [] },
    projectValidation: { executed: true, coverage: { planned: 2, executed: 1, notTested: 1 }, runtime: { attacks: [
      { id: 'a1', attackType: 'security_headers', attempted: true, runtimeVerdict: 'observed_exposure', execution: 'executed', request: { method: 'GET', url: 'http://localhost:5173/' }, response: { statusCode: 200 } },
      { id: 'a2', attackType: 'xss', attempted: false, runtimeVerdict: 'not_tested', execution: 'not_tested', rationale: 'Not tested: No route was discovered.' },
    ] } },
  });
  assert.deepEqual(report.projectValidation.runtime.attacks.map(a => [a.attempted, a.runtimeVerdict, a.execution]), [
    [true, 'observed_exposure', 'executed'],
    [false, 'not_tested', 'not_tested'],
  ]);
  const markdown = renderMarkdownReport(report);
  assert.match(markdown, /No matching route, input, or required context was discovered at this URL/);
  assert.match(markdown, /No issue was observed in the tested surfaces/);
  assert.match(markdown, /Coverage note/);
});
