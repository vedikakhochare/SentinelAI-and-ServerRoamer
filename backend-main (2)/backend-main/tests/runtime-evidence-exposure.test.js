'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluateRuntimeEvidence } = require('../docker/validation/runtime-evidence');
const { normalizeEvidence } = require('../docker/evidence');
const { buildReport } = require('../docker/report');

test('sensitive data confirmed from a live response is masked, located, and included in the report', () => {
  const raw = JSON.stringify({ profile: { email: 'alice@example.test', phone: '+14155550123' } });
  const baseline = JSON.stringify({ profile: { email: 'alice@example.test' } });
  const response = { statusCode: 200, headers: { 'content-type': 'application/json' }, body: raw };
  const evaluation = evaluateRuntimeEvidence({ attackType: 'sensitive_data', payload: null }, response, { baselineResponse: { body: baseline } });
  assert.equal(evaluation.verdict, 'observed_exposure');
  const evidence = normalizeEvidence([{ response }])[0].response;
  assert.equal(evidence.sensitiveData.length, 2);
  assert.ok(evidence.sensitiveData.every(item => item.fieldPath && item.maskedValue.includes('*')));
  assert.equal(evidence.bodyPreview.includes('alice@example.test'), false);
  assert.equal(evidence.bodyPreview.includes('+14155550123'), false);

  const [safe] = normalizeEvidence([{ id: 'atk-1', findingId: 'runtime-sensitive', attackType: 'sensitive_data', target: 'http://127.0.0.1:9999/', request: { method: 'GET', url: 'http://127.0.0.1:9999/profile' }, response, sensitiveData: require('../docker/evidence').detectSensitiveData(raw), runtimeVerdict: evaluation.verdict, status: 'inconclusive', executed: true, provenance: { mode: 'project-validation', synthetic: false } }]);
  const report = buildReport({ mode: 'project-validation', attacks: [safe], findings: [] });
  assert.equal(report.exposures.length, 2);
  assert.equal(report.exposures.find(item => item.dataType === 'Phone Number').fieldPath, '$.profile.phone');
  assert.ok(report.exposures.every(item => /\*/.test(item.maskedValue)));
  assert.equal(JSON.stringify(report).includes('+14155550123'), false);
  assert.equal(JSON.stringify(report).includes('alice@example.test'), false);
});

test('test-suite fixtures do not override production project evaluators', () => {
  const result = evaluateRuntimeEvidence({ attackType: 'sqli', payload: "' OR '1'='1" }, { statusCode: 200, headers: {}, body: '{"users":[]}' }, { baselineResponse: { body: '{"users":[]}' } });
  assert.equal(result.verdict, 'not_reproduced');
});

test('gateway errors are inconclusive and cannot become project exposure findings', () => {
  const response = { statusCode: 502, headers: { 'content-type': 'application/json' }, body: 'SentinelAI project proxy could not reach the local runtime.' };
  for (const attackType of ['security_headers', 'sensitive_data', 'xss', 'sqli']) {
    const result = evaluateRuntimeEvidence({ attackType, payload: '<script>canary</script>' }, response, { projectValidation: true });
    assert.equal(result.verdict, 'inconclusive', `${attackType} must not assess a proxy error as app behavior`);
  }
  const report = buildReport({ mode: 'project-validation', attacks: [{ id: 'gateway', attackType: 'sensitive_data', attempted: true, response, runtimeVerdict: 'inconclusive', status: 'inconclusive' }], findings: [] });
  assert.equal(report.exposures.length, 0);
  assert.equal(report.summary.observedExposures, 0);
});