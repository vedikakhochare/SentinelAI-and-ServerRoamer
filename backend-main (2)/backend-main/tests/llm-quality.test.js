'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildSecurityPrompt, getPromptLimits } = require('../llm/prompt-builder');
const { createAnalysisBatches } = require('../llm/analyzer');

test('security prompt keeps source and matching finding together when input exceeds one-file batch', () => {
  const result = buildSecurityPrompt({
    files: [{ path: 'src/a.js', content: 'a'.repeat(7000) }, { path: 'src/b.js', content: 'TAIL_MARKER' }],
    findings: [{ file: 'src/b.js', vulnerability: 'marker finding', explanation: 'EXPLANATION_MARKER' }],
  });
  assert.doesNotThrow(() => JSON.parse(result.prompt.slice(result.prompt.indexOf('{'))));
  assert.match(result.prompt, /TAIL_MARKER/);
  assert.match(result.prompt, /EXPLANATION_MARKER/);
  assert.match(result.prompt, /"truncated":true/);
  assert.ok(result.prompt.length <= getPromptLimits().maxContextChars);
});

test('analysis batches match findings to exact paths, not ambiguous basenames', () => {
  const batches = createAnalysisBatches([
    { path: 'one/index.js', code: 'const a=1' },
    { path: 'other/a.js', code: 'const c=3' },
    { path: 'other/b.js', code: 'const d=4' },
    { path: 'two/index.js', code: 'const b=2' },
  ], [
    { file: 'one/index.js', message: 'finding one' },
    { file: 'two/index.js', message: 'finding two' },
  ]);
  assert.deepEqual(batches.map(batch => batch.findings.map(finding => finding.message)), [['finding one'], ['finding two']]);
});

test('unmatched static finding paths remain in a bounded review batch rather than being dropped', () => {
  const batches = createAnalysisBatches([{ path: 'src/a.js', code: 'const a=1' }], [{ file: 'generated/a.js', message: 'preserve this candidate' }]);
  assert.ok(batches.some(batch => batch.findings.some(finding => finding.message === 'preserve this candidate')));
});

test('oversized individual finding fails explicitly instead of producing malformed prompt JSON', () => {
  assert.throws(() => buildSecurityPrompt({ findings: [{ explanation: 'x'.repeat(40000) }] }), /Prompt budget exceeded/);
});

test('request-to-response prompt passes through instruction data only and requires a numeric source line', () => {
  const result = buildSecurityPrompt({ files: [{ path: 'src/route.js', content: "app.get('/x',(req,res)=>res.send(req.query.name));" }], findings: [] });
  assert.match(result.system, /numeric line/);
  assert.match(result.system, /attackScript must be empty/);
  assert.match(result.prompt, /UNTRUSTED SOURCE DATA/);
});
