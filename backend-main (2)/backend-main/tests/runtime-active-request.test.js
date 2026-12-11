'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildProjectRequest } = require('../docker/attacks/request-builder');

test('SQLi creates a deterministic query variant and carries only the selected input key', () => {
  const request = buildProjectRequest({ attackType: 'sqli', payload: "' OR '1'='1" }, {
    method: 'GET', url: 'http://127.0.0.1:8080/search?q=baseline', parameters: ['q'],
  });
  assert.equal(request.method, 'GET');
  assert.equal(new URL(request.path, 'http://127.0.0.1').searchParams.get('q'), "' OR '1'='1");
  assert.deepEqual(request.headers, {});
});

test('SQLi preserves existing route parameters and percent-encodes payload as a value', () => {
  const request = buildProjectRequest({ attackType: 'sqli', payload: "' OR '1'='1 & #" }, {
    method: 'GET', url: 'http://127.0.0.1:8080/search?page=2', parameters: ['q'],
  });
  const parsed = new URL(request.path, 'http://127.0.0.1');
  assert.equal(parsed.searchParams.get('page'), '2');
  assert.equal(parsed.searchParams.get('q'), "' OR '1'='1 & #");
});
