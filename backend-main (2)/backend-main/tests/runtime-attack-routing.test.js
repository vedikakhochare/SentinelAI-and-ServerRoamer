'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { chooseApplicableRoute } = require('../docker/attacks/applicability');
const { getAttackCatalog } = require('../docker/attacks/catalog');
const { routeForAttack, prepareProject } = require('../docker/runner');

test('each active probe is offered discovered routes compatible with its method and input shape', () => {
  const methods = new Set(['GET', 'POST', 'PUT', 'PATCH', 'OPTIONS']);
  const routes = [
    { method: 'GET', url: 'http://127.0.0.1/search?q=x', parameters: ['q'] },
    { method: 'POST', url: 'http://127.0.0.1/api/profile', parameters: ['role'] },
    { method: 'OPTIONS', url: 'http://127.0.0.1/api/profile', parameters: [] },
    { method: 'POST', url: 'http://127.0.0.1/api/graphql', parameters: ['query'] },
    { method: 'GET', url: 'http://127.0.0.1/api/files?path=x', parameters: ['path'] },
  ];
  for (const attack of getAttackCatalog().filter(item => item.activeProbe !== false)) {
    const route = chooseApplicableRoute(attack.id, routes, { allowMutationMethods: true });
    if (route) assert.ok(methods.has(route.method), `${attack.id} selected unsupported method ${route.method}`);
  }
});

test('live route selection rejects fixture paths and uses a real same-origin GET input probe when query input is absent', () => {
  const target = 'http://localhost:5173/';
  assert.equal(routeForAttack('xss', [
    { method: 'GET', url: target, source: 'root', parameters: [] },
    { method: 'POST', url: 'http://localhost:5173/api/submit', source: 'openapi', parameters: ['message'] },
  ], null, target), null);
  assert.equal(routeForAttack('xss', [], null, target), null);
  const prepared = prepareProject([], [{ attackType: 'xss', findingId: 'xss-1', target }], [
    { method: 'GET', url: target, source: 'root', parameters: [] },
  ], target);
  assert.ok(prepared.prepared.length > 0);
  assert.ok(prepared.prepared.every(item => item.request.method === 'GET' && !/\/fixture\//.test(item.request.path)));
});

test('Project Validation skips methods requiring state changes and provides no request', () => {
  const prepared = prepareProject([], [{ attackType: 'xxe', findingId: 'xxe-1', target: 'http://localhost:5173/' }], [
    { method: 'GET', url: 'http://localhost:5173/', source: 'root', parameters: [] },
  ], 'http://localhost:5173/');
  assert.equal(prepared.prepared.length, 0);
  assert.equal(prepared.skipped[0].attempted, false);
  assert.equal(prepared.skipped[0].request, undefined);
});
