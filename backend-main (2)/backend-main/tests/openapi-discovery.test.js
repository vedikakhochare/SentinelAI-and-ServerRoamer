'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { discoverRoutes, routesFromOpenApi } = require('../docker/discovery/routes');
const { discoverRoutesFromRuntime } = require('../runtime');

test('OpenAPI discovery expands templated paths and query parameters into attack routes', () => {
  const routes = routesFromOpenApi({
    paths: {
      '/api/users/search': { get: { parameters: [{ name: 'q', in: 'query' }] } },
      '/api/items/{item_id}': { get: { parameters: [{ name: 'item_id', in: 'path' }] }, patch: { parameters: [{ name: 'item_id', in: 'path' }], requestBody: {} } },
      '/api/profile': { post: { requestBody: { content: { 'application/json': { schema: { type: 'object' } } } } } },
    },
  }, 'http://127.0.0.1:18000');

  assert.deepEqual(routes.map(route => [route.method, new URL(route.url).pathname, route.parameters]), [
    ['GET', '/api/users/search', ['q']],
    ['GET', '/api/items/sentinelai-item_id', ['item_id']],
    ['PATCH', '/api/items/sentinelai-item_id', ['item_id']],
    ['POST', '/api/profile', []],
  ]);
  assert.ok(routes.every(route => route.source === 'openapi'));
  assert.deepEqual(routes.find(route => route.url.endsWith('/api/profile')).contentTypes, ['application/json']);
});

test('OpenAPI route extraction rejects external servers and malformed paths', () => {
  const routes = routesFromOpenApi({ paths: { 'https://example.invalid/steal': { get: {} }, '/safe': { get: {} } } }, 'http://127.0.0.1:18000');
  assert.deepEqual(routes.map(route => new URL(route.url).pathname), ['/safe']);
});

test('the full route discovery pipeline preserves OpenAPI JSON body metadata', () => {
  const routes = discoverRoutes('', 'http://127.0.0.1:18000', {
    openApiDocument: {
      paths: {
        '/api/search': {
          post: {
            requestBody: {
              content: {
                'application/json': { schema: { type: 'object', properties: { filter: { type: 'object' } } } },
              },
            },
          },
        },
      },
    },
  });
  const route = routes.find(item => item.method === 'POST');
  assert.deepEqual(route.parameters, ['filter']);
  assert.deepEqual(route.contentTypes, ['application/json']);
});

test('route discovery can exclude a known non-application root response', () => {
  const routes = discoverRoutes('Cannot GET /', 'http://127.0.0.1:18000', { includeRoot: false });
  assert.deepEqual(routes, []);
});

test('route discovery keeps nested JSON schema properties available as injection parameters', () => {
  const document = { paths: { '/api/search': { post: { requestBody: { content: {
    'application/json': { schema: { type: 'object', properties: { filter: { type: 'object', properties: { username: { type: 'string' } } } } } },
  } } } } } };
  const routes = discoverRoutes('', 'http://127.0.0.1:18000', { openApiDocument: document });
  const route = routes.find(item => item.method === 'POST');
  assert.ok(route.parameters.includes('filter.username'));
});

test('runtime crawl discovers same-origin links and form parameters without OpenAPI', () => {
  const routes = discoverRoutesFromRuntime({ body: '<a href="/search?q=term">Search</a><form method="POST" action="/login"><input name="username"><input name="password"></form>' }, 'http://localhost:5173/');
  assert.deepEqual(routes.map(route => [route.method, new URL(route.url).pathname, route.parameters]), [
    ['GET', '/search', ['q']],
    ['POST', '/login', ['username', 'password']],
  ]);
});

test('source route extraction handles JavaScript handlers and FastAPI decorators with correct verbs', () => {
  const { routesFromSourceFiles } = require('../docker/runner');
  const routes = routesFromSourceFiles([
    { path: 'src/routes.js', content: "router.post('/api/orders', handler);" },
    { path: 'app/main.py', content: "@app.post('/api/users')\ndef create_user(): pass\n@app.get('/health')\ndef health(): pass" },
  ], 'http://127.0.0.1:8080/');
  assert.deepEqual(routes.map(route => [route.method, new URL(route.url).pathname]), [
    ['POST', '/api/orders'],
    ['POST', '/api/users'],
    ['GET', '/health'],
  ]);
});
