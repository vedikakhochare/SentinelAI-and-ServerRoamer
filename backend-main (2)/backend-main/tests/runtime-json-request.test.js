'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildProjectRequest } = require('../docker/attacks/request-builder');

test('JSON-input attacks use a JSON request body for discovered POST endpoints', () => {
  const request = buildProjectRequest({ attackType: 'nosqli', payload: '{"$ne":null}' }, {
    method: 'POST',
    url: 'http://127.0.0.1:8080/api/search',
    parameters: ['filter'],
    contentTypes: ['application/json'],
  });
  assert.equal(request.method, 'POST');
  assert.equal(request.headers['Content-Type'], 'application/json');
  assert.deepEqual(JSON.parse(request.body), { filter: { $ne: null } });
});

test('JSON input keeps existing query string on URL and sends only the attack parameter in JSON body', () => {
  const request = buildProjectRequest({ attackType: 'nosqli', payload: '{"$ne":null}' }, {
    method: 'POST', url: 'http://127.0.0.1:8080/api/search?tenant=blue', parameters: ['filter'], contentTypes: ['application/json'],
  });
  assert.equal(request.path, '/api/search?tenant=blue');
  assert.deepEqual(JSON.parse(request.body), { filter: { $ne: null } });
});

test('form endpoints retain URL-encoded payload construction', () => {
  const request = buildProjectRequest({ attackType: 'sqli', payload: "' OR 1=1" }, {
    method: 'POST', url: 'http://127.0.0.1:8080/login', parameters: ['username'],
  });
  assert.equal(request.headers['Content-Type'], 'application/x-www-form-urlencoded');
  assert.equal(new URLSearchParams(request.body).get('username'), "' OR 1=1");
});

test('JSON request builder places object payloads at nested schema properties', () => {
  const request = buildProjectRequest({ attackType: 'nosqli', payload: '{"$ne":null}' }, {
    method: 'POST', url: 'http://127.0.0.1:8080/api/search', parameters: ['filter.username'], contentTypes: ['application/json'],
  });
  assert.deepEqual(JSON.parse(request.body), { filter: { username: { $ne: null } } });
});
