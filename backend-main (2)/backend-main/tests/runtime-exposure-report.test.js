'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createExposures } = require('../docker/report');

test('runtime exposures retain masked evidence, endpoint, field location, and concrete remediation', () => {
  const exposures = createExposures([{
    id: 'attack-1', attackType: 'sensitive_data',
    request: { url: 'http://127.0.0.1:3000/api/profile' },
    sensitiveData: [{ category: 'personal_data', dataType: 'Email Address', maskedValue: 'alic**********test', valueLength: 18, fieldPath: '$.profile.email' }],
  }]);
  assert.equal(exposures.length, 1);
  assert.equal(exposures[0].endpoint, 'http://127.0.0.1:3000/api/profile');
  assert.equal(exposures[0].fieldPath, '$.profile.email');
  assert.equal(exposures[0].maskedValue, 'alic**********test');
  assert.match(exposures[0].remediation, /authorization|redact|mask/i);
});
