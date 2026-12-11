'use strict';

const {
  getAttackDefinition,
} = require('./catalog');

function selectParameter(
  attackType,
  parameters
) {
  const definition =
    getAttackDefinition(
      attackType
    );

  const values =
    Array.isArray(parameters)
      ? parameters
      : [];

  if (
    !definition ||
    values.length === 0
  ) {
    return null;
  }

  const hints =
    Array.isArray(
      definition.parameterHints
    )
      ? definition.parameterHints
      : [];

  for (
    const hint of hints
  ) {
    const found =
      values.find(
        parameter =>
          String(parameter)
            .toLowerCase() ===
          String(hint)
            .toLowerCase()
      );

    if (found) {
      return found;
    }
  }

  return values[0];
}

function buildProjectRequest(
  attack,
  route
) {
  if (!route) {
    return null;
  }

  const parsed =
    new URL(route.url);

  const method =
    String(
      route.method ||
      'GET'
    ).toUpperCase();

  const parameter =
    selectParameter(
      attack.attackType,
      route.parameters
    );
  const acceptsJson = Array.isArray(route.contentTypes) && route.contentTypes.some(type => /application\/json/i.test(type));

  if (parameter && acceptsJson && attack.payload !== null && attack.payload !== undefined) {
    let value = attack.payload;
    if (typeof value === 'string') {
      try { value = JSON.parse(value); } catch { /* keep scalar attack string */ }
    }
    const segments = String(parameter).split('.').filter(Boolean);
    if (segments.length > 1) {
      let nested = value;
      for (let index = segments.length - 1; index >= 0; index -= 1) nested = { [segments[index]]: nested };
      value = nested;
    }
    const parameterIsNested = segments.length > 1;
    return {
      method,
      path: parsed.pathname + parsed.search,
      parameter,
      body: JSON.stringify(parameterIsNested ? value : { [parameter]: value }),
      headers: { 'Content-Type': 'application/json' },
    };
  }

  if (method === 'GET') {
    if (
      parameter &&
      attack.payload !== null &&
      attack.payload !== undefined
    ) {
      parsed.searchParams.set(
        parameter,
        attack.payload
      );
    }

    return {
      method: 'GET',
      path:
        parsed.pathname +
        parsed.search,
      parameter,
      headers: {},
    };
  }

  if (
    parameter &&
    attack.payload !== null &&
    attack.payload !== undefined
  ) {
    return {
      method,
      path:
        parsed.pathname +
        parsed.search,
      body:
        `${encodeURIComponent(
          parameter
        )}=${encodeURIComponent(
          attack.payload
        )}`,
      parameter,
      headers: {
        'Content-Type':
          'application/x-www-form-urlencoded',
      },
    };
  }

  return {
    method,
    path:
      parsed.pathname +
      parsed.search,
    parameter: null,
    headers: {},
  };
}

function buildBaselineRequest(
  route
) {
  if (!route) {
    return null;
  }

  const parsed =
    new URL(route.url);

  return {
    method:
      String(
        route.method ||
        'GET'
      ).toUpperCase(),
    path:
      parsed.pathname +
      parsed.search,
    headers: {},
  };
}

module.exports = {
  selectParameter,
  buildProjectRequest,
  buildBaselineRequest,
};