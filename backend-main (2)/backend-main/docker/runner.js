/* eslint-disable no-undef */
'use strict';
const { resolveImage } = require('./images');

const crypto = require('crypto');
const http = require('http');
const https = require('https');

const {
  docker,
  getDockerTargetUrl,
} = require('./client');

const {
  SANDBOX_LIMITS,
  SANDBOX_TIMEOUT,
  REQUEST_TIMEOUT,
} = require('./config');

const {
  getAttackDefinition,
} = require('./attacks/catalog');

const {
  buildPayloadVariants,
} = require('./attacks/payloads');

const {
  chooseApplicableRoute,
} = require('./attacks/applicability');

const {
  buildProjectRequest,
  buildBaselineRequest,
} = require('./attacks/request-builder');

const {
  discoverRoutes,
  routesFromOpenApi,
  routeKey,
} = require('./discovery/routes');
const { discoverRoutesFromRuntime } = require('../runtime');

const {
  evaluateRuntimeEvidence,
} = require('./validation/runtime-evidence');

const TEST_ORIGIN =
  'https://sentinelai.invalid';

const MAX_RESPONSE_BYTES =
  1024 * 1024;

const MAX_DISCOVERY_PAGES =
  10;

const MAX_DISCOVERY_ROUTES =
  100;

const SAFE_SIMULATION_CONCURRENCY =
  8;

const PROJECT_VALIDATION_CONCURRENCY =
  Math.max(1, Math.min(3, Number(process.env.SENTINEL_PROJECT_CONCURRENCY) || 2));

const PROJECT_ACTIVE_MUTATIONS = false;

// Families needing identity/ownership semantics stay disabled without explicit trusted test context.
const PROJECT_CONTEXT_REQUIRED = new Set(['race_condition', 'business_logic', 'ssrf', 'request_smuggling', 'cache_poisoning']);

function createId(
  prefix = ''
) {
  return (
    prefix +
    crypto
      .randomBytes(6)
      .toString('hex')
  );
}

function asArray(
  value
) {
  return Array.isArray(
    value
  )
    ? value
    : [];
}

function demuxDockerLogBuffer(
  raw
) {
  const buffer =
    Buffer.isBuffer(
      raw
    )
      ? raw
      : Buffer.from(
          raw || ''
        );

  const stdout = [];
  const stderr = [];

  let offset = 0;
  let framed = false;

  while (
    offset + 8 <=
    buffer.length
  ) {
    const streamType =
      buffer[offset];

    const validHeader =
      (
        streamType === 0 ||
        streamType === 1 ||
        streamType === 2
      ) &&
      buffer[offset + 1] === 0 &&
      buffer[offset + 2] === 0 &&
      buffer[offset + 3] === 0;

    if (
      !validHeader
    ) {
      break;
    }

    const length =
      buffer.readUInt32BE(
        offset + 4
      );

    const start =
      offset + 8;

    const end =
      start + length;

    if (
      end >
      buffer.length
    ) {
      break;
    }

    framed =
      true;

    const payload =
      buffer.subarray(
        start,
        end
      );

    if (
      streamType === 2
    ) {
      stderr.push(
        payload
      );
    } else {
      stdout.push(
        payload
      );
    }

    offset =
      end;
  }

  if (
    !framed
  ) {
    return {
      stdout:
        buffer.toString(
          'utf8'
        ),

      stderr:
        '',
    };
  }

  if (
    offset <
    buffer.length
  ) {
    stdout.push(
      buffer.subarray(
        offset
      )
    );
  }

  return {
    stdout:
      Buffer.concat(
        stdout
      ).toString(
        'utf8'
      ),

    stderr:
      Buffer.concat(
        stderr
      ).toString(
        'utf8'
      ),
  };
}

function hostRequest(
  targetUrl,
  requestInfo = {}
) {
  return new Promise(
    (
      resolve,
      reject
    ) => {
      const url =
        new URL(
          requestInfo.path ||
          '/',
          targetUrl
        );

      const transport =
        url.protocol ===
        'https:'
          ? https
          : http;

      const body =
        requestInfo.body ===
          undefined ||
        requestInfo.body ===
          null
          ? null
          : String(
              requestInfo.body
            );

      const headers = {
        ...(
          requestInfo.headers ||
          {}
        ),
      };

      if (
        requestInfo.path === '/__sentinelai/record' &&
        requestInfo.method === 'POST'
      ) headers['X-SentinelAI-Fixture-Key'] = 'sentinelai-fixture-v1';

      const hasContentLength =
        Object
          .keys(
            headers
          )
          .some(
            key =>
              key
                .toLowerCase() ===
              'content-length'
          );

      if (
        body !== null &&
        !hasContentLength
      ) {
        headers[
          'Content-Length'
        ] =
          Buffer.byteLength(
            body
          );
      }

      const req =
        transport.request(
          {
            hostname:
              url.hostname,

            port:
              url.port ||
              (
                url.protocol ===
                'https:'
                  ? 443
                  : 80
              ),

            method:
              requestInfo.method ||
              'GET',

            path:
              url.pathname +
              url.search,

            headers,

            timeout:
              REQUEST_TIMEOUT,
          },

          res => {
            const chunks = [];
            let size = 0;

            res.on(
              'data',
              chunk => {
                if (
                  size >=
                  MAX_RESPONSE_BYTES
                ) {
                  return;
                }

                const remaining =
                  MAX_RESPONSE_BYTES -
                  size;

                const safeChunk =
                  chunk.length >
                  remaining
                    ? chunk.subarray(
                        0,
                        remaining
                      )
                    : chunk;

                chunks.push(
                  safeChunk
                );

                size +=
                  safeChunk.length;
              }
            );

            res.on(
              'end',
              () => {
                resolve({
                  statusCode:
                    res.statusCode,

                  headers:
                    res.headers,

                  body:
                    Buffer.concat(
                      chunks
                    ).toString(
                      'utf8'
                    ),
                });
              }
            );
          }
        );

      req.on(
        'error',
        reject
      );

      req.on(
        'timeout',
        () => {
          req.destroy(
            new Error(
              'Request timed out'
            )
          );
        }
      );

      if (
        body !== null
      ) {
        req.write(
          body
        );
      }

      req.end();
    }
  );
}


function routesFromSourceFiles(files, targetUrl) {
  const origin = new URL(targetUrl).origin;
  const routes = new Map();
  const add = (method, rawPath) => {
    try {
      const url = new URL(rawPath, targetUrl);
      if (url.origin !== origin) return;
      const route = { method: String(method || 'GET').toUpperCase(), url: url.toString(), source: 'source-route', parameters: [...new Set(url.searchParams.keys())] };
      routes.set(routeKey(route), route);
    } catch { /* Ignore dynamically composed declarations. */ }
  };

  for (const file of Array.isArray(files) ? files : []) {
    const source = typeof file?.content === 'string' ? file.content.slice(0, 250_000) : '';
    const fileRouteRegexes = [
      /@(app|router)\.(get|post|put|patch|delete|options|head)\s*\(\s*["'`]([^"'`]+)["'`]/gi,
      /\b(?:app|router)\.(get|post|put|patch|delete|options|head)\s*\(\s*["'`]([^"'`]+)["'`]/gi,
      /\b(?:path|re_path)\s*\(\s*["'`]([^"'`]+)["'`]/gi,
    ];
    if (/\.py$/i.test(String(file.path || ''))) {
      for (const match of source.matchAll(fileRouteRegexes[0])) add(match[2].toUpperCase(), match[3]);
      for (const match of source.matchAll(fileRouteRegexes[2])) add('GET', match[1]);
    } else {
      for (const match of source.matchAll(fileRouteRegexes[1])) add(match[1], match[2]);
    }
  }
  return [...routes.values()].slice(0, MAX_DISCOVERY_ROUTES);
}

async function discoverProjectRoutes(
  targetUrl,
  sourceFiles = []
) {
  const origin =
    new URL(
      targetUrl
    ).origin;

  const queue = [new URL(targetUrl).toString()];

  const visited =
    new Set();

  const collected =
    new Map();
  let openApiDocument = null;
  for (const route of routesFromSourceFiles(sourceFiles, targetUrl)) {
    collected.set(routeKey(route), route);
  }

  for (const path of ['/robots.txt', '/sitemap.xml']) {
    try {
      const response = await hostRequest(targetUrl, { method: 'GET', path });
      if (response.statusCode < 200 || response.statusCode >= 300) continue;
      const text = response.body || '';
      const candidates = path.endsWith('robots.txt')
        ? Array.from(text.matchAll(/^\s*(?:Allow|Disallow):\s*(\/[^\s#]*)/gim), match => match[1])
        : Array.from(text.matchAll(/<loc>\s*([^<]+)\s*<\/loc>/gi), match => match[1].trim());
      for (const candidate of candidates.slice(0, MAX_DISCOVERY_ROUTES)) {
        const url = createAbsoluteUrl(candidate, targetUrl);
        if (url && sameOrigin(url, targetUrl) && !collected.has(`GET|${url}||[]`)) {
          const route = { method: 'GET', url, source: /sentinelai\/reset/i.test(url) ? 'sentinelai-reset' : path.endsWith('robots.txt') ? 'robots' : 'sitemap', parameters: [] };
          collected.set(routeKey(route), route);
          if (queue.length < MAX_DISCOVERY_ROUTES) queue.push(url);
        }
      }
    } catch { /* Optional route indexes; continue bounded discovery. */ }
  }

  try {
    const apiDocument = await hostRequest(targetUrl, {
      method: 'GET',
      path: '/openapi.json',
      headers: { Accept: 'application/json' },
    });
    if (apiDocument.statusCode >= 200 && apiDocument.statusCode < 300) {
      openApiDocument = JSON.parse(apiDocument.body || '{}');
      for (const route of routesFromOpenApi(openApiDocument, targetUrl, MAX_DISCOVERY_ROUTES)) {
        const key = routeKey(route);
        if (!collected.has(key)) collected.set(key, route);
      }
    }
  } catch {
    // OpenAPI is optional; continue with same-origin HTML discovery.
  }

  try {
    const runtimeResponse = await hostRequest(targetUrl, { method: 'GET', path: targetUrl, headers: { Accept: 'text/html,application/xhtml+xml' } });
    for (const route of discoverRoutesFromRuntime(runtimeResponse, targetUrl)) {
      const key = routeKey(route);
      if (!collected.has(key)) collected.set(key, route);
      if (route.method === 'GET' && queue.length < MAX_DISCOVERY_ROUTES) queue.push(route.url);
    }
  } catch { /* Runtime root crawl below still proceeds. */ }


  while (
    queue.length > 0 &&
    visited.size <
      MAX_DISCOVERY_PAGES &&
    collected.size <
      MAX_DISCOVERY_ROUTES
  ) {
    const pageUrl =
      queue.shift();

    if (
      visited.has(
        pageUrl
      )
    ) {
      continue;
    }

    let parsed;

    try {
      parsed =
        new URL(
          pageUrl
        );
    } catch {
      continue;
    }

    if (
      parsed.origin !==
      origin
    ) {
      continue;
    }

    visited.add(
      pageUrl
    );

    let response;

    try {
      response =
        await hostRequest(
          targetUrl,
          {
            method:
              'GET',

            path:
              pageUrl,

            headers:
              {},
          }
        );
    } catch {
      continue;
    }

    const routes =
      discoverRoutes(
        response.body,
        pageUrl,
        {
          maxRoutes:
            MAX_DISCOVERY_ROUTES,
          openApiDocument,
          includeRoot: response.statusCode >= 200 && response.statusCode < 400 && !/cannot get \/|cannot (?:get|post|put|delete)\b/i.test(response.body || ''),
        }
      );

    for (
      const route of routes
    ) {
      const key =
        routeKey(
          route
        );

      if (
        !collected.has(
          key
        )
      ) {
        collected.set(
          key,
          route
        );
      }

      if (
        route.method ===
        'GET' &&
        route.source !== 'root' &&
        route.source !== 'openapi'
      ) {
        try {
          const candidate =
            new URL(
              route.url
            );

          if (
            candidate.origin ===
              origin &&
            !visited.has(
              candidate.toString()
            ) &&
            queue.length <
              MAX_DISCOVERY_ROUTES
          ) {
            queue.push(
              candidate.toString()
            );
          }
        } catch {
          // Ignore malformed discovered URLs.
        }
      }

      if (
        collected.size >=
        MAX_DISCOVERY_ROUTES
      ) {
        break;
      }
    }
  }

  if (
    collected.size ===
    0
  ) {
    const root = {
      method:
        'GET',

      url:
        targetUrl,

      source:
        'root',

      parameters:
        [],
    };

    collected.set(
      routeKey(
        root
      ),
      root
    );
  }

  const enrichedRoutes = discoverRoutes('', targetUrl, {
    maxRoutes: MAX_DISCOVERY_ROUTES,
    openApiDocument,
    includeRoot: false,
  });
  const enrichedByKey = new Map(enrichedRoutes.map(route => [routeKey(route), route]));
  for (const [key, route] of collected) {
    if (!enrichedByKey.has(key)) enrichedByKey.set(key, route);
  }
  const discovered = Array.from(enrichedByKey.values()).slice(0, MAX_DISCOVERY_ROUTES);
  return discovered;
}

function simulationRequest(
  attackType,
  payload
) {
  const encoded =
    encodeURIComponent(
      payload ||
      ''
    );

  switch (
    attackType
  ) {
    case 'sqli':
      return {
        method:
          'GET',

        path:
          `/fixture/sqli?q=${encoded}`,

        headers:
          {},
      };

    case 'nosqli':
      return {
        method:
          'GET',

        path:
          `/fixture/nosqli?query=${encoded}`,

        headers:
          {},
      };

    case 'cmdi':
      return {
        method:
          'GET',

        path:
          `/fixture/cmdi?host=${encoded}`,

        headers:
          {},
      };

    case 'code_injection':
      return {
        method:
          'GET',

        path:
          `/fixture/code-injection?code=${encoded}`,

        headers:
          {},
      };

    case 'ssti':
      return {
        method:
          'GET',

        path:
          `/fixture/ssti?template=${encoded}`,

        headers:
          {},
      };

    case 'ldap_injection':
      return {
        method:
          'GET',

        path:
          `/fixture/ldap?user=${encoded}`,

        headers:
          {},
      };

    case 'xpath_injection':
      return {
        method:
          'GET',

        path:
          `/fixture/xpath?user=${encoded}`,

        headers:
          {},
      };

    case 'xxe':
      return {
        method:
          'POST',

        path:
          '/fixture/xxe',

        headers: {
          'Content-Type':
            'application/xml',
        },

        body:
          '<request><value>SENTINELAI_XXE_CANARY</value></request>',
      };

    case 'prototype_pollution':
      return {
        method:
          'GET',

        path:
          '/fixture/prototype-pollution',

        headers:
          {},
      };

    case 'insecure_deserialization':
      return {
        method:
          'POST',

        path:
          '/fixture/deserialization',

        headers: {
          'Content-Type':
            'application/json',
        },

        body:
          JSON.stringify({
            serialized:
              'SENTINELAI_DESERIALIZATION_CANARY',
          }),
      };

    case 'path_traversal':
      return {
        method:
          'GET',

        path:
          `/fixture/path-traversal?file=${encoded}`,

        headers:
          {},
      };

    case 'lfi':
      return {
        method:
          'GET',

        path:
          `/fixture/lfi?file=${encoded}`,

        headers:
          {},
      };

    case 'file_upload':
      return {
        method:
          'POST',

        path:
          '/fixture/file-upload',

        headers: {
          'Content-Type':
            'application/json',
        },

        body:
          JSON.stringify({
            filename:
              'sentinelai-canary.txt',

            content:
              'SENTINELAI_UPLOAD_CANARY',
          }),
      };

    case 'auth_bypass':
      return {
        method:
          'GET',

        path:
          '/fixture/auth-bypass/admin',

        headers:
          {},
      };

    case 'idor':
      return {
        method:
          'GET',

        path:
          '/fixture/idor/object/2',

        headers: {
          'X-Sentinel-User':
            'user-1',
        },
      };

    case 'jwt':
      return {
        method:
          'GET',

        path:
          '/fixture/jwt',

        headers: {
          Authorization:
            'Bearer SENTINELAI_INVALID_TOKEN',
        },
      };

    case 'csrf':
      return {
        method:
          'POST',

        path:
          '/fixture/csrf',

        headers: {
          'Content-Type':
            'application/x-www-form-urlencoded',

          Cookie:
            'sentinel_session=synthetic-session',
        },

        body:
          'action=change-email',
      };

    case 'mass_assignment':
      return {
        method:
          'POST',

        path:
          '/fixture/mass-assignment',

        headers: {
          'Content-Type':
            'application/json',
        },

        body:
          JSON.stringify({
            displayName:
              'sentinel',

            role:
              'administrator',
          }),
      };

    case 'race_condition':
      return {
        method:
          'GET',

        path:
          '/fixture/race-condition',

        headers:
          {},
      };

    case 'business_logic':
      return {
        method:
          'GET',

        path:
          '/fixture/business-logic',

        headers:
          {},
      };

    case 'xss':
      return {
        method:
          'GET',

        path:
          `/fixture/xss?input=${encoded}`,

        headers:
          {},
      };

    case 'open_redirect':
      return {
        method:
          'GET',

        path:
          '/fixture/open-redirect?next=https%3A%2F%2Fexample.invalid',

        headers:
          {},
      };

    case 'ssrf':
      return {
        method:
          'GET',

        path:
          '/fixture/ssrf',

        headers:
          {},
      };

    case 'host_header_injection':
      return {
        method:
          'GET',

        path:
          '/fixture/host-header',

        headers: {
          'X-Forwarded-Host':
            'sentinelai.invalid',
        },
      };

    case 'websocket_security':
      return {
        method:
          'GET',

        path:
          '/fixture/websocket-security',

        headers:
          {},
      };

    case 'graphql_security':
      return {
        method:
          'POST',

        path:
          '/fixture/graphql',

        headers: {
          'Content-Type':
            'application/json',
        },

        body:
          JSON.stringify({
            query:
              '{ sentinelSyntheticField }',
          }),
      };

    case 'cors':
      return {
        method:
          'GET',

        path:
          '/fixture/cors',

        headers: {
          Origin:
            TEST_ORIGIN,
        },
      };

    case 'security_headers':
      return {
        method:
          'GET',

        path:
          '/fixture/security-headers',

        headers:
          {},
      };

    case 'cookie_security':
      return {
        method:
          'GET',

        path:
          '/fixture/cookie-security',

        headers:
          {},
      };

    case 'unsafe_http_methods':
      return {
        method:
          'OPTIONS',

        path:
          '/fixture/unsafe-methods',

        headers:
          {},
      };

    case 'request_smuggling':
      return {
        method:
          'GET',

        path:
          '/fixture/request-smuggling',

        headers:
          {},
      };

    case 'cache_poisoning':
      return {
        method:
          'GET',

        path:
          '/fixture/cache-poisoning',

        headers: {
          'X-Forwarded-Host':
            'sentinelai.invalid',
        },
      };

    case 'sensitive_data':
      return {
        method:
          'GET',

        path:
          '/fixture/sensitive-data',

        headers:
          {},
      };

    case 'debug_exposure':
      return {
        method:
          'GET',

        path:
          '/fixture/debug-exposure',

        headers:
          {},
      };

    case 'directory_listing':
      return {
        method:
          'GET',

        path:
          '/fixture/directory-listing/',

        headers:
          {},
      };

    default:
      return null;
  }
}

function sourceFinding(
  findings,
  plan
) {
  return (
    asArray(
      findings
    ).find(
      finding =>
        finding?.id ===
        plan?.findingId
    ) ||
    null
  );
}

function preparedAttack({
  plan,
  payload = null,
  route = null,
  request,
  baselineRequest = null,
}) {
  const definition =
    getAttackDefinition(
      plan.attackType
    );

  return {
    id:
      createId(
        'atk-'
      ),

    findingId:
      plan.findingId ||
      null,

    source:
      plan.source ||
      'runtime',

    attackType:
      plan.attackType,

    attackFamily:
      plan.attackFamily ||
      definition?.family ||
      null,

    attackName:
      plan.attackName ||
      definition?.name ||
      plan.attackType,

    validator:
      plan.validator ||
      definition?.validator ||
      'custom',

    activeProbe:
      definition?.activeProbe !==
      false,


    payload,

    selectedRoute:
      route,

    request,

    baselineRequest,
  };
}

function notApplicableAttack(
  plan,
  rationale
) {
  const testedReason = String(rationale || '')
    .replace(/; this check was not attempted/gi, '')
    .replace(/; it was not attempted/gi, '')
    .replace(/; no valid proof can be made without that context/gi, '')
    .replace(/; no safe, meaningful request was made/gi, '');
  const timestamp =
    new Date()
      .toISOString();

  const definition =
    getAttackDefinition(
      plan.attackType
    );

  return {
    id:
      createId(
        'atk-'
      ),

    findingId:
      plan.findingId ||
      null,

    source:
      plan.source ||
      'runtime',

    tool:
      plan.validator ||
      definition?.validator ||
      'custom',

    attackType:
      plan.attackType,

    attackFamily:
      plan.attackFamily ||
      definition?.family ||
      null,

    attackName:
      plan.attackName ||
      definition?.name ||
      plan.attackType,

    runtimeVerdict:
      'not_tested',

    execution:
      'not_tested',

    attempted:
      false,

    status:
      'not_tested',

    executed:
      false,

    confidence:
      0,

    rationale:
      `Not tested: ${testedReason}`,

    payload:
      null,

    startedAt:
      timestamp,

    finishedAt:
      timestamp,

    evidence: [
      {
        id:
          createId(
            'ev-'
          ),

        type:
          'log',

        timestamp,

        source:
          'runtime-applicability',

        content:
          rationale,
      },
    ],
  };
}

function prepareSimulation(
  findings,
  plans
) {
  const prepared = [];
  const skipped = [];

  for (
    const plan of
    asArray(
      plans
    )
  ) {
    const definition =
      getAttackDefinition(
        plan.attackType
      );

    if (
      !definition
    ) {
      skipped.push(
        notApplicableAttack(
          plan,
          'No catalog definition exists for this attack type.'
        )
      );

      continue;
    }

    const finding =
      sourceFinding(
        findings,
        plan
      );

    const payloads =
      buildPayloadVariants(
        finding,
        plan.attackType
      );

    const variants =
      payloads.length > 0
        ? payloads
        : [
            null,
          ];

    for (
      const payload of
      variants
    ) {
      const request =
        simulationRequest(
          plan.attackType,
          payload
        );

      if (
        !request
      ) {
        skipped.push(
          notApplicableAttack(
            plan,
            `No Safe Simulation fixture request exists for ${plan.attackType}.`
          )
        );

        continue;
      }

      prepared.push(
        preparedAttack({
          plan,
          payload,
          route:
            null,
          request,
          baselineRequest:
            null,
        })
      );
    }
  }

  return {
    prepared,
    skipped,
  };
}

function rootRoute(
  routes
) {
  return asArray(routes).find(route => route.source === 'root' && route.method === 'GET') || null;
}

function sameOrigin(value, targetUrl) {
  try { return new URL(value, targetUrl).origin === new URL(targetUrl).origin; }
  catch { return false; }
}

function routeForAttack(attackType, routes, finding, targetUrl) {
  const sourceRoute = finding ? buildSourceFindingRoute(finding, targetUrl || routes[0]?.url) : null;
  if (sourceRoute && !['GET', 'HEAD', 'OPTIONS'].includes(sourceRoute.method)) return null;
  if (sourceRoute && !sameOrigin(sourceRoute.url, targetUrl)) return null;
  if (sourceRoute) return sourceRoute;
  if (!targetUrl) return null;
  const routeHints = {
    idor: ['idor', 'object'], jwt: ['jwt'], csrf: ['csrf'], ssrf: ['ssrf'],
    host_header_injection: ['redirect', 'reset', 'host'], websocket_security: ['websocket', 'ws'], graphql_security: ['graphql'],
    file_upload: ['upload', 'file'], cache_poisoning: ['cache'], xxe: ['xxe', 'xml'], prototype_pollution: ['prototype'],
    insecure_deserialization: ['deserialization'], race_condition: ['race'], business_logic: ['business'], mass_assignment: ['mass', 'profile'],
  }[attackType] || [];
  const hinted = routes.find(route => routeHints.length && route.source !== 'root' && route.source !== 'sentinelai-reset' && route.url.toLowerCase() !== targetUrl?.toLowerCase() && routeHints.some(hint => route.url.toLowerCase().includes(hint)));
  if (hinted && ['GET', 'HEAD', 'OPTIONS'].includes(String(hinted.method || 'GET').toUpperCase()) && sameOrigin(hinted.url, targetUrl)) return hinted;
  if (['cors', 'security_headers', 'debug_exposure', 'sensitive_data', 'directory_listing', 'unsafe_http_methods', 'cookie_security'].includes(attackType)) return rootRoute(routes) || fallbackRuntimeRoute(targetUrl);

  if (['xxe', 'prototype_pollution', 'insecure_deserialization', 'file_upload', 'idor', 'jwt', 'csrf', 'mass_assignment', 'websocket_security', 'graphql_security'].includes(attackType)) return null;
  const selected = chooseApplicableRoute(attackType, routes.filter(route => ['GET', 'HEAD', 'OPTIONS'].includes(String(route.method || 'GET').toUpperCase()) && sameOrigin(route.url, targetUrl)), { allowMutationMethods: PROJECT_ACTIVE_MUTATIONS });
  if (!selected) return null;
  if (selected.source === 'root' && routes.some(route => route.source === 'openapi' || route.source === 'form' || route.source === 'javascript-fetch' || route.source === 'javascript-axios')) {
    const applicationRoute = routes.find(route => route.source !== 'root' && route.source !== 'robots' && route.source !== 'sitemap');
    if (applicationRoute) return applicationRoute;
  }
  const needsInput = ['sqli', 'nosqli', 'cmdi', 'code_injection', 'ssti', 'ldap_injection', 'xpath_injection', 'path_traversal', 'lfi', 'xss', 'open_redirect'].includes(attackType);
  return needsInput && !selected.parameters?.length ? null : selected;
}

function passiveRequest(
  plan,
  route
) {
  if (
    !route
  ) {
    return null;
  }

  const parsed =
    new URL(
      route.url
    );


  if (
    plan.attackType ===
    'unsafe_http_methods'
  ) {
    return {
      method:
        'OPTIONS',

      path:
        parsed.pathname +
        parsed.search,

      headers:
        {},
    };
  }

  return {
    method:
      'GET',

    path:
      parsed.pathname +
      parsed.search,

    headers:
      {},
  };
}

function specialProjectRequest(
  plan,
  route
) {
  if (
    !route
  ) {
    return null;
  }

  const parsed =
    new URL(
      route.url
    );

  if (
    plan.attackType ===
    'cors'
  ) {
    return {
      method:
        'GET',

      path:
        parsed.toString(),

      headers: {
        Origin: TEST_ORIGIN,
      },
    };
  }


  if (['security_headers', 'debug_exposure', 'sensitive_data', 'directory_listing'].includes(plan.attackType)) {
    return { method: 'GET', path: parsed.toString(), headers: {} };
  }

  if (plan.attackType === 'unsafe_http_methods') {
    return { method: 'OPTIONS', path: parsed.toString(), headers: {} };
  }

  if (plan.attackType === 'cookie_security') return { method: 'GET', path: parsed.toString(), headers: {} };

  if (plan.attackType === 'cache_poisoning') return { method: 'GET', path: parsed.pathname + parsed.search, headers: { 'X-Forwarded-Host': 'sentinelai.invalid' } };
  if (plan.attackType === 'host_header_injection') return { method: 'GET', path: parsed.pathname + parsed.search, headers: { Host: 'sentinelai.invalid', 'X-Forwarded-Host': 'sentinelai.invalid' } };
  if (plan.attackType === 'csrf') return { method: 'POST', path: parsed.pathname + parsed.search, headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: 'sentinel_session=synthetic-session', Origin: TEST_ORIGIN }, body: 'action=change-email' };
  if (plan.attackType === 'idor') return { method: 'GET', path: parsed.pathname + parsed.search, headers: { 'X-Sentinel-User': 'user-1' } };
  if (plan.attackType === 'jwt') return { method: 'GET', path: parsed.pathname + parsed.search, headers: { Authorization: 'Bearer SENTINELAI_INVALID_TOKEN' } };
  if (plan.attackType === 'xxe') return { method: 'POST', path: parsed.pathname + parsed.search, headers: { 'Content-Type': 'application/xml' }, body: '<request><value>SENTINELAI_XXE_CANARY</value></request>' };
  if (plan.attackType === 'prototype_pollution') return { method: 'GET', path: parsed.pathname + parsed.search, headers: {} };
  if (plan.attackType === 'mass_assignment') return { method: 'POST', path: parsed.pathname + parsed.search, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ displayName: 'sentinel', role: 'administrator' }) };
  if (plan.attackType === 'file_upload') return { method: 'POST', path: parsed.pathname + parsed.search, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ filename: 'sentinelai-canary.txt', content: 'SENTINELAI_UPLOAD_CANARY' }) };
  if (plan.attackType === 'request_smuggling') return { method: 'GET', path: parsed.pathname + parsed.search, headers: { 'X-SentinelAI-Validation': 'request-smuggling-safe-baseline' } };
  if (plan.attackType === 'insecure_deserialization') return { method: 'POST', path: parsed.pathname + parsed.search, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ serialized: 'SENTINELAI_DESERIALIZATION_CANARY' }) };
  if (plan.attackType === 'websocket_security') return { method: 'GET', path: parsed.pathname + parsed.search, headers: { Upgrade: 'websocket', Connection: 'Upgrade', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'c2VudGluZWxhaS1jYW5hcnk=' } };
  if (plan.attackType === 'graphql_security') return { method: 'POST', path: parsed.pathname + parsed.search, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ query: '{ __typename }' }) };
  if (plan.attackType === 'race_condition' || plan.attackType === 'business_logic') return { method: 'GET', path: parsed.pathname + parsed.search, headers: { 'X-SentinelAI-Validation': plan.attackType } };
  if (plan.attackType === 'ssrf') return { method: 'GET', path: parsed.pathname + parsed.search, headers: { 'X-SentinelAI-Callback-Canary': 'sentinelai.invalid' } };

  if (
    plan.attackType ===
    'auth_bypass'
  ) {
    return {
      method:
        'GET',

      path:
        parsed.pathname +
        parsed.search,

      headers:
        {},
    };
  }

  return null;
}

function buildSourceFindingRoute(finding, targetUrl) {
  const path = String(finding?.route || finding?.endpoint || finding?.url || finding?.path || '').trim();
  if (!path.startsWith('/') && !/^[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*\.js:\d+$/.test(path)) return null;
  const routePath = path.startsWith('/') ? path : '/';
  let base;
  let url;
  try { base = new URL(targetUrl); url = new URL(routePath, base); } catch { return null; }
  if (url.origin !== base.origin) return null;
  const parameters = Array.isArray(finding?.parameters) ? finding.parameters.map(String) : [];
  const inferred = [...String(finding?.explanation || finding?.type || '').matchAll(/(?:parameter|field|input)\s+["'`]?([a-zA-Z_][\w.-]*)/gi)].map(match => match[1]);
  return { method: String(finding?.method || 'GET').toUpperCase(), url: url.toString(), source: 'source-finding', parameters: [...new Set([...parameters, ...url.searchParams.keys(), ...inferred])] };
}

function fallbackRuntimeRoute(targetUrl) {
  const base = new URL(targetUrl);
  return { method: 'GET', url: base.toString(), source: 'root', parameters: [...base.searchParams.keys()] };
}

function prepareProject(
  findings,
  plans,
  routes,
  targetUrl
) {
  const prepared = [];
  const skipped = [];

  if (!routes.length) {
    routes.push(fallbackRuntimeRoute(targetUrl || 'http://127.0.0.1/'));
  }

  for (
    const plan of
    asArray(
      plans
    )
  ) {
    const definition =
      getAttackDefinition(
        plan.attackType
      );

    if (
      !definition
    ) {
      skipped.push(
        notApplicableAttack(
          plan,
          'The attack definition is missing from the SentinelAI catalog.'
        )
      );

      continue;
    }


    const finding =
      sourceFinding(
        findings,
        plan
      );

    const requiredContextMissing = PROJECT_CONTEXT_REQUIRED.has(plan.attackType) && !sourceFinding(findings, plan);
    if (requiredContextMissing) {
      skipped.push({ ...notApplicableAttack(plan, `${definition.name} requires application-specific state, identity, or callback context.`), attempted: false });
      continue;
    }

    if (['race_condition', 'business_logic', 'ssrf', 'request_smuggling', 'cache_poisoning'].includes(plan.attackType)) {
      skipped.push({ ...notApplicableAttack(plan, `${definition.name} requires application-specific state or a callback.`), attempted: false });
      continue;
    }


    if (['auth_bypass', 'security_headers', 'cookie_security', 'unsafe_http_methods', 'cors', 'sensitive_data', 'debug_exposure', 'directory_listing'].includes(plan.attackType) || (definition.activeProbe === false && !['path_traversal', 'lfi'].includes(plan.attackType) && !PROJECT_CONTEXT_REQUIRED.has(plan.attackType)) || ['request_smuggling', 'cache_poisoning'].includes(plan.attackType)) {
      const route = routeForAttack(plan.attackType, routes, finding, targetUrl);

      const request = specialProjectRequest(plan, route) || passiveRequest(plan, route);

      if (
        !request
      ) {
        skipped.push({ ...notApplicableAttack(plan, `${definition.name} requires a compatible endpoint; none was discovered.`), attempted: false });

        continue;
      }

      prepared.push(
        preparedAttack({
          plan,
          route,
          request,
        })
      );

      continue;
    }

    const route = routeForAttack(plan.attackType, routes, finding, targetUrl);

    if (
      !route
    ) {
      const root = rootRoute(routes);
      const inputAttackTypes = ['sqli', 'nosqli', 'cmdi', 'code_injection', 'ssti', 'ldap_injection', 'xpath_injection', 'path_traversal', 'lfi', 'xss', 'open_redirect'];
      const fallbackRoute = inputAttackTypes.includes(plan.attackType) && root
        ? { ...root, parameters: ['sentinelai_probe'] }
        : null;
      if (!fallbackRoute) {
        skipped.push({ ...notApplicableAttack(plan, `${definition.name} requires an application route or input; none was discovered, so no safety conclusion can be drawn.`), attempted: false });
        continue;
      }
      const payloads = buildPayloadVariants(finding, plan.attackType);
      if (!payloads.length) {
        skipped.push({ ...notApplicableAttack(plan, `${definition.name} has no safe test payload implemented.`), attempted: false });
        continue;
      }
      for (const payload of payloads) {
        prepared.push(preparedAttack({ plan, finding, payload, route: fallbackRoute, request: buildProjectRequest({ ...plan, payload }, fallbackRoute), baselineRequest: buildBaselineRequest(fallbackRoute) }));
      }

      continue;
    }

    let special = specialProjectRequest(plan, route);
    if (['cors', 'security_headers', 'cookie_security', 'unsafe_http_methods', 'sensitive_data', 'debug_exposure', 'directory_listing'].includes(plan.attackType) && !special) special = passiveRequest(plan, route);

    if (special) {
      prepared.push(preparedAttack({ plan, route, request: special, baselineRequest: buildBaselineRequest(route) }));

      continue;
    }

    let payloads =
      buildPayloadVariants(
        finding,
        plan.attackType
      );

    if (payloads.length === 0 && ['path_traversal', 'lfi'].includes(plan.attackType)) payloads = ['sentinelai-canary.txt'];

    if (
      payloads.length ===
      0
    ) {
      skipped.push({ ...notApplicableAttack(plan, 'No safe runtime payload is implemented for this class; no security conclusion can be drawn.'), attempted: false });

      continue;
    }

    for (
      const payload of
      payloads
    ) {
      const request =
        buildProjectRequest(
          {
            attackType:
              plan.attackType,

            payload,
          },
          route
        );

      if (
        !request
      ) {
        continue;
      }

      prepared.push(
        preparedAttack({
          plan,
          payload,
          route,
          request,

          baselineRequest:
            buildBaselineRequest(
              route
            ),
        })
      );
    }
  }

  return {
    prepared,
    skipped,
  };
}

function buildAttackerScript(
  attacks,
  targetUrl,
  attackConcurrency,
  projectValidation = false
) {
  const boundedAttacks = projectValidation
    ? attacks.filter(attack => ['GET', 'HEAD', 'OPTIONS'].includes(String(attack.request?.method || 'GET').toUpperCase()))
    : attacks;
  return `
'use strict';

const http =
  require('http');

const https =
  require('https');

const attacks =
  ${JSON.stringify(boundedAttacks)};

const targetUrl =
  ${JSON.stringify(targetUrl)};

const requestTimeout =
  ${JSON.stringify(REQUEST_TIMEOUT)};

const maxResponseBytes =
  ${JSON.stringify(MAX_RESPONSE_BYTES)};

const attackConcurrency =
  ${JSON.stringify(attackConcurrency)};

global.__SENTINEL_PROJECT_READ_ONLY = ${JSON.stringify(projectValidation)};

const proxyTargetUrl =
  ${JSON.stringify(projectValidation ? targetUrl.replace('localhost', 'host.docker.internal').replace('127.0.0.1', 'host.docker.internal') : targetUrl)};

function normalizeAttackRequest(request) {
  if (!request || !request.path) return request;
  if (${JSON.stringify(projectValidation)}) {
    const parsed = new URL(request.path, targetUrl);
    return { ...request, path: parsed.pathname + parsed.search };
  }
  if (request.path.startsWith('http://') || request.path.startsWith('https://')) return request;
  return { ...request, path: new URL(request.path, targetUrl).toString() };
}

function hasHeader(
  headers,
  name
) {
  const normalized =
    String(
      name
    ).toLowerCase();

  return Object
    .keys(
      headers ||
      {}
    )
    .some(
      key =>
        key.toLowerCase() ===
        normalized
    );
}

function executeRequest(
  requestInfo
) {
  if (global.__SENTINEL_PROJECT_READ_ONLY === true && !['GET', 'HEAD', 'OPTIONS'].includes(String(requestInfo.method || 'GET').toUpperCase())) {
    return Promise.reject(new Error('Request blocked by read-only Project Validation mode.'));
  }
  return new Promise(
    (
      resolve,
      reject
    ) => {
      const url = new URL(requestInfo.path || '/', proxyTargetUrl);
      if (url.origin !== new URL(proxyTargetUrl).origin) return reject(new Error('Cross-origin Project Validation request blocked.'));

      const transport =
        url.protocol ===
        'https:'
          ? https
          : http;

      const body =
        requestInfo.body ===
          undefined ||
        requestInfo.body ===
          null
          ? null
          : String(
              requestInfo.body
            );

      const headers = {
        ...(
          requestInfo.headers ||
          {}
        ),
      };

      if (
        body !== null &&
        !hasHeader(
          headers,
          'content-length'
        )
      ) {
        headers[
          'Content-Length'
        ] =
          Buffer.byteLength(
            body
          );
      }

      const req =
        transport.request(
          {
            hostname:
              url.hostname,

            port:
              url.port ||
              (
                url.protocol ===
                'https:'
                  ? 443
                  : 80
              ),

            method:
              requestInfo.method ||
              'GET',

            path:
              url.pathname +
              url.search,

            headers,

            timeout:
              requestTimeout,
          },

          res => {
            const chunks = [];
            let size = 0;

            res.on(
              'data',
              chunk => {
                if (
                  size >=
                  maxResponseBytes
                ) {
                  return;
                }

                const remaining =
                  maxResponseBytes -
                  size;

                const safeChunk =
                  chunk.length >
                  remaining
                    ? chunk.subarray(
                        0,
                        remaining
                      )
                    : chunk;

                chunks.push(
                  safeChunk
                );

                size +=
                  safeChunk.length;
              }
            );

            res.on(
              'end',
              () => {
                resolve({
                  statusCode:
                    res.statusCode,

                  headers:
                    res.headers,

                  body:
                    Buffer.concat(
                      chunks
                    ).toString(
                      'utf8'
                    ),
                });
              }
            );
          }
        );

      req.on(
        'error',
        reject
      );

      req.on(
        'timeout',
        () => {
          req.destroy(
            new Error(
              'Request timed out'
            )
          );
        }
      );

      if (
        body !== null
      ) {
        req.write(
          body
        );
      }

      req.end();
    }
  );
}

function requestEvidence(
  requestInfo
) {
  const url =
    new URL(
      requestInfo.url ||
      requestInfo.path ||
      '/',
      targetUrl
    ).toString();

  return {
    method:
      requestInfo.method ||
      'GET',

    url,

    headers:
      requestInfo.headers ||
      {},

    ...(
      requestInfo.body !==
        undefined &&
      requestInfo.body !==
        null
        ? {
            body:
              requestInfo.body,
          }
        : {}
    ),

    ...(
      requestInfo.parameter
        ? {
            parameter:
              requestInfo.parameter,
          }
        : {}
    ),
  };
}

async function executeAttack(
  attack
) {
  const startedAt =
    new Date()
      .toISOString();

  try {
    let baselineResponse =
      null;

    if (
      attack.baselineRequest
    ) {
      baselineResponse =
        await executeRequest(
          attack.baselineRequest
        );
    }

    const response =
      await executeRequest(
        normalizeAttackRequest(attack.request)
      );

    const recordResponse = (request, result) => {
      if (!projectValidation || !request || !result) return;
      hostRequest(targetUrl, {
        method: 'POST',
        path: '/__sentinelai/record',
        headers: { 'Content-Type': 'application/json', 'X-SentinelAI-Fixture-Key': 'sentinelai-fixture-v1' },
        body: JSON.stringify({ attackType: attack.attackType, method: request.method || 'GET', path: request.path || '/', statusCode: result.statusCode }),
      });
    };
    try {
      await recordResponse(attack.baselineRequest, baselineResponse);
      await recordResponse(attack.request, response);
    } catch { /* Optional test instrumentation must not change runtime verdict. */ }

    const finishedAt =
      new Date()
        .toISOString();

    return {
      id:
        attack.id,

      findingId:
        attack.findingId,

      source:
        attack.source,

      tool:
        attack.validator,

      attackType:
        attack.attackType,

      attackFamily:
        attack.attackFamily,

      attackName:
        attack.attackName,

      activeProbe:
        attack.activeProbe,

      target:
        targetUrl,

      status:
        'executed',

      attempted:
      true,

      payload:
        attack.payload,

      selectedRoute:
        attack.selectedRoute,

      request:
        requestEvidence(
          attack.request
        ),

      baselineRequest:
        attack.baselineRequest
          ? requestEvidence(
              attack.baselineRequest
            )
          : null,

      baselineResponse,

      response,

      startedAt,

      finishedAt,
    };
  } catch (
    error
  ) {
    const finishedAt =
      new Date()
        .toISOString();

    return {
      id:
        attack.id,

      findingId:
        attack.findingId,

      source:
        attack.source,

      tool:
        attack.validator,

      attackType:
        attack.attackType,

      attackFamily:
        attack.attackFamily,

      attackName:
        attack.attackName,

      activeProbe:
        attack.activeProbe,

      target:
        targetUrl,

      status:
        'failed',

      attempted:
        true,

      payload:
        attack.payload,

      selectedRoute:
        attack.selectedRoute,

      request:
        requestEvidence(
          attack.request
        ),

      baselineRequest:
        attack.baselineRequest
          ? requestEvidence(
              attack.baselineRequest
            )
          : null,

      startedAt,

      finishedAt,

      error:
        error instanceof Error
          ? error.message
          : String(
              error
            ),
    };
  }
}

async function runWithConcurrency(
  items,
  concurrency
) {
  if (
    !Array.isArray(
      items
    ) ||
    items.length ===
      0
  ) {
    return [];
  }

  const safeConcurrency =
    Math.max(
      1,
      Math.min(
        Number.isInteger(
          concurrency
        )
          ? concurrency
          : 1,
        items.length
      )
    );

  const results =
    new Array(
      items.length
    );

  let nextIndex =
    0;

  async function worker() {
    while (
      true
    ) {
      const index =
        nextIndex;

      nextIndex +=
        1;

      if (
        index >=
        items.length
      ) {
        return;
      }

      results[index] =
        await executeAttack(
          items[index]
        );
    }
  }

  await Promise.all(
    Array.from(
      {
        length:
          safeConcurrency,
      },
      () =>
        worker()
    )
  );

  return results;
}

async function main() {
  const results =
    await runWithConcurrency(
      attacks,
      attackConcurrency
    );

  process.stdout.write(
    '__SENTINEL_ATTACK_RESULT_START__'
  );

  process.stdout.write(
    JSON.stringify(
      results
    )
  );

  process.stdout.write(
    '__SENTINEL_ATTACK_RESULT_END__'
  );
}

main().catch(
  error => {
    console.error(
      error instanceof Error
        ? error.stack ||
          error.message
        : String(
            error
          )
    );

    process.exitCode =
      1;
  }
);
`;
}

async function createAttacker({
  networkName,
  containerName,
  script,
  projectValidation = false,
}) {
  const hostConfig = {
    UsernsMode: 'private',
    AutoRemove:
      false,

    Memory:
      SANDBOX_LIMITS.memory,

    NanoCpus:
      SANDBOX_LIMITS.nanoCpus,

    PidsLimit:
      SANDBOX_LIMITS.pidsLimit,

    NetworkMode:
      networkName,

    ...(
      projectValidation
        ? {
            ExtraHosts: [
              'host.docker.internal:host-gateway',
            ],
          }
        : {}
    ),

    CapDrop: [
      'ALL',
    ],

    SecurityOpt: [
      'no-new-privileges:true',
    ],

    ReadonlyRootfs:
      true,

    Tmpfs: {
      '/tmp':
        'rw,noexec,nosuid,size=16m',
    },
  };

  return docker.createContainer({
    Image:
      await resolveImage('runtime', process.env.SENTINEL_ATTACK_IMAGE),

    name:
      containerName,

    Cmd: [
      'node',
      '-e',
      script,
    ],

    HostConfig:
      hostConfig,
  });
}

async function executeContainer({
  networkName,
  containerName,
  attacks,
  targetUrl,
  projectValidation,
}) {
  const resolvedTarget =
    projectValidation
      ? getDockerTargetUrl(
          targetUrl
        )
      : targetUrl;

  const attackConcurrency =
    projectValidation
      ? PROJECT_VALIDATION_CONCURRENCY
      : SAFE_SIMULATION_CONCURRENCY;

  const script =
    buildAttackerScript(
      attacks,
      resolvedTarget,
      attackConcurrency,
      projectValidation
    );

  const container =
    await createAttacker({
      networkName,
      containerName,
      script,
      projectValidation,
    });

  await container.start();

  let timeoutId =
    null;

  const timeout =
    new Promise(
      (
        _,
        reject
      ) => {
        timeoutId =
          setTimeout(
            () => {
              reject(
                new Error(
                  'Attack container timed out.'
                )
              );
            },
            SANDBOX_TIMEOUT
          );
      }
    );

  let result;

  try {
    result =
      await Promise.race([
        container.wait(),
        timeout,
      ]);
  } finally {
    if (
      timeoutId !==
      null
    ) {
      clearTimeout(
        timeoutId
      );
    }
  }

  const rawLogs =
    await container.logs({
      stdout:
        true,

      stderr:
        true,
    });

  const {
    stdout,
    stderr,
  } =
    demuxDockerLogBuffer(
      rawLogs
    );

  const output =
    stdout.trim();

  const errorOutput =
    stderr.trim();

  if (
    result.StatusCode !==
    0
  ) {
    throw new Error(
      `Attack container failed: ${
        errorOutput ||
        output ||
        `exit code ${result.StatusCode}`
      }`
    );
  }

  if (
    errorOutput
  ) {
    console.log(
      '[sandbox] Attack stderr:',
      errorOutput
    );
  }

  const startMarker =
    '__SENTINEL_ATTACK_RESULT_START__';

  const endMarker =
    '__SENTINEL_ATTACK_RESULT_END__';

  const start =
    output.indexOf(
      startMarker
    );

  const end =
    output.indexOf(
      endMarker,
      start +
        startMarker.length
    );

  if (
    start === -1 ||
    end === -1 ||
    end <
      start
  ) {
    throw new Error(
      'Attack container returned invalid result markers.'
    );
  }

  const jsonText =
    output
      .slice(
        start +
          startMarker.length,
        end
      )
      .trim();

  let results;

  try {
    results =
      JSON.parse(
        jsonText
      );
  } catch (
    error
  ) {
    throw new Error(
      `Attack result JSON parsing failed: ${
        error instanceof Error
          ? error.message
          : String(
              error
            )
      }`,
      {
        cause:
          error,
      }
    );
  }

  if (
    !Array.isArray(
      results
    )
  ) {
    throw new Error(
      'Attack container returned an invalid attack result.'
    );
  }

  return {
    container,
    results,
  };
}

function legacyStatus(
  verdict
) {
  if (
    verdict ===
    'confirmed'
  ) {
    return 'success';
  }

  if (
    verdict ===
    'failed'
  ) {
    return 'failed';
  }

  return 'inconclusive';
}

function evidenceEntries(
  attack,
  evaluation
) {
  const evidence = [];

  if (
    attack.request?.url
  ) {
    evidence.push({
      id:
        createId(
          'ev-'
        ),

      type:
        'request',

      timestamp:
        attack.startedAt,

      source:
        attack.tool ||
        'runtime',

      content:
        `${
          attack.request.method ||
          'GET'
        } ${attack.request.url}`,
    });
  }

  if (
    attack.response
  ) {
    evidence.push({
      id:
        createId(
          'ev-'
        ),

      type:
        'response',

      timestamp:
        attack.finishedAt,

      source:
        'project-runtime',

      content:
        attack.response.body ||
        '',
    });
  }

  evidence.push({
    id:
      createId(
        'ev-'
      ),

    type:
      evaluation.verdict ===
      'confirmed'
        ? 'finding'
        : 'log',

    timestamp:
      attack.finishedAt,

    source:
      attack.tool ||
      'runtime-validation',

    content:
      evaluation.rationale,
  });

  return evidence;
}

function evaluateAttack(
  attack,
  projectValidation
) {
  if (
    attack.status ===
    'failed'
  ) {
    const rationale =
      attack.error ||
      'The runtime request failed.';

    return {
      ...attack,

      runtimeVerdict:
        'failed',

      confidence:
        100,

      rationale,

      evidence: [
        {
          id:
            createId(
              'ev-'
            ),

          type:
            'log',

          timestamp:
            attack.finishedAt,

          source:
            attack.tool ||
            'runtime',

          content:
            rationale,
        },
      ],
    };
  }


  const { detectSensitiveData } = require('./evidence');
  const responseExposures = detectSensitiveData(attack.response?.body || '');
  if (responseExposures.length) {
    attack = { ...attack, sensitiveData: responseExposures };
  }

  const evaluation =
    evaluateRuntimeEvidence(
      attack,
      attack.response,
      {
        simulation:
          !projectValidation,


        baselineResponse:
          attack.baselineResponse,

        route:
          attack.selectedRoute,

        projectValidation,

        routeUnavailable: projectValidation && !attack.selectedRoute,

        testOrigin:
          attack.attackType ===
          'cors'
            ? TEST_ORIGIN
            : null,
      }
    );

  const { normalizeEvidence } = require('./evidence');
  const [safeAttack] = normalizeEvidence([attack]);

  return {
    ...safeAttack,

    attempted: true,

    status:
      legacyStatus(
        evaluation.verdict
      ),

    runtimeVerdict:
      evaluation.verdict,

    confidence:
      evaluation.confidence,

    rationale:
      evaluation.rationale,

    evidence:
      evidenceEntries(
        attack,
        evaluation
      ),
  };
}

async function runAttacks({
  networkName,
  containerName,
  findings,
  plans,
  targetUrl,
  projectValidation = false,
}) {
  if (
    !targetUrl
  ) {
    throw new Error(
      'Target URL is required for runtime validation.'
    );
  }

  const safeFindings =
    asArray(
      findings
    );

  const safePlans =
    asArray(
      plans
    );

  const normalizedTargetUrl = projectValidation
    ? new URL(targetUrl).origin
    : targetUrl;

  let preparation;

  if (
    projectValidation
  ) {
    const routes = await discoverProjectRoutes(normalizedTargetUrl, safeFindings);
    const rootProbe = routes.find(route => route.source === 'root' && route.method === 'GET');
    if (rootProbe) {
      try {
        const response = await hostRequest(normalizedTargetUrl, { method: 'GET', path: rootProbe.url });
        const discoveredOpenApi = routes.some(route => route.source === 'openapi');
        const hasApplicationBehavior = response.statusCode !== 404 || discoveredOpenApi;
        if (!hasApplicationBehavior && !discoveredOpenApi) {
          const index = routes.indexOf(rootProbe);
          routes.splice(index, 1);
        }
      } catch { /* If root probe fails, preserve other independently discovered routes. */ }
    }
    preparation =
      prepareProject(
        safeFindings,
        safePlans,
        routes,
        normalizedTargetUrl
      );
  } else {
    preparation =
      prepareSimulation(
        safeFindings,
        safePlans
      );
  }

  if (
    preparation.prepared.length ===
    0
  ) {
    return {
      container:
        null,

      attacks:
        preparation.skipped.map(attack => ({ ...attack, attempted: false })),
    };
  }

  const execution =
    await executeContainer({
      networkName,
      containerName,
      attacks: preparation.prepared,
      targetUrl,
      projectValidation,
    });


  const evaluated =
    execution.results.map(attack => evaluateAttack(attack, projectValidation));

  return {
    container:
      execution.container,

    attacks: [
      ...evaluated.map(attack => ({ ...attack, attempted: true })),
      ...preparation.skipped.map(attack => ({ ...attack, attempted: false })),
    ],
  };
}

module.exports = {
  runAttacks,
  createAttacker,
  prepareProject,
  evaluateAttack,
  buildAttackerScript,
  routesFromSourceFiles,
  routeForAttack,
};