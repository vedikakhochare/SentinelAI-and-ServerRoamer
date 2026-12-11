'use strict';

function createAbsoluteUrl(
  value,
  targetUrl
) {
  try {
    return new URL(
      value,
      targetUrl
    ).toString();
  } catch {
    return null;
  }
}

function sameOrigin(
  value,
  targetUrl
) {
  try {
    const candidate =
      new URL(
        value,
        targetUrl
      );

    const target =
      new URL(targetUrl);

    return (
      candidate.protocol ===
        target.protocol &&
      candidate.hostname ===
        target.hostname &&
      candidate.port ===
        target.port
    );
  } catch {
    return false;
  }
}

function routeKey(route) {
  return [String(route?.method || 'GET').toUpperCase(), route?.url || '', (route?.parameters || []).slice().sort().join(','), JSON.stringify(route?.contentTypes || [])].join('|');
}

function queryParameters(url) {
  try {
    return Array.from(
      new URL(
        url
      ).searchParams.keys()
    );
  } catch {
    return [];
  }
}

function normalizeParameters(
  parameters
) {
  return Array.from(
    new Set(
      (
        Array.isArray(parameters)
          ? parameters
          : []
      )
        .filter(Boolean)
        .map(String)
    )
  );
}

function addRoute(
  routes,
  route
) {
  if (
    !route?.url
  ) {
    return;
  }

  const parameters =
    normalizeParameters([
      ...(
        route.parameters ||
        []
      ),
      ...queryParameters(
        route.url
      ),
    ]);

  routes.push({
    method:
      String(
        route.method ||
        'GET'
      ).toUpperCase(),
    url:
      route.url,
    source:
      route.source ||
      'unknown',
    parameters,
    ...(Array.isArray(route.contentTypes) ? { contentTypes: route.contentTypes } : {}),
    ...(Array.isArray(route.schemaParameterHints) ? { schemaParameterHints: route.schemaParameterHints } : {}),
  });
}

function discoverLinks(
  html,
  targetUrl,
  routes
) {
  const regex =
    /<a\b[^>]*href=["']([^"'#]+)["'][^>]*>/gi;

  let match;

  while (
    (
      match =
        regex.exec(html)
    ) !== null
  ) {
    const url =
      createAbsoluteUrl(
        match[1],
        targetUrl
      );

    if (
      url &&
      sameOrigin(
        url,
        targetUrl
      )
    ) {
      addRoute(
        routes,
        {
          method:
            'GET',
          url,
          source:
            'link',
          parameters:
            [],
        }
      );
    }
  }
}

function discoverForms(
  html,
  targetUrl,
  routes
) {
  const formRegex =
    /<form\b[^>]*>[\s\S]*?<\/form>/gi;

  let formMatch;

  while (
    (
      formMatch =
        formRegex.exec(html)
    ) !== null
  ) {
    const formHtml =
      formMatch[0];

    const actionMatch =
      formHtml.match(
        /\baction=["']([^"']*)["']/i
      );

    const methodMatch =
      formHtml.match(
        /\bmethod=["']([^"']+)["']/i
      );

    const url =
      createAbsoluteUrl(
        actionMatch
          ? actionMatch[1]
          : '/',
        targetUrl
      );

    if (
      !url ||
      !sameOrigin(
        url,
        targetUrl
      )
    ) {
      continue;
    }

    const parameters =
      [];

    const inputRegex =
      /<(?:input|textarea|select)\b[^>]*\bname=["']([^"']+)["'][^>]*>/gi;

    let inputMatch;

    while (
      (
        inputMatch =
          inputRegex.exec(
            formHtml
          )
      ) !== null
    ) {
      parameters.push(
        inputMatch[1]
      );
    }

    addRoute(
      routes,
      {
        method:
          methodMatch
            ? methodMatch[1]
                .toUpperCase()
            : 'GET',
        url,
        source:
          'form',
        parameters,
      }
    );
  }
}

function discoverFetchCalls(
  html,
  targetUrl,
  routes
) {
  const regex =
    /fetch\s*\(\s*["']([^"']+)["']/gi;

  let match;

  while (
    (
      match =
        regex.exec(html)
    ) !== null
  ) {
    const url =
      createAbsoluteUrl(
        match[1],
        targetUrl
      );

    if (
      url &&
      sameOrigin(
        url,
        targetUrl
      )
    ) {
      addRoute(
        routes,
        {
          method:
            'GET',
          url,
          source:
            'javascript-fetch',
          parameters:
            [],
        }
      );
    }
  }
}

function discoverAxiosCalls(
  html,
  targetUrl,
  routes
) {
  const regex =
    /axios\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']/gi;

  let match;

  while (
    (
      match =
        regex.exec(html)
    ) !== null
  ) {
    const url =
      createAbsoluteUrl(
        match[2],
        targetUrl
      );

    if (
      url &&
      sameOrigin(
        url,
        targetUrl
      )
    ) {
      addRoute(
        routes,
        {
          method:
            match[1]
              .toUpperCase(),
          url,
          source:
            'javascript-axios',
          parameters:
            [],
        }
      );
    }
  }
}

function deduplicateRoutes(
  routes
) {
  const unique = [];
  const seen =
    new Set();

  for (
    const route of routes
  ) {
    const key = routeKey(route);

    if (
      seen.has(key)
    ) {
      continue;
    }

    seen.add(key);
    unique.push(route);
  }

  return unique;
}

function discoverRoutes(
  body,
  targetUrl,
  options = {}
) {
  const {
    maxRoutes = 100,
    openApiDocument = null,
    includeRoot = true,
  } = options;

  const html =
    typeof body === 'string'
      ? body
      : '';

  const routes = [];

  discoverLinks(
    html,
    targetUrl,
    routes
  );

  discoverForms(
    html,
    targetUrl,
    routes
  );

  discoverFetchCalls(
    html,
    targetUrl,
    routes
  );

  discoverAxiosCalls(
    html,
    targetUrl,
    routes
  );

  if (includeRoot) {
    addRoute(routes, { method: 'GET', url: targetUrl, source: 'root', parameters: [] });
  }

  const openApiRoutes = routesFromOpenApi(openApiDocument, targetUrl, maxRoutes);
  for (const route of openApiRoutes) {
    addRoute(routes, route);
  }

  const uniqueRoutes = deduplicateRoutes(routes);
  const openApiByKey = new Map(openApiRoutes.map(route => [[route.method, route.url, (route.parameters || []).slice().sort().join(',')].join('|'), route]));
  for (const route of uniqueRoutes) {
    const key = [route.method, route.url, (route.parameters || []).slice().sort().join(',')].join('|');
    const openApiRoute = openApiByKey.get(key);
    if (openApiRoute && !route.contentTypes) route.contentTypes = openApiRoute.contentTypes;
  }
  return uniqueRoutes.slice(0, maxRoutes);
}

function routesFromOpenApi(document, targetUrl, maxRoutes = 100) {
  if (!document || typeof document !== 'object' || !document.paths || typeof document.paths !== 'object') return [];
  let target;
  try { target = new URL(targetUrl); } catch { return []; }
  const routes = [];
  for (const [path, pathItem] of Object.entries(document.paths)) {
    if (typeof path !== 'string' || !path.startsWith('/') || !pathItem || typeof pathItem !== 'object') continue;
    const concretePath = path.replace(/\{([^}]+)\}/g, (_match, name) => `sentinelai-${name}`);
    let url;
    try { url = new URL(concretePath, target); } catch { continue; }
    if (url.origin !== target.origin) continue;
    const pathParameters = Array.from(path.matchAll(/\{([^}]+)\}/g), match => match[1]);
    const operations = Object.entries(pathItem);
    for (const [method, operation] of operations) {
      const normalizedMethod = method.toUpperCase();
      if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'].includes(normalizedMethod)) continue;
      const operationParameters = Array.isArray(operation?.parameters) ? operation.parameters : [];
      const pathLevelParameters = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
      const requestContentTypes = Object.keys(operation?.requestBody?.content || {});
      const contentTypes = Array.from(new Set([
        ...requestContentTypes,
        ...operationParameters.filter(item => item?.in === 'body').map(item => item?.type === 'file' ? 'multipart/form-data' : 'application/x-www-form-urlencoded'),
      ]));
      const schemaParameters = [];
      const schemaParameterHints = [];
      const collectSchemaParameters = (schema, prefix = '') => {
        if (!schema || typeof schema !== 'object') return;
        const properties = schema.properties && typeof schema.properties === 'object' ? schema.properties : {};
        for (const [name, child] of Object.entries(properties)) {
          const parameter = prefix ? `${prefix}.${name}` : name;
          schemaParameters.push(parameter);
          if (child?.type === 'object' || child?.properties || child?.$ref) schemaParameterHints.push(parameter);
          collectSchemaParameters(child, parameter);
        }
        for (const field of Array.isArray(schema.required) ? schema.required : []) {
          if (typeof field === 'string' && !schemaParameters.includes(prefix ? `${prefix}.${field}` : field)) schemaParameters.push(prefix ? `${prefix}.${field}` : field);
        }
      };
      for (const media of Object.values(operation?.requestBody?.content || {})) collectSchemaParameters(media?.schema);
      const parameters = Array.from(new Set([
        ...pathParameters,
        ...pathLevelParameters.map(item => item?.name).filter(Boolean),
        ...operationParameters.map(item => item?.name).filter(Boolean),
        ...schemaParameters,
      ].map(String)));
      routes.push({ method: normalizedMethod, url: url.toString(), source: 'openapi', parameters, contentTypes, schemaParameterHints });
      if (routes.length >= maxRoutes) return routes;
    }
  }
  return routes;
}

module.exports = {
  createAbsoluteUrl,
  sameOrigin,
  routeKey,
  discoverRoutes,
  routesFromOpenApi,
  deduplicateRoutes,
};