'use strict';

const { createCoverage } = require('../report');
const { redact } = require('../../security/redact');

function emptySummary() {
  return {
    findings: 0,
    tested: 0,
    confirmed: 0,
    observedExposures: 0,
    inconclusive: 0,
    notReproduced: 0,
    notApplicable: 0,
    notTested: 0,
    executed: 0,
    skipped: 0,
    unknown: 0,
    observedSensitiveData: 0,
    runtimeTests: 0,
    runtimeFailed: 0,
    durationMs: null,
  };
}

function normalizeSummary(summary) {
  return {
    ...emptySummary(),
    ...(summary || {}),
  };
}

function summaryWithCoverage(summary, coverage) {
  const normalized = normalizeSummary(summary);
  normalized.notTested = coverage?.notTested ?? normalized.notTested ?? normalized.notApplicable ?? 0;
  return normalized;
}

function createSelfTest(report) {
  if (!report) {
    return {
      executed: false,
      reportId: null,
      startedAt: null,
      finishedAt: null,
      summary: { ...emptySummary(), executionState: 'not_run' },
      controlledFixtures: 0,
      detected: 0,
      coverage: {
        detected: 0,
        total: 0,
      },
      target: null,
      runtime: {
        attacks: [],
        validations: [],
      },
      events: [],
    };
  }

  const summary =
    normalizeSummary(
      report.summary
    );

  const total =
    summary.runtimeTests || 0;

  const detected =
    summary.syntheticConfirmed || 0;

  return {
    executed: true,
    reportId:
      report.sandboxId || null,
    startedAt:
      report.startedAt || null,
    finishedAt:
      report.finishedAt || null,
    summary: { ...summary, executionState: 'completed' },
    controlledFixtures:
      total,
    detected,
    coverage: {
      detected,
      total,
    },
    target:
      report.target || null,
    runtime: {
      attacks:
        report.runtime?.attacks || [],
      validations:
        report.runtime?.validations || [],
    },
    events:
      report.events || [],
  };
}

function createProjectValidation(report) {
  if (!report) {
    return {
      executed: false,
      reportId: null,
      startedAt: null,
      finishedAt: null,
      summary: { ...emptySummary(), executionState: 'not_run' },
      target: null,
      coverage: createCoverage(),
      runtime: {
        attacks: [],
        validations: [],
      },
      exposures: [],
      events: [],
    };
  }

  const runtime = {
    attacks: report.runtime?.attacks || [],
    validations: report.runtime?.validations || [],
  };
  const actionable = runtime.attacks.filter(attack => attack.attempted === true);
  const allGatewayFailures = actionable.length > 0 && actionable.every(attack => Number(attack.response?.statusCode) >= 500);
  const effectiveRuntime = allGatewayFailures
    ? { ...runtime, attacks: runtime.attacks.map(attack => attack.attempted ? { ...attack, runtimeVerdict: 'inconclusive', status: 'inconclusive', rationale: 'The target returned HTTP 5xx; application behavior could not be assessed.' } : attack) }
    : runtime;
  const effectiveValidations = allGatewayFailures
    ? runtime.validations.map(validation => ({ ...validation, result: 'inconclusive', projectConfirmed: false, rationale: 'The target returned HTTP 5xx; application behavior could not be assessed.' }))
    : runtime.validations;

  return {
    executed: true,
    coverage: report.coverage || createCoverage(),
    provenance: report.provenance || null,
    reportId:
      report.sandboxId || null,
    startedAt:
      report.startedAt || null,
    finishedAt:
      report.finishedAt || null,
    summary: allGatewayFailures
      ? { ...summaryWithCoverage(report.summary, report.coverage), confirmed: 0, observedExposures: 0, observedSensitiveData: 0, notReproduced: 0, inconclusive: actionable.length, runtimeFailed: actionable.length, executionState: 'target_unavailable' }
      : { ...summaryWithCoverage(report.summary, report.coverage), executionState: 'completed' },
    target:
      report.target || null,
    runtime: {
      attacks: effectiveRuntime.attacks,
      validations: effectiveValidations,
    },
    exposures: allGatewayFailures ? [] : (Array.isArray(report.exposures) ? report.exposures : []),
    events:
      Array.isArray(
        report.events
      )
        ? report.events
        : [],
  };
}

function getFinishedAt(
  simulationReport,
  projectReport
) {
  const timestamps = [
    simulationReport?.finishedAt,
    projectReport?.finishedAt,
  ]
    .filter(Boolean)
    .map(
      value =>
        new Date(
          value
        ).getTime()
    )
    .filter(
      Number.isFinite
    );

  if (!timestamps.length) {
    return new Date()
      .toISOString();
  }

  return new Date(
    Math.max(
      ...timestamps
    )
  ).toISOString();
}

function compileReports({
  simulationReport = null,
  projectReport = null,
  findings = [],
  project = null,
} = {}) {
  const selfTest =
    createSelfTest(
      simulationReport
    );

  const projectValidation =
    createProjectValidation(
      projectReport
    );

  const allFindings =
    Array.isArray(findings) &&
    findings.length
      ? findings
      : (
          Array.isArray(
            projectReport?.findings
          )
            ? projectReport.findings
            : []
        );

const staticFindings =
  Array.isArray(
    projectReport
      ?.staticFindings
  )
    ? projectReport
        .staticFindings
    : [];

const aiFindings =
  Array.isArray(
    projectReport
      ?.aiFindings
  )
    ? projectReport
        .aiFindings
    : [];
  return redact({
    schemaVersion: '1.1',
    reportType:
      'SentinelAI Security Report',
    mode:
      'compiled',
    finishedAt:
      getFinishedAt(
        simulationReport,
        projectReport
      ),
    generatedFrom: {
      safeSimulation:
        Boolean(
          simulationReport
        ),
      projectValidation:
        Boolean(
          projectReport
        ),
    },
    project:
      project ||
      projectReport?.project ||
      null,
    target:
      projectReport?.target ||
      null,
    summary:
      projectValidation.summary,
    coverage: projectValidation.coverage,
    provenance: { mode: 'compiled', project: projectValidation.provenance || null, selfTestSynthetic: true },
    findings: {
      all:
        allFindings,
      static:
        staticFindings,
      ai:
        aiFindings,
      correlated: [],
    },
    selfTest,
    projectValidation,
    exposures:
      projectValidation.exposures,
  });
}

module.exports = {
  compileReports,
};