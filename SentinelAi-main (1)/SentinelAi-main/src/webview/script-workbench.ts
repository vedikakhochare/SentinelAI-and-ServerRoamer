export function getWebviewScriptWorkbench(): string {
  return `/* Security Workbench */
(() => {
  const profileSelect = document.getElementById('workbench-profile');
  const projectState = document.getElementById('workbench-project-state');

  const status = document.getElementById('workbench-status');
  const runtimeStatus = document.getElementById('workbench-runtime-status');
  const runtimeOutput = document.getElementById('workbench-runtime-output');
  const output = document.getElementById('workbench-output');
  const start = document.getElementById('workbench-start');
  const cancel = document.getElementById('workbench-cancel');
  const saveStatus = document.getElementById('workbench-save-status');
  const runtimeButton = document.getElementById('workbench-runtime');
  const runtimeConsent = document.getElementById('workbench-runtime-consent');
  const runtimeAuto = document.getElementById('workbench-runtime-auto');
  const simulationButton = document.getElementById('workbench-simulation-start');
  const simulationStatus = document.getElementById('workbench-simulation-status');
  const simulationOutput = document.getElementById('workbench-simulation-output');
  let projectReady = false;
  let lastResult = null;
  let runtimeRunning = false;
  let runtimeAutoConsumed = false;
  let simulationRunning = false;
  const reportStatus = document.getElementById('workbench-save-status');
  const retentionInput = document.getElementById('workbench-report-retention');
  document.getElementById('workbench-report-retention-save')?.addEventListener('click', () => {
    const days = Number(retentionInput.value);
    if (!Number.isInteger(days) || days < 1 || days > 365) { reportStatus.textContent = 'Retention must be a whole number from 1 to 365 days.'; return; }
    send('workbenchReportRetention', { days });
  });
  document.getElementById('workbench-report-sarif')?.addEventListener('click', () => send('workbenchReportSarif', {}));
  document.getElementById('workbench-report-delete')?.addEventListener('click', () => send('workbenchReportDelete', {}));
  window.addEventListener('message', event => {
    if (event.data?.type === 'workbenchBaselineResult' && event.data.baseline?.counts) {
      reportStatus.textContent = 'Baseline: '+event.data.baseline.counts.added+' added · '+event.data.baseline.counts.resolved+' resolved · '+event.data.baseline.counts.unchanged+' unchanged.';
    }
  });
  function send(type, detail) { vscode.postMessage({ type, ...detail }); }
  function option(select, value, label, disabled) {
    const item = document.createElement('option');
    item.value = value; item.textContent = label; item.disabled = !!disabled; select.appendChild(item);
  }

  start.addEventListener('click', () => {
    if (!projectReady) { status.textContent = projectState.textContent || 'Open a project workspace with supported files before scanning.'; return; }
    start.disabled = true;
    completedScanReady = false;
    runtimeButton.disabled = true;
    status.textContent = 'Preparing workspace scan…';
    send('workbenchStart', { kind: 'scan', jobKey: 'scan', profile: profileSelect.value,
      allowAdvisoryNetwork: document.getElementById('workbench-network').checked });
  });

  runtimeConsent.addEventListener('change', () => { runtimeButton.disabled = !runtimeConsent.checked || !projectReady || runtimeRunning; });
  runtimeAuto?.addEventListener('change', () => {
    runtimeAutoConsumed = false;
    if (runtimeAuto.checked && !runtimeConsent.checked) runtimeStatus.textContent = 'Check authorization above to enable automatic validation.';
  });
  runtimeButton.addEventListener('click', () => {
    if (!runtimeConsent.checked || !projectReady || runtimeRunning) return;
    runtimeRunning = true;
    simulationButton.disabled = true;
    runtimeButton.disabled = true;
    runtimeStatus.textContent = 'Starting bounded Project Validation…';
    send('workbenchRuntimeRequest', { scanResult: lastResult || { findings: [] } });
  });
  simulationButton?.addEventListener('click', () => {
    if (simulationRunning || runtimeRunning) return;
    simulationRunning = true;
    simulationButton.disabled = true;
    simulationStatus.textContent = 'Starting isolated Safe Simulation…';
    simulationOutput.replaceChildren();
    send('workbenchSimulation', { findings: Array.isArray(lastResult?.findings) ? lastResult.findings : [] });
  });
  cancel.addEventListener('click', () => send('workbenchCancel', {}));

  window.addEventListener('message', event => {
    const message = event.data;
    if (message.type === 'workbenchWorkspaceState') {
      projectReady = message.workspace?.ready === true;
      projectState.textContent = projectReady
        ? message.workspace.projectFiles + ' source file(s) ready.'
        : (message.workspace?.reason || 'Select a supported project source file in the editor.');
      start.disabled = !projectReady;
      runtimeButton.disabled = !projectReady || !runtimeConsent.checked || runtimeRunning;
    }
    if (message.type === 'workbenchCapabilities') {
      profileSelect.replaceChildren();
      for (const item of message.capabilities.profiles || []) option(profileSelect, item.id, item.name || item.label || item.id, item.supported === false);

      projectReady = message.workspace?.ready === true;
      projectState.textContent = projectReady
        ? message.workspace.projectFiles + ' source file(s) ready.'
        : (message.workspace?.reason || 'Open a VS Code project folder with supported source files before scanning.');

      start.disabled = !projectReady;
      runtimeButton.disabled = !projectReady || !runtimeConsent.checked || runtimeRunning;
      status.textContent = 'Local backend connected. Files are collected only after you start a scan.';
      const source = (message.capabilities.profiles || []).find(item => item.id === profileSelect.value);
      const unsupported = (source?.checks || []).filter(check => check.available === false).map(check => check.id + ': unsupported');
      const staticCheck = (source?.checks || []).find(check => check.id === 'source');
      document.getElementById('workbench-limitations').textContent = staticCheck?.explanation || unsupported.join(' · ') || '';
    } else if (message.type === 'workbenchPreparing') {
      status.textContent = message.message; start.disabled = true;

      runtimeButton.disabled = true;

    } else if (message.type === 'workbenchJob') {
      const job = message.job;
      status.textContent = 'Workspace scan: ' + job.status;
      cancel.disabled = !['queued', 'running'].includes(job.status);
      start.disabled = job.kind !== 'scan' || ['queued', 'running'].includes(job.status);
      const destination = output;
      destination.replaceChildren();
      if (job.error) { const error = document.createElement('p'); error.className='workbench-error'; error.textContent = job.error; destination.appendChild(error); }
      if (job.result) {
        lastResult = job.result;
        renderResult(job.result, 'scan');
        if (job.kind === 'scan' && job.status === 'running' && job.result.llmReason === 'Local LLM analysis is running.' && runtimeAuto?.checked && runtimeConsent.checked && !runtimeAutoConsumed && !runtimeRunning) {
          runtimeAutoConsumed = true;
          runtimeAuto.checked = false;
          runtimeStatus.textContent = 'Starting Project Validation from the static checkpoint while AI review continues…';
          runtimeButton.disabled = true;
          send('workbenchRuntimeRequest', { scanResult: job.result, scanJobId: job.id });
        }
      }
      runtimeButton.disabled = !projectReady || !runtimeConsent.checked || runtimeRunning;
      if (['failed','cancelled','completed'].includes(job.status)) { start.disabled = false; cancel.disabled = true; }


    } else if (message.type === 'workbenchRuntime') {
      runtimeRunning = false;
      simulationButton.disabled = false;
      runtimeButton.disabled = !runtimeConsent.checked || !projectReady;
      runtimeAutoConsumed = false;
      runtimeStatus.textContent = 'Local Project Validation ' + (message.status || 'completed') + '. Review executed, skipped and not-applicable probes below.';
      if (message.report) {
        lastResult = message.report;
        renderResult(message.report, 'runtime');
      }
    } else if (message.type === 'workbenchRuntimeError') {
      runtimeRunning = false;
      simulationButton.disabled = false;
      runtimeButton.disabled = !runtimeConsent.checked || !projectReady;
      runtimeAutoConsumed = false;
      runtimeStatus.textContent = 'Project Validation could not run: ' + message.message;
    } else if (message.type === 'workbenchSimulationStarted') {
      simulationRunning = true;
      simulationStatus.textContent = 'Safe Simulation is running against synthetic fixtures only.';
    } else if (message.type === 'workbenchRuntimeStartResult') {
      if (message.error) {
        runtimeRunning = false;
        simulationButton.disabled = false;
        runtimeButton.disabled = !runtimeConsent.checked || !projectReady;
        runtimeStatus.textContent = message.error;
      } else {
        runtimeRunning = true;
        simulationButton.disabled = true;
        runtimeStatus.textContent = 'Authorized. Project Validation is running while AI review continues…';
      }
    } else if (message.type === 'workbenchSimulation') {
      simulationRunning = false;
      simulationButton.disabled = false;
      simulationStatus.textContent = 'Safe Simulation completed. Results below are synthetic and do not describe the opened project.';
      renderWorkflowReport(message.report, simulationOutput);
    } else if (message.type === 'workbenchSimulationPersisted') {
      reportStatus.textContent = 'Safe Simulation saved to sentinelai-report.json and sentinelai-report.md.';
    } else if (message.type === 'workbenchSimulationError') {
      simulationRunning = false;
      simulationButton.disabled = false;
      simulationStatus.textContent = 'Safe Simulation could not run: ' + message.message;
    } else if (message.type === 'workbenchRuntimeRequest') {
      if (message.scanJobId) {
        runtimeRunning = true;
        simulationButton.disabled = true;
        runtimeStatus.textContent = 'Starting Project Validation from the active scan checkpoint…';
        send('workbenchRuntime', { ...message, scanResult: message.scanResult || lastResult || { findings: [] } });
      } else {
        send('workbenchRuntime', { scanResult: message.scanResult || lastResult || { findings: [] }, profile: message.profile });
      }
    } else if (message.type === 'workbenchRuntimeStartAuthorized') {
      runtimeRunning = true;
      simulationButton.disabled = true;
      runtimeStatus.textContent = 'Authorized. Project Validation is starting while AI review continues…';
      if (message.scanJobId) send('workbenchRuntime', { scanJobId: message.scanJobId });
    } else if (message.type === 'workbenchProjectReportUpdated') {
      reportStatus.textContent = (message.status === 'skipped' ? 'Workflow skipped in report: ' : 'Unified project report updated: ') + message.path + (message.reason ? ' · ' + message.reason : '');
    } else if (message.type === 'workbenchProjectReportError') {
      reportStatus.textContent = 'Report was not updated: ' + message.message;
    } else if (message.type === 'workbenchError') {
      status.textContent = message.message; start.disabled = !!message.active;

    }
  });

  function renderResult(result, kind = 'scan') {
    const destination = kind === 'runtime' ? runtimeOutput : output;
    destination.replaceChildren();
    const banner = document.createElement('div'); banner.className = 'workbench-banner';
    const provenance = result.provenance || { mode: result.mode || 'unknown', synthetic: result.projectVulnerabilityConfirmed === false };
    banner.textContent = kind === 'runtime' ? 'LOCAL PROJECT RUNTIME VALIDATION · ' + (provenance.synthetic === true ? 'SYNTHETIC FIXTURE — NOT A PROJECT FINDING' : 'LIVE TARGET EVIDENCE') + ' · Provenance: ' + (provenance.mode || 'unknown')
      : 'WORKSPACE SCAN RESULTS · Provenance: ' + (provenance.mode || 'unknown');
    destination.appendChild(banner);
    const summary = result.summary || {};
    const reportCoverage = Array.isArray(result.coverage)
      ? result.coverage
      : result.coverage && typeof result.coverage === 'object'
        ? [{ check: 'source', ...result.coverage, tools: result.coverage.tools }]
        : [{ check: 'source', status: 'unknown', reason: 'Scanner coverage is not available.' }];
    const coverageAvailable = reportCoverage.length > 0 && reportCoverage.some(item => item.status !== 'unknown');
    const coverage = [
      ...reportCoverage.map(item => ({
        check: item.check || item.id || 'source',
        status: item.status || 'unknown',
        filesTested: item.filesScanned ?? item.filesSubmitted,
        reason: item.reason || item.status || 'No detail supplied.',
        planned: item.planned, executed: item.executed, skipped: item.skipped,
        notApplicable: item.notApplicable, failed: item.failed, unknown: item.unknown,
        tools: item.tools,
      })),
      ...(Array.isArray(result.unsupportedChecks) ? result.unsupportedChecks.map(item => ({ check: item.check || item.id, status: 'unsupported', reason: item.reason, tools: item.tools })) : []),
    ];
    const coverageSection = document.createElement('section'); coverageSection.className='workbench-section';
    const coverageTitle=document.createElement('h3'); coverageTitle.textContent='Coverage'; coverageSection.appendChild(coverageTitle);
    const coverageTable = document.createElement('table'); coverageTable.className='report-table';
    const coverageHead = document.createElement('thead'); const coverageHeadRow=document.createElement('tr');
    for (const label of ['Check','Status','Scope / count','Details']) { const th=document.createElement('th'); th.textContent=label; coverageHeadRow.appendChild(th); }
    coverageHead.appendChild(coverageHeadRow); coverageTable.appendChild(coverageHead);
    const coverageBody=document.createElement('tbody');
    for (const item of coverage) {
      const row=document.createElement('tr');
      const checkCell=document.createElement('td'); checkCell.textContent=item.check || 'check'; row.appendChild(checkCell);
      const statusCell=document.createElement('td'); const badge=document.createElement('span'); badge.className='report-status-badge'; badge.textContent=item.status || 'unknown'; statusCell.appendChild(badge); row.appendChild(statusCell);
      const countCell=document.createElement('td');
      const probeCounts = item.planned !== undefined ? ['planned '+(item.planned ?? 0),'executed '+(item.executed ?? 0),'skipped '+(item.skipped ?? 0),'N/A '+(item.notApplicable ?? 0),'failed '+(item.failed ?? 0),'unknown '+(item.unknown ?? 0)].join(' · ') : (item.filesTested !== undefined ? item.filesTested+' files' : '—');
      countCell.textContent=probeCounts; row.appendChild(countCell);
      const detailCell=document.createElement('td'); detailCell.textContent=item.reason || item.status || 'No detail supplied.'; row.appendChild(detailCell);
      coverageBody.appendChild(row);
      if (item.tools && typeof item.tools === 'object') for (const [name, tool] of Object.entries(item.tools)) {
        const toolRow=document.createElement('tr');
        for (const value of [name, (tool.status||'unknown')+(tool.exitCode!==undefined?' · exit '+tool.exitCode:''), '—', tool.diagnostics || (tool.status === 'failed' ? 'Scanner failed; coverage incomplete.' : 'No diagnostics')]) { const cell=document.createElement('td'); cell.textContent=value; toolRow.appendChild(cell); }
        coverageBody.appendChild(toolRow);
      }
    }
    coverageTable.appendChild(coverageBody); const coverageWrap=document.createElement('div'); coverageWrap.className='report-table-wrap'; coverageWrap.appendChild(coverageTable); coverageSection.appendChild(coverageWrap);
    if (!coverageAvailable || coverage.some(item => !['tested','complete','completed'].includes(item.status))) {
      const scope=document.createElement('p'); scope.className='workbench-error';
      scope.textContent=coverageAvailable
        ? ''
        : 'Coverage unavailable: the backend did not report which checks ran. Treat this result as incomplete.';
      coverageSection.appendChild(scope);
    }
    destination.appendChild(coverageSection);
    if (summary.findings !== undefined || summary.confirmed !== undefined || result.findings || result.validations) {
      const metrics=document.createElement('section'); metrics.className='workbench-section';
      const title=document.createElement('h3'); title.textContent=kind === 'runtime' ? 'Runtime validation summary' : 'Workspace scan summary'; metrics.appendChild(title);
      const grid=document.createElement('div'); grid.className='workbench-grid';
      const values=kind === 'runtime'
        ? [['Planned', summary.plannedProbes ?? result.coverage?.find(item => item.check === 'planned probes')?.count ?? 0], ['Executed', summary.runtimeTests ?? result.coverage?.find(item => item.check === 'executed probes')?.count ?? 0], ['Confirmed project vulnerabilities', provenance.synthetic === true ? 0 : summary.projectConfirmed ?? summary.confirmed ?? 0], ...(provenance.synthetic === true ? [['Synthetic fixture signals', summary.syntheticProbes ?? 0]] : []), ['Exposures', summary.observedExposures ?? 0], ['Skipped', summary.skippedProbes ?? result.coverage?.find(item => item.check === 'skipped probes')?.count ?? 0], ['Not applicable', summary.notApplicable ?? result.coverage?.find(item => item.check === 'not applicable')?.count ?? 0], ['Failed', summary.runtimeFailed ?? result.coverage?.find(item => item.check === 'failed probes')?.count ?? 0], ['Unknown', summary.unknownProbes ?? result.coverage?.find(item => item.check === 'unknown execution')?.count ?? 0]]
        : [['Findings', summary.findings ?? (result.findings || []).length], ['Files scanned', result.filesScanned ?? result.coverage?.[0]?.filesScanned ?? 0]];
      for (const [label,value] of values) { const card=document.createElement('article'); card.className='workbench-metric'; const strong=document.createElement('strong'); strong.textContent=String(value); const small=document.createElement('span'); small.textContent=label; card.append(strong,small); grid.appendChild(card); }
      metrics.appendChild(grid); destination.appendChild(metrics);
    }
    const findings = result.findings || result.staticFindings || [];
    if (findings.length) {
      const section=document.createElement('section'); section.className='workbench-section'; const title=document.createElement('h3'); title.textContent='Findings'; section.appendChild(title);
      for (const finding of findings) { const row=document.createElement('article'); row.className='workbench-finding';
        const heading=document.createElement('strong'); heading.textContent=(finding.severity || 'Unrated') + ' · ' + (finding.type || finding.rule || 'Security finding'); row.appendChild(heading);
        const location=document.createElement('p'); location.textContent=(finding.file || 'workspace') + (finding.line ? ':' + finding.line : ''); row.appendChild(location);
        const explanation=document.createElement('p'); explanation.textContent=finding.explanation || finding.message || ''; row.appendChild(explanation);
        if (finding.fix) { const fix=document.createElement('p'); fix.textContent='Suggested fix: ' + finding.fix; row.appendChild(fix); }
        section.appendChild(row);
      }
      destination.appendChild(section);
    } else {
      const section=document.createElement('section'); section.className='workbench-section';
      const title=document.createElement('h3'); title.textContent='Findings'; section.appendChild(title);
      const note=document.createElement('p'); note.textContent='No findings among the checks actually run. This does not imply untested areas are safe and is not a security certification.'; section.appendChild(note);
      destination.appendChild(section);
    }
    if (result.baseline?.counts) {
      const section=document.createElement('section'); section.className='workbench-section';
      const title=document.createElement('h3'); title.textContent='Change since previous scan'; section.appendChild(title);
      const summary=document.createElement('p'); summary.textContent=String(result.baseline.counts.added)+' added · '+String(result.baseline.counts.resolved)+' resolved · '+String(result.baseline.counts.unchanged)+' unchanged (previous scan '+String(result.baseline.updatedAt)+')'; section.appendChild(summary);
      destination.appendChild(section);
    }
    if (kind === 'scan' && !result.baseline?.counts && Array.isArray(result.findings) && result.findings.length > 0) {
      const baseline = document.createElement('button'); baseline.type='button'; baseline.className='btn btn-outline'; baseline.textContent='Compare with previous report';
      baseline.addEventListener('click', () => send('workbenchReportBaseline', {}));
      destination.appendChild(baseline);
    }
    const attacks=result.attacks || [];
    const exposures=(result.exposures || []).concat(...attacks.map(attack => attack.sensitiveData || []));
    if (exposures.length) {
      const section=document.createElement('section'); section.className='workbench-section'; const title=document.createElement('h3'); title.textContent='Observed data exposure (masked)'; section.appendChild(title);
      for (const exposure of exposures) { const row=document.createElement('article'); row.className='workbench-exposure';
        const heading=document.createElement('strong'); heading.textContent=exposure.dataType || 'Sensitive data'; row.appendChild(heading);
        const details=document.createElement('p'); details.textContent=[exposure.fieldPath || exposure.location || 'response', exposure.maskedValue || '[REDACTED]', exposure.valueLength ? String(exposure.valueLength) + ' chars' : ''].filter(Boolean).join(' · '); row.appendChild(details);
        if (exposure.remediation) { const fix=document.createElement('p'); fix.textContent='Suggested remediation: ' + exposure.remediation; row.appendChild(fix); }
        section.appendChild(row);
      }
      destination.appendChild(section);
    }
    const validations=result.validations || [];
    if (validations.length) {
      const section=document.createElement('section'); section.className='workbench-section'; const title=document.createElement('h3'); title.textContent='Runtime verdicts'; section.appendChild(title);
      for (const validation of validations) { const row=document.createElement('article'); row.className='workbench-finding';
        const heading=document.createElement('strong'); heading.textContent=(validation.result || 'inconclusive').replace(/_/g,' ').toUpperCase() + ' · ' + (validation.attackName || validation.attackType || 'Probe'); row.appendChild(heading);
        const reason=document.createElement('p'); reason.textContent=validation.rationale || ''; row.appendChild(reason);
        const evidence=validation.evidence || []; for (const item of evidence) { const detail=document.createElement('p'); detail.textContent=(item.type || 'evidence') + ': ' + (item.contentLength ? '[body omitted · '+item.contentLength+' chars]' : item.content || ''); row.appendChild(detail); }
        section.appendChild(row);
      }
      destination.appendChild(section);
    }
    const saved = document.createElement('p'); saved.className='workbench-help';
    saved.textContent = 'This result is added to the sentinelai-report.json workspace report when the workflow completes.';
    destination.appendChild(saved);
  }

  function renderWorkflowReport(report, destination) {
    destination.replaceChildren();
    if (!report || typeof report !== 'object') { destination.textContent = 'No report was returned.'; return; }
    const banner = document.createElement('div'); banner.className = 'workbench-banner';
    banner.textContent = 'SAFE SIMULATION · Synthetic fixture results · Not findings in the opened project';
    destination.appendChild(banner);
    const summary = report.summary || {};
    const counts = document.createElement('p'); counts.textContent = 'Planned: ' + String(report.coverage?.planned ?? summary.planned ?? 'unknown') + ' · Executed: ' + String(report.coverage?.executed ?? summary.executed ?? 'unknown') + ' · Skipped: ' + String(report.coverage?.skipped ?? summary.skipped ?? 'unknown') + ' · Not applicable: ' + String(report.coverage?.notApplicable ?? summary.notApplicable ?? 'unknown');
    destination.appendChild(counts);
    for (const [title, rows] of [['Synthetic checks', Array.isArray(report.attacks) ? report.attacks : []], ['Outcomes', Array.isArray(report.validations) ? report.validations : []]]) {
      const section = document.createElement('section'); section.className = 'workbench-section';
      const heading = document.createElement('h3'); heading.textContent = title; section.appendChild(heading);
      if (!rows.length) { const empty = document.createElement('p'); empty.textContent = 'No entries returned.'; section.appendChild(empty); }
      for (const item of rows) { const line = document.createElement('p'); line.textContent = String(item.attackName || item.name || item.attackType || 'Check') + ' · ' + String(item.execution || item.status || item.result || 'unknown'); section.appendChild(line); }
      destination.appendChild(section);
    }
  }

  send('workbenchReady', {});
})();`;
}
