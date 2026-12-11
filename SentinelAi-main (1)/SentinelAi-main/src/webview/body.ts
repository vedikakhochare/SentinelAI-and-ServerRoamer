export function getWebviewBody(): string {
  return `<div class="header-bar">
  <div class="header-title">
    <h1>SentinelAI</h1>
    <p class="sub">Local workspace security scan</p>
  </div>
  <div class="header-actions">
    <button class="btn btn-outline" id="btn-theme" title="Switch light/dark theme">🌙 Dark</button>
  </div>
</div>
<div id="root"></div>
<nav class="workbench-nav" aria-label="Security workflows">
  <a href="#workbench-scan-card">Scan workspace</a><a href="#workbench-runtime-card">Validate project</a><a href="#workbench-simulation-card">Safe Simulation</a><a href="#workbench-report-card">Reports</a>
</nav>
<section id="workbench-scan-card" class="workbench-card" aria-label="Security Workbench">
  <div class="workbench-heading"><div><h2>Workspace scan</h2></div><span class="workbench-local-badge">Local</span></div>
  <div id="workbench-project-state" class="workbench-status" role="status" aria-live="polite">Open a project folder to scan.</div>
  <label class="workbench-profile-label" for="workbench-profile">What should SentinelAI check?</label>
  <select id="workbench-profile"><option value="source">Source code</option></select>
  <label class="workbench-consent"><input type="checkbox" id="workbench-network"> Check dependencies online (sends package names and versions)</label>
  <div class="workbench-actions">
    <button class="btn btn-primary" id="workbench-start" disabled>Run workspace scan</button>
    <button class="btn btn-outline" id="workbench-cancel" disabled>Cancel job</button>
  </div>
  <div id="workbench-status" class="workbench-status" role="status" aria-live="polite">Loading local capabilities…</div>
  <div id="workbench-limitations" class="workbench-limitations" aria-live="polite"></div>
  <div id="workbench-output"></div>
</section>
<section id="workbench-simulation-card" class="workbench-card runtime-card-workbench" aria-label="Safe Simulation">
  <div class="workbench-heading"><div><h2>Safe Simulation</h2><p class="workbench-help">Runs the configured security tooling against controlled synthetic fixtures; it does not test the opened project.</p></div></div>
  <button class="btn btn-outline" id="workbench-simulation-start" type="button">Run Safe Simulation</button>
  <div id="workbench-simulation-status" role="status" aria-live="polite"></div>
  <div id="workbench-simulation-output"></div>
</section>
<section id="workbench-runtime-card" class="workbench-card runtime-card-workbench" aria-label="Project Validation">
  <div class="workbench-heading"><div><h2>Project Validation</h2><p class="workbench-help">Bounded probes target the detected local app. Only run against an application you own or are authorized to test.</p></div></div>
  <label class="workbench-runtime-consent"><input id="workbench-runtime-consent" type="checkbox"> I own or am authorized to test this local application.</label>
  <label class="workbench-runtime-auto"><input id="workbench-runtime-auto" type="checkbox"> Start Project Validation automatically at the first scan checkpoint, while AI review continues. This runs one additional local Docker workload.</label>
  <button class="btn btn-outline" id="workbench-runtime" disabled>Validate local project</button>
  <div id="workbench-runtime-status" role="status" aria-live="polite"></div>
  <div id="workbench-runtime-output"></div>
</section>
<section id="workbench-report-card" class="workbench-card" aria-label="Report controls">
  <div class="workbench-heading"><div><h2>Report controls</h2></div></div>
  <label class="workbench-profile-label" for="workbench-report-retention">Retention (days)</label>
  <input id="workbench-report-retention" type="number" min="1" max="365" value="30">
  <button id="workbench-report-retention-save" class="btn btn-outline" type="button">Save retention</button>
  <button id="workbench-report-sarif" class="btn btn-outline" type="button">Export SARIF…</button>
  <button id="workbench-report-delete" class="btn btn-danger" type="button">Delete SentinelAI reports</button>
  <p class="workbench-help">Reports may contain sensitive evidence. Generated reports redact raw response bodies. Deletion targets only recognized SentinelAI reports.</p>
</section>
<div class="workbench-export"><strong>Project report</strong><span id="workbench-save-status" role="status" aria-live="polite">Results are saved to sentinelai-report.json and sentinelai-report.md.</span></div>
<div id="sandbox-root"></div>`;
}
