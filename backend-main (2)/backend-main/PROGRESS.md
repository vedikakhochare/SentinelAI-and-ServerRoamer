# SentinelAI Backend and Extension Progress

Checked: 2026-12-05

## Verified

- Backend `npm test`: 31/31 passed.
- VS Code extension `npm test`: 40/40 passed; includes TypeScript compilation.
- The backend tree was clean before this documentation update. The extension contained pre-existing source, webview/reporting, test, and fixture changes; they were preserved. No code changes or commits were made for this documentation consolidation.

## Progress

SentinelAI is a local-first developer security prototype. The backend supports static candidate scanning, optional dependency/advisory checks and LLM explanations, bounded scan jobs, synthetic Safe Simulation, authorized-local Project Validation, and unified redacted reports. The extension provides the Security Workbench and report UI. Automated tests cover current backend behavior and extension reporting/workflow logic.

## Remaining work

1. Complete interactive VS Code/Antigravity acceptance for workspace scan, report persistence/readback, and Safe Simulation.
2. Test Project Validation only against an exact authorized disposable localhost app with safe test data.
3. Confirm and run the current Docker-backed tests separately; they were not part of the current backend `npm test` count.
4. Verify live Ollama behavior if model-quality/performance claims are needed.
5. Expand probe-level coverage and build an independently labeled vulnerable/fixed corpus before making accuracy claims.
6. Keep the backend loopback-only until production authentication/authorization, tenant isolation, durable jobs, deployment, monitoring, and recovery are separately designed and verified.

Synthetic fixtures validate the tool's machinery, not the opened project or real-world accuracy. Detailed API/workflow guidance remains in `SECURITY-WORKBENCH.md`; Hermes instructions and editor setup guides remain separate technical documents.
