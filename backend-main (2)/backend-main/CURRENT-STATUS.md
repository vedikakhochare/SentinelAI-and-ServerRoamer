# SentinelAI Current Status

Checked: 2026-12-05

## Verified

- Backend (`../backend`): `npm test` passed 31/31.
- Extension: `npm test` passed 40/40 and includes TypeScript compilation.
- Backend and extension worktrees were inspected before the documentation changes. The backend was clean; the extension had existing source, tests and fixture modifications, all preserved. No commits or pushes were made.

## Current scope

SentinelAI is a local-first developer security prototype. The backend provides static candidate scanning, optional dependency/advisory checks and LLM explanations, bounded scan jobs, Safe Simulation, authorized-local Project Validation, and unified redacted reports. Test fixtures validate the tool's machinery; they do not prove the opened project is vulnerable or measure real-world accuracy.

## Remaining work

1. Complete interactive VS Code/Antigravity acceptance for workspace scan, report persistence/readback and Safe Simulation.
2. Test Project Validation only against an exact authorized disposable localhost app with safe test data; do not guess a target.
3. Confirm the current Docker-backed test implementation and report its results separately; it was not included in the current 31-test backend run.
4. Verify live local Ollama behavior if model-quality/performance claims are needed; no live model run is included above.
5. Expand probe-level coverage and use an independently labeled vulnerable/fixed corpus before making accuracy claims.
6. Keep the backend loopback-only until production authentication/authorization, tenant isolation, durable jobs, deployment, monitoring and recovery are separately designed and verified.

Automated tests do not establish visible GUI acceptance, live-project validation, production readiness, or comprehensive protection. See `PROGRESS.md` in this directory and the paired project directories for concise workstream progress. Technical details remain in `SECURITY-WORKBENCH.md` and `SentinelAI.hermes.md`.
