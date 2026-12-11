# SentinelAI Extension Progress

## Current snapshot — 2026-12-05

- `npm test`: 40/40 passed; the script compiles TypeScript before running tests.
- The test suite covers report persistence, the four report workflows, provenance, bounded/redacted runtime reporting and Workbench rendering/contracts. It is not a substitute for interactive editor acceptance.
- This repository already contained user changes in source, tests and fixtures. They were preserved; this documentation consolidation changed no extension runtime code.

## Remaining work

- Perform interactive VS Code/Antigravity acceptance of workspace scan and report persistence/readback.
- Validate Safe Simulation separately from Project Validation; test Project Validation only against an exact authorized disposable localhost app with safe test data.
- Verify host/editor-specific installation and visible Workbench interactions. Automated extension tests do not prove visible GUI acceptance.
- Treat synthetic fixture results as harness evidence, not findings in a user's project or evidence of general vulnerability-detection accuracy.

The current status and remaining work for both backend and extension are consolidated in `../backend/CURRENT-STATUS.md`. This document is a concise extension workstream summary. Technical development rules are in `SentinelAI.hermes.md`; editor setup guidance remains in `vsc-extension-quickstart.md`.
