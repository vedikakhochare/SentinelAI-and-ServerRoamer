# SentinelAI & ServerRoamer

Local-first security tooling for developers and Linux servers. This repository contains three projects that work together:

| Folder | What it is | Stack |
| --- | --- | --- |
| [`SentialAi/`](SentialAi/) | **SentinelAI VS Code extension.** The client and UI (Security Workbench). | TypeScript, VS Code API |
| [`backend/`](backend/) | **SentinelAI backend.** Performs the security work: static scanning, optional LLM analysis, Docker-based runtime validation, evidence and reporting. | Node.js, Express, Docker |
| [`ServerRoamer/`](ServerRoamer/) | **ServerRoamer.** Host monitoring, explainable detection and guarded response for Linux servers. | Python, systemd, nftables |

> **Status:** early-stage, local-first prototypes. They are **not security certifications** and not a substitute for a professional assessment. Results only reflect the checks and routes actually exercised. No finding means no finding among the checks that ran, not proof of security.

---

## Repository layout

```text
.
├── SentialAi/       # VS Code extension / UI (client)
├── backend/         # Node.js security backend (loopback-only, port 3000)
└── ServerRoamer/    # Linux server monitoring and response layer
```

SentinelAI is the **extension plus backend**: the extension collects workspace files and displays results, and the backend does the analysis. ServerRoamer is a separate system for protecting Linux hosts. The planned next step is a SentinelAI Server Agent for continuous, authorized server monitoring, which is future work and not implemented.

---

# Part 1: SentinelAI

SentinelAI is a developer-focused security platform that combines static analysis, optional local LLM analysis, Docker-based security scanning, runtime discovery, controlled runtime validation, evidence collection and unified reporting.

## How it works

```mermaid
flowchart TD
    A[VS Code extension] -->|workspace files| B[Node.js backend :3000]
    B --> C[Docker static scan: Semgrep / Bandit]
    B --> D[Optional Ollama LLM]
    D --> D1[explanations, remediation, fixed-code suggestions]
    C --> E[Runtime discovery]
    E --> F[Docker runtime validation]
    F --> F1[Safe Simulation]
    F --> F2[Project Runtime Validation]
    F --> G[Evidence]
    G --> H[Unified security report]
```

Key points:

- **Docker is required** for the Docker-based scanner and runtime validation.
- **Ollama is optional.** SentinelAI works with `LLM_ENABLED=false`. The LLM is advisory only; its output is never a verified vulnerability verdict.
- Runtime validation can produce findings even when static and AI analysis found nothing.
- **Safe Simulation** runs against synthetic Docker fixtures. It tests SentinelAI's own pipeline and says nothing about your project.
- **Project Runtime Validation** probes a running localhost application that **you own or are explicitly authorized to test**, using bounded, supported checks.

## Features

- **Static analysis.** Docker scanner pipeline (Semgrep/Bandit, depending on the scanner image). Coverage is reported separately from findings.
- **Workbench profiles.** `source`, `dependencies`, `secrets`, `infrastructure` and `comprehensive`. The backend's `GET /security/capabilities` is the source of truth for what is available.
- **Dependency advisories.** Opt-in OSV lookup using exact lockfile versions. Requires network consent per scan, with no reachability analysis.
- **Secrets / PII checks.** Offline pattern heuristics that report candidates only, with masked values.
- **Optional AI assistance.** Local Ollama adds explanations and suggested fixes to findings.
- **Runtime tools.** Safe Simulation and Project Validation (see above).
- **Evidence-oriented reporting.** Findings, per-tool coverage, provenance, runtime verdicts and redacted exposure candidates. Completed workflows write `sentinelai-report.json` and `sentinelai-report.md` into the open project.
- **Bounded job management.** Asynchronous local scan jobs with polling, cancellation and SSE events.

## Requirements

- Git
- Node.js 18+ (use a current LTS release)
- npm
- Docker (Linux containers; on Windows, Docker Desktop with WSL 2)
- VS Code (or a compatible editor)
- *Optional:* Ollama with `qwen2.5:3b`

Verify your setup:

```bash
node --version
npm --version
docker --version
docker info
docker run --rm hello-world
```

Do not continue until `docker info` succeeds. Install guides: [Docker Desktop for Windows](https://docs.docker.com/desktop/setup/install/windows-install/), [Docker Engine on Ubuntu](https://docs.docker.com/engine/install/ubuntu/), [Node.js](https://nodejs.org/en/download/), [Ollama](https://ollama.com/download).

On Linux, add yourself to the `docker` group to run Docker without `sudo`:

```bash
sudo usermod -aG docker "$USER" && newgrp docker
```

## Quick start

### 1. Clone and install

```bash
git clone <YOUR_REPOSITORY_URL>
cd <repo>

cd backend && npm install
cd ../SentialAi && npm install && npm run compile
```

### 2. Prepare Docker images

The runtime sandbox uses `node:20-alpine`. The static scanner image is configured through `SENTINEL_SCANNER_IMAGE` and is **pinned by digest** for reproducible runs; do not use a mutable `latest` tag.

```bash
docker pull node:20-alpine
cd backend && npm run scanner:check   # verifies the configured scanner image
```

Pre-pulling images makes the first scan faster and surfaces download problems early.

### 3. Start the backend

Without the LLM (recommended for a first run):

```bash
cd backend
LLM_ENABLED=false node server.js            # Linux / macOS
```

```powershell
cd backend
$env:LLM_ENABLED="false"; node server.js    # Windows PowerShell
```

With the local LLM:

```bash
ollama pull qwen2.5:3b
LLM_ENABLED=true MODEL=qwen2.5:3b node server.js
```

Expected output:

```text
[server] Running on http://localhost:3000
[server] LLM: disabled
```

`npm start` is the equivalent of `node server.js`. The backend binds to loopback (`127.0.0.1`) by default; `PORT` changes only the local port.

### 4. Verify the backend

```bash
curl http://localhost:3000/health
curl http://localhost:3000/sandbox/check    # confirms Docker is available
```

### 5. Run the extension

1. Open `SentialAi/` in VS Code.
2. Run `npm run compile`, then press `F5` to open the Extension Development Host.
3. In that window, open a workspace folder containing supported source files.
4. Open the SentinelAI Security Workbench and run a scan.

Scanning is gated until a workspace folder with supported source files is open. The backend must be running first.

### Install as a packaged extension

```bash
cd SentialAi
npm run package          # produces sentinelai-0.0.1.vsix
```

Install the `.vsix` through the editor's Extensions view (**Install from VSIX**). It works in VS Code and compatible editors (targets VS Code API `^1.107.0`). Antigravity 1.107.0 installation and its extension-host smoke test have been verified locally; Codex-specific workflow is unverified. The backend still has to be started separately.

## Extension commands

```text
SentinelAI: Scan Project
SentinelAI: Open Report
```

Runtime and sandbox controls are exposed in the SentinelAI UI. Legacy scan, simulation and project-validation commands are separate from the Workbench flow.

## Backend API

The API is for the local extension only. **Do not expose it to an untrusted network.**

| Route | Purpose |
| --- | --- |
| `GET /health` | Backend and optional Ollama status |
| `GET /security/capabilities` | Available scan profiles, checks and limitations |
| `POST /security/jobs` | Start a local asynchronous scan job |
| `GET /security/jobs/:id` | Poll job status and results |
| `DELETE /security/jobs/:id` | Cancel a job |
| `GET /security/jobs/:id/events` | SSE job events |
| `POST /analyze-project` | Legacy static / LLM analysis |
| `POST /sandbox/run`, `POST /sandbox/stop`, `GET /sandbox/check` | Safe Simulation / Project Validation workflow |
| `GET /runtime/discover`, `POST /runtime/check` | Local runtime discovery and check |
| `GET /api/mail/status`, `POST /api/mail/test` | Optional mail service (disabled unless configured) |

Example runtime check:

```bash
curl -X POST http://localhost:3000/runtime/check \
  -H "Content-Type: application/json" \
  -d '{"targetUrl":"http://localhost:5000"}'
```

See `backend/SECURITY-WORKBENCH.md` for the detailed API and workflow guide, and `backend/PROJECT-VALIDATION-COVERAGE.md` for implemented checks and explicit coverage gaps.

## Backend structure

```text
backend/
├── server.js            # Local-only Express API
├── docker/              # Scanner, runtime validation, evidence, reports
├── docker-scanner.js    # Docker scanner integration
├── docker-sandbox.js    # Docker container management
├── security/            # Workbench profiles, dependency checks, redaction
├── jobs/                # Bounded local async job service
├── llm/                 # Optional Ollama analysis
├── tests/               # Node test-runner suites
└── scanner/             # Legacy experimental CLI (not used by server.js)
```

## Sandbox hardening

Attacker/validator containers are restricted with memory, CPU and PID limits, dropped capabilities, `no-new-privileges`, a read-only root filesystem, a restricted tmpfs and an isolated Docker network.

## Testing

```bash
# Backend: unit/integration tests (Docker lab skipped by default)
cd backend && npm test

# Extension: compile + Node test suite
cd SentialAi && npm test

# Extension host smoke test (activation, commands, panel)
cd SentialAi && npm run test:host
# Another VS Code-compatible editor:
# SENTINELAI_VSCODE_EXECUTABLE=/absolute/path/to/editor npm run test:host
```

To add or expand a check: write a failing vulnerable/fixed fixture test first, state prerequisites and unsupported cases in the capabilities, keep passive checks passive, require explicit consent and a user-owned local target for active validation, assert that no raw credentials or PII reach reports, logs or the webview, and measure false positives and detection rate on a labeled corpus before claiming effectiveness.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `docker: command not found` | Docker is not installed or not on `PATH`. Restart the terminal. |
| `Cannot connect to the Docker daemon` | Linux: `sudo systemctl start docker`. Windows: start Docker Desktop. Then `docker info`. |
| `permission denied` connecting to Docker | Add your user to the `docker` group (see above). |
| `Synthetic target failed its health check` | `docker ps -a --filter "name=sentinelai"`, then `docker logs <id>`. Look for `ExitCode`, `OOMKilled`, network or permission errors. |
| `network ... not found` | A previous sandbox was interrupted. Remove only stale `sentinelai` networks. |
| `Attack result JSON parsing failed` | The attacker container did not return the expected JSON. Inspect its logs before blaming the network or target. |
| `LLM Disabled. Using static findings only.` | Not an error. Means `LLM_ENABLED=false`. |
| Ollama connection failure | `ollama list`, `curl http://localhost:11434/api/tags`, `ollama serve`. |
| Backend returns HTTP 500 | Read the backend terminal first. It logs the underlying error. |

Clean up crashed runs carefully, and only touch SentinelAI resources:

```bash
docker ps -a --filter "name=sentinelai"
docker rm -f <CONTAINER_ID>
```

Do not run aggressive cleanup commands such as `docker system prune` on a machine with containers or images you still need.

## Privacy and safety

- With local Ollama, source analysis stays on your machine. Workspace content selected for a scan is sent to the **local** backend only. Review the selected profile and collection rules before scanning sensitive repositories.
- Only run Project Runtime Validation against applications you own or are explicitly authorized to test.
- Do not expose the development backend to the internet without authentication, authorization, transport security and rate limiting.
- Do not mount sensitive host directories into attacker containers or run untrusted generated code outside the sandbox.
- Treat access to the Docker daemon as privileged access to the host.

## Known limitations

- Checks are best-effort and coverage-specific.
- Project Validation covers discovered routes on an explicitly local runtime and may miss routes or behavior behind authentication.
- Authenticated access control, business logic and real-browser scenarios are unsupported unless the capabilities report them as supported.
- VS Code-host acceptance has been run against a synthetic local fixture, not against a live application, and Safe Simulation / Project Validation are not exercised end-to-end by the host tests.
- There is no independently labeled benchmark corpus yet. **Synthetic lab results and fixture tests are regression checks, not detection-accuracy figures.**
- Large projects may take longer to analyze.

---

# Part 2: ServerRoamer

ServerRoamer is a local-first security layer for Linux servers. It combines continuous host monitoring, explainable detection, guarded firewall response, application-edge policy enforcement and auditable security decisions, aiming to reduce exposure without disrupting legitimate services or administrative access.

**Release status (7 December 2026):** the core monitor and a permanent loopback HTTPS gateway are deployed on the development Ubuntu host. Live gateway policy enforcement, local backend isolation and gateway audit ingestion have been verified. Production SSH enforcement, real application integration and comprehensive adversarial evaluation are **not yet verified**. This is a working development deployment, not a production security certification.

## Capabilities

| Area | Function | Current scope |
| --- | --- | --- |
| Authentication | Auth log collection and burst detection | Explainable alerts; guarded SSH source-response path |
| Network | IPv4/IPv6 TCP and UDP listener inventory, process attribution, established TCP counts | Namespace- and permission-dependent visibility |
| Web monitoring | Configured access logs; bounded injection/traversal indicators | Heuristic, alert-only; not a general WAF |
| Host monitoring | Resource, storage, package and selected process/file integrity signals | Configured targets, partial coverage |
| Firewall response | Bounded, temporary source-IP drops via a separate privileged broker and rollback guard | Isolated enforcement verified; production SSH action unverified |
| HTTPS gateway | Host, route, method, body-size, rate and connection policies | Permanent local deployment; production onboarding pending |
| Backend protection | Private Unix socket and restricted systemd service; optional private mTLS design | Local demonstration backend verified |
| Audit | Hash-chained primary audit, sealed archives, unique-event audit | Local verification; independent storage not yet verified |
| Inventory | Nginx, Apache and Caddy virtual hosts; read-only package and optional dependency advisory scans | Configuration/inventory, not proof of reachability or exploitability |

ServerRoamer does **not** automatically patch software, guarantee detection of every attack, or protect an upstream link already saturated by volumetric traffic. It complements application authorization, secure development, OS hardening and provider-side defenses.

## Architecture

```mermaid
flowchart TD
    A[Configured host and service signals] --> B[Unprivileged collectors]
    B --> C[Normalization and detection]
    C --> D[Policy and alert engine]
    D --> E[Local audit and journal]
    D --> F[Restricted response socket]
    F --> G[Privileged SSH response broker]
    G --> H[Owned nftables table and timed sets]
    I[Persistent rollback guard] --> H
    J[HTTPS client] --> K[ServerRoamer gateway]
    K --> L[Private application backend]
    K --> M[Gateway telemetry]
    M --> B
```

The observer needs neither root nor `CAP_NET_ADMIN`. The privileged broker accepts typed, bounded requests rather than arbitrary commands. The gateway applies request policies independently of the host firewall, and local monitoring continues independently of optional external evidence storage.

## Requirements

- Linux (Ubuntu/Debian is the initial target)
- Python 3.11+ with `venv` (the base runtime is dependency-free; optional integrations bring their own)
- systemd for managed services; nftables for the optional guarded firewall adapter
- Nginx and TLS credentials for the extended HTTPS gateway deployment
- Administrative approval for installation, service management, firewall configuration and protected log access

Docker is only used for isolated development validation. No GPU or language model is needed by the defense engine. Native Windows support is out of scope for the current release.

## Quick start: local observer

From the `ServerRoamer/` directory:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps -e .
```

Copy `config.example.json` to a private, git-ignored `config.json` and adjust only the sources and writable state/audit paths you need. The example may reference `/var/log/auth.log`, which an ordinary user might not be able to read. Never overwrite a protected installed configuration with the example.

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --once       # one collection cycle
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --diagnose
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --list-ports
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --monitor    # repeats until Ctrl-C
```

Port inventory describes the *visible network namespace*, not the full externally reachable attack surface. Treat unavailable or degraded collectors as coverage gaps, and never run the observer as root to force visibility.

Read-only inventory and security info:

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --security-status
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --inventory-sites
```

Virtual-host inventory counts configuration blocks for explicitly configured roots, not live websites. Package inventory does not install updates. Optional `pip-audit` scanning needs a reviewed, exact-pinned requirements file and advisory database access, and does not establish exploitability.

## Managed Linux deployment

Review the scripts and host-specific configuration before running privileged operations.

```sh
# Fresh installation only:
sudo sh deploy/install-serverroamer.sh

# Existing installation only (alternative to the above):
sudo sh deploy/update-serverroamer.sh
```

The installer creates the protected service configuration and units and leaves the observer **stopped**. The updater backs up installed files and preserves existing configuration. Neither enables production firewall enforcement. Inspect the resulting configuration before starting a new observer, and enter administrator credentials only at the local terminal.

Installed locations:

- Source: `/opt/serverroamer/`
- Protected configuration: `/etc/serverroamer/config.json`
- Private state and audit: `/var/lib/serverroamer/`

### Service health

```sh
systemctl status serverroamer.service --no-pager
systemctl status serverroamer-response.socket --no-pager
systemctl status serverroamer-firewall-rollback.service --no-pager
systemctl status serverroamer-inventory.timer --no-pager
journalctl -u serverroamer.service -n 30 --no-pager
```

For the extended gateway deployment, also check `serverroamer-gateway.service` and (demo only) `serverroamer-local-backend.service`. The response service can be inactive when its socket is idle, and an active unit alone is not proof of enforcement.

### HTTPS gateway

The verified local demonstration listens on `127.0.0.1:8443` with a locally generated certificate. The backend is reachable only through a restricted Unix socket. The gateway is separate from the distribution Nginx service and needs a reviewed backend, compatible routes/methods, TLS trust configuration and dedicated gateway configuration. The core installer alone does not provision it. The local certificate is not a public production certificate. **Do not expose the demonstration gateway or vulnerable development targets to the internet.** See `ServerRoamer/FINAL.md` for production onboarding requirements.

## Auditing and evidence

```sh
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --verify-audit
PYTHONPATH=src .venv/bin/python -m serverroamer.cli --config config.json --audit-retention-status
```

For an installed service, inspect private files only as an authorized operator (`sudo ls -l /var/lib/serverroamer/`). The primary audit, sealed archives, continuity metadata and unique-event audit are persistent evidence, not disposable cache. The installed rolling policy uses a 10 MB primary active-audit limit, so older records can be lost under it. Don't change retention or delete evidence during ordinary cleanup.

Local hash-chain verification is **not** immutable protection against a host administrator. Independent checkpoints and optional separately administered Object Lock storage are described in `ServerRoamer/FINAL.md`.

## Operational safety

- Keep the observer unprivileged and separate from the response broker.
- Leave general inbound default-deny enforcement disabled until required services, management access and recovery are independently reviewed.
- Use explicit management allowlists, short TTLs, bounded responses, clean evidence and persistent rollback for authorized SSH source mitigation.
- Treat gateway blocks, alert-only detections and actually prevented exploits as different outcomes.
- Do not log raw request bodies, credentials, cookies or query values in ServerRoamer evidence.
- Investigate changed file baselines; never auto-trust current content after an integrity alert.
- Keep production services isolated from experimental targets, and do not give model-generated commands access to privileged interfaces.
- For read-only firewall inspection, use `sudo nft list ruleset`. Do not flush unrelated rules.

The public repository must not include runtime configuration, credentials, private logs, audit files, local reports or generated archives.

---

## Documentation

| Document | Contents |
| --- | --- |
| `SentialAi/CURRENT-STATUS.md`, `SentialAi/PROGRESS.md` | Extension status and progress |
| `backend/CURRENT-STATUS.md`, `backend/PROGRESS.md` | Backend status, shared remaining work and progress |
| `backend/SECURITY-WORKBENCH.md` | Detailed API and workflow guide |
| `backend/PROJECT-VALIDATION-COVERAGE.md` | Implemented validation checks and coverage gaps |
| `ServerRoamer/PROGRESS.md` | Implementation history and verified results |
| `ServerRoamer/FINAL.md` | Target architecture, safeguards, production checklist and evaluation criteria |

## Contributing

1. Fork the repository and create a feature branch.
2. Follow the existing code style and add tests for new behavior.
3. Update documentation, and make sure all tests pass.
4. Open a pull request.

## License

The backend is licensed under ISC (see `LICENSE`). Check the license files of the other folders before redistribution.
