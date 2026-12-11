# SentinelAI — Windows Installation and Execution Guide

**Project:** SentinelAI — AI-Assisted Security Analysis and Project Validation  
**Platform:** Windows 10/11 with WSL2 (Ubuntu)  
**Purpose:** Transfer SentinelAI from the existing Linux development machine to another Windows computer while preserving all major functionality.

---

## 1. Recommended Setup

SentinelAI should use the following arrangement:

| Component | Where it runs |
|---|---|
| VS Code interface | Windows |
| SentinelAI VS Code extension | WSL2 extension development host |
| Node.js backend | Ubuntu (WSL2) |
| Static security scanner | Existing Docker-based scanner |
| Ollama AI model | Ubuntu (WSL2), recommended |
| Docker containers | Docker Desktop using Linux containers |
| Safe Simulation | SentinelAI Docker sandbox |
| Project Validation | Docker security runner against an authorized local development application |
| Gmail SMTP | SentinelAI backend |
| Generated reports | WSL2 project directory |

Using WSL2 is recommended because your current project was developed and tested on Linux. This reduces differences in file paths, process execution, dependencies, and Docker integration.

## 2. Install Required Software on Windows

Install the following applications:

| Software | Download |
|---|---|
| Visual Studio Code | https://code.visualstudio.com |
| Git for Windows | https://git-scm.com/downloads/win |
| Docker Desktop | https://www.docker.com/products/docker-desktop |
| WSL2 / Ubuntu | Installed through Windows PowerShell |
| Node.js | Installed inside Ubuntu |
| Ollama | Installed inside Ubuntu |

### 2.1 Enable WSL2

Open **Windows PowerShell as Administrator** and run:

```powershell
wsl --install -d Ubuntu
```

Restart Windows if requested.

Launch Ubuntu, create your Linux username and password, then verify:

```powershell
wsl --list --verbose
```

Ubuntu should appear with WSL version 2.

### 2.2 Configure Docker Desktop

Open Docker Desktop and:

1. Enable **Use the WSL 2 based engine** in Settings → General.
2. Enable integration for Ubuntu in Settings → Resources → WSL Integration.
3. Ensure Docker is running in **Linux containers mode**.
4. Apply the settings and restart Docker Desktop if required.

Inside Ubuntu, verify:

```bash
docker version
docker info
docker run --rm hello-world
```

**Expected:** Docker commands execute successfully from Ubuntu without connecting to an unavailable daemon.

## 3. Prepare Ubuntu Dependencies

Open your Ubuntu terminal.

Update package lists and install development tools:

```bash
sudo apt update
sudo apt install -y \
  git \
  curl \
  build-essential \
  python3 \
  python3-pip \
  python3-venv \
  ca-certificates
```

### 3.1 Install Node.js

Use a Node.js version compatible with your current project. Node.js 20 was used during your recent verification; start with that version to minimize migration differences.

Install Node.js 20 using NVM:

```bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | bash
```

Close and reopen the Ubuntu terminal, then:

```bash
nvm install 20
nvm use 20
node --version
npm --version
```

If a newer Node.js version is required by the project's package configuration, upgrade deliberately and rerun all tests.

## 4. Transfer the SentinelAI Project

Your existing Linux directories were:

```text
~/Vatshal/
├── SentialAi/
└── backend/
```

You do not need the same Windows username or absolute path.

For example, your Windows computer may have:

```text
C:\Users\Student\
```

But inside Ubuntu you can use:

```text
/home/<ubuntu-user>/Vatshal/
```

The Linux username will be determined automatically by Ubuntu.

### Recommended project location

```bash
mkdir -p ~/Vatshal
cd ~/Vatshal
```

Copy both the latest `SentialAi` and `backend` directories from your original machine, preferably through a private Git repository or a trusted file-transfer method.

If using Git:

```bash
cd ~/Vatshal
git clone <YOUR_PRIVATE_REPOSITORY_URL>
```

Ensure the repository contains the correct `SentialAi` and `backend` folders.

**Important:** Preserve the actual folder name `SentialAi`. Do not rename it to `SentinelAI` without updating the project references, because Linux filenames are case-sensitive.

Avoid transferring `node_modules` from the Linux machine. Dependencies must be installed again.

## 5. Install Project Dependencies

In Ubuntu:

### Backend

```bash
cd ~/Vatshal/backend

if [ -f package-lock.json ]; then
  npm ci
else
  npm install
fi
```

### VS Code extension

```bash
cd ~/Vatshal/SentialAi

if [ -f package-lock.json ]; then
  npm ci
else
  npm install
fi
```

Build the extension:

```bash
npm run compile
```

**Expected:** TypeScript compilation finishes without errors.

## 6. Configure the Backend Environment

Create or copy the backend environment file to:

```text
~/Vatshal/backend/.env
```

The file should contain your required settings. A starting example is:

```dotenv
PORT=3000

# Ollama
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_NUM_CTX=2048
OLLAMA_TIMEOUT_MS=150000
SENTINEL_LLM_CONCURRENCY=1

# Email
MAIL_ENABLED=true
MAIL_HOST=smtp.gmail.com
MAIL_PORT=465
MAIL_SECURE=true

MAIL_USER=YOUR_GMAIL_ADDRESS
MAIL_PASS=YOUR_GOOGLE_APP_PASSWORD

MAIL_TO=YOUR_SUPERVISOR_EMAIL
MAIL_CC=
MAIL_BCC=

MAIL_FROM_NAME=SentinelAI Security
```

Check the backend source for the exact Ollama URL variable and other model-related variable names before relying on this template.

**Do not commit `.env` to Git.**

Your Google App Password can generally be reused on the Windows machine; moving computers does not automatically require generating a new one.

If the application loads `.env` at startup, confirm that the selected startup command loads it. Otherwise, export the variables into the running shell.

## 7. Install and Configure Ollama

For the simplest single-environment setup, install Ollama inside Ubuntu.

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Start the Ollama service if it has not started automatically:

```bash
ollama serve
```

Use a second Ubuntu terminal to download the model:

```bash
ollama pull qwen2.5:3b
```

Test the installation:

```bash
ollama list
```

Verify the API:

```bash
curl http://127.0.0.1:11434/api/tags
```

If Ollama runs automatically as a service, do not start another instance on the same port.

### AI settings

Your verified configuration was:

```text
Model: qwen2.5:3b
Batch size: 3
Concurrency: 1
Maximum attempts: 1
```

The analyzer was modified so that a failed AI batch is not retried. The other batches continue, while unsuccessful analysis should be reported as partial coverage.

On a lower-memory Windows computer, AI processing may still take longer or time out.

## 8. Starting SentinelAI — Two Modes

You previously established two independent startup modes.

These must remain available.

### Mode A — AI Enabled

Use this when you want Static Analysis and Ollama AI review.

Open an Ubuntu terminal:

```bash
cd ~/Vatshal/backend

set -a
source .env
set +a

LLM_ENABLED=true \
SENTINEL_LLM_CONCURRENCY=1 \
OLLAMA_NUM_CTX=2048 \
OLLAMA_TIMEOUT_MS=150000 \
node server.js
```

**Expected backend log:**

```text
[server] Running on http://localhost:3000
[server] Model: qwen2.5:3b
[server] LLM: enabled
```

### Mode B — AI Disabled

Use this when you want a quicker scan without Ollama.

```bash
cd ~/Vatshal/backend

set -a
source .env
set +a

LLM_ENABLED=false \
node server.js
```

**Expected backend log:**

```text
[server] Running on http://localhost:3000
[server] LLM: disabled
```

Both modes should retain static scanning, Safe Simulation, Project Validation, and reporting, subject to their independent dependencies.

Use only one backend process at a time. Stop the running backend with `Ctrl+C` before switching modes.

**Important:** Shell-loading `.env` with `source` assumes its values use valid shell syntax. Quote values containing spaces, such as `MAIL_FROM_NAME="SentinelAI Security"`.

## 9. Start the VS Code Extension

Install the **WSL** extension in Windows VS Code.

Open Ubuntu:

```bash
cd ~/Vatshal/SentialAi
code .
```

VS Code should connect to the Ubuntu environment.

Check that the bottom-left status area indicates a WSL connection.

Then:

1. Open the `SentialAi` extension project.
2. Run `npm run compile` if it has not been built.
3. Press **F5** to launch the VS Code Extension Development Host.
4. In the development host, open the application project you intend to analyze.
5. Launch the SentinelAI Workbench from the extension's registered command.

Do not confuse the SentinelAI extension source project with the application being scanned. The extension can be developed from one folder and inspect another project in the Extension Development Host.

## 10. Verify Backend Communication

Open a separate Ubuntu terminal:

```bash
curl -i http://127.0.0.1:3000/security/capabilities
```

Expected HTTP status:

```text
HTTP/1.1 200 OK
```

If it fails, verify that `node server.js` is still running and that no other application owns port 3000.

## 11. Safe Simulation

Safe Simulation executes synthetic security fixtures and does not confirm vulnerabilities in the project being analyzed.

Your earlier successful run produced:

```text
Planned: 44
Executed: 44
Skipped: 0
Not applicable: 0
```

To verify the Windows setup:

1. Open SentinelAI Workbench.
2. Select **Safe Simulation**.
3. Start the simulation.
4. Verify that its results appear.
5. Confirm that the report labels them as synthetic findings.

Do not interpret a synthetic success as proof that the selected project is vulnerable.

## 12. Project Validation

Project Validation is designed to detect an already-running local application and test its endpoints using controlled Docker-based security probes.

### Preparation

Start a disposable development version of the application being analyzed.

For example, if the selected project uses a Vite development server:

```bash
cd ~/Vatshal/<YOUR_TEST_APPLICATION>
npm install
npm run dev
```

Its runtime might be:

```text
http://127.0.0.1:5173
```

The actual URL depends on the project.

### Validation workflow

1. Open the application project inside the VS Code Extension Development Host.
2. Start a SentinelAI workspace scan.
3. Allow the static-analysis checkpoint to become available.
4. Enable Project Validation consent.
5. Authorize Project Validation.
6. Verify the automatically detected runtime URL.
7. Start bounded Docker-based testing against that explicitly authorized local target.
8. Review the validation results and evidence.

Your backend was previously fixed to avoid the 30-second authorization expiry. Verify that the migrated project contains those fixes.

### Important security restrictions

Use a disposable application instance and test data. The Docker security runner is isolated, but an application running directly on Windows or WSL is not automatically isolated simply because its attacker runs in Docker.

If the intended application is not detected, do not blindly accept another service on a fallback port.

On Windows, also verify that Docker containers can reach the authorized runtime. WSL networking and Docker Desktop networking may differ from your original Linux host.

## 13. Supervisor Email Configuration

SentinelAI already includes a mail implementation under:

```text
backend/mail/
├── mail-config.js
├── mailer.js
└── mail-routes.js
```

SMTP authentication was successfully tested on the original machine.

### Test SMTP authentication on Windows

In Ubuntu:

```bash
cd ~/Vatshal/backend

node - <<'NODE'
const fs = require('fs');

if (fs.existsSync('.env') && process.loadEnvFile) {
  process.loadEnvFile('.env');
}

const nodemailer = require('nodemailer');

const transport = nodemailer.createTransport({
  host: process.env.MAIL_HOST,
  port: Number(process.env.MAIL_PORT),
  secure: process.env.MAIL_SECURE === 'true',
  auth: {
    user: process.env.MAIL_USER,
    pass: process.env.MAIL_PASS
  }
});

transport.verify()
  .then(() => console.log('SMTP authentication successful'))
  .catch(error => {
    console.error('SMTP error:', error.code || error.name);
    process.exitCode = 1;
  });
NODE
```

This verifies SMTP authentication but does **not** send a report.

The final application test must confirm that the report-email endpoint is invoked, that the correct report is attached or included, and that delivery reaches the configured supervisor.

**Do not claim successful supervisor delivery based only on SMTP authentication.**

## 14. Unified Project Report

SentinelAI generated a report on the original machine at:

```text
~/Vatshal/backend/reports/SentinelAI_Security_Report.md
```

On the new Windows machine, the equivalent WSL path should be under the new user's home directory.

Check it with:

```bash
cd ~/Vatshal/backend
ls -lh reports/
```

Open the Markdown report:

```bash
cat reports/SentinelAI_Security_Report.md
```

The report should accurately distinguish:

- Static Analysis
- AI-assisted Analysis
- Safe Simulation
- Project Validation
- Coverage and limitations
- Actual observed evidence and remediation

The reporting format should not represent synthetic attack success as a confirmed vulnerability in the actual project.

## 15. Final Verification Commands

Run all of the following in Ubuntu after installation.

### Extension compilation

```bash
cd ~/Vatshal/SentialAi
npm run compile
```

### Backend tests

```bash
cd ~/Vatshal/backend
npm test
```

Your original machine passed:

```text
31 tests
31 passed
0 failed
```

### LLM behavior

```bash
cd ~/Vatshal/backend

grep -n 'const maxAttempts' llm/analyzer.js

SENTINEL_LLM_CONCURRENCY=1 node -e \
"console.log(require('./llm/analyzer').getAnalysisSettings())"
```

Expected:

```text
const maxAttempts = 1;

fileBatchSize: 3
concurrency: 1
maxFindingBatchChars: 6000
```

### Docker

```bash
docker info
docker ps -a
```

### Backend

```bash
curl -I http://127.0.0.1:3000/security/capabilities
```

If `HEAD` is not supported by the API route, use:

```bash
curl -i http://127.0.0.1:3000/security/capabilities
```

### Reports

```bash
cd ~/Vatshal/backend
ls -lah reports/
```

## 16. Troubleshooting

| Problem | What to check |
|---|---|
| `node: command not found` | Install Node.js inside Ubuntu, not just Windows |
| Docker unavailable | Start Docker Desktop and enable Ubuntu WSL integration |
| Cannot connect to port 3000 | Check that the backend process is running |
| Ollama unavailable | Start Ollama and check port 11434 |
| LLM disabled | Start the backend using the AI-enabled command |
| LLM batch retries | Confirm `maxAttempts = 1` |
| Safe Simulation stuck | Confirm the migrated extension includes the `workbenchSimulation` handler |
| Project Validation HTTP 409 | Verify the checkpoint authorization fixes and start a fresh scan |
| Project runtime not found | Start the intended application and check its URL |
| Docker attacker cannot reach project | Inspect Docker Desktop/WSL networking and target authorization |
| SMTP authentication fails | Check Gmail App Password and mail environment variables |
| Supervisor receives no report | Verify the report-email route and delivery logs |
| Reports missing | Verify report generation, permissions, and retention settings |

## 17. Final Windows Startup Checklist

Before demonstrating SentinelAI, verify:

- [ ] Docker Desktop is running with Ubuntu WSL integration.
- [ ] Project source and both SentinelAI directories are present.
- [ ] Backend dependencies are installed.
- [ ] Extension compiles.
- [ ] Ollama and `qwen2.5:3b` are available if AI mode is required.
- [ ] The correct backend startup mode is selected.
- [ ] Backend capabilities endpoint responds successfully.
- [ ] VS Code Extension Development Host launches.
- [ ] Static Analysis completes.
- [ ] Safe Simulation generates synthetic results.
- [ ] Project Validation detects and tests the authorized local development application.
- [ ] Unified report is generated.
- [ ] SMTP authentication succeeds.
- [ ] Supervisor report delivery is verified.

**Final note:** Paths can be different on the Windows computer. The essential requirements are preserving the project structure, running the compatible toolchain inside WSL2, configuring the correct environment variables, and verifying the Docker/runtime communication on the new machine.
