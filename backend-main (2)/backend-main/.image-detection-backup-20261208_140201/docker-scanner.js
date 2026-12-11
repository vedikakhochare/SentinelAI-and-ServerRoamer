'use strict';

const Docker = require('dockerode');
const fs = require('fs');
const os = require('os');
const path = require('path');


const docker = new Docker();

const SCANNER_IMAGE =
    process.env.SENTINEL_SCANNER_IMAGE ||
    'sentinelai-scanner@sha256:12409d64fc81b229982bdad27749a4f35013f975dcb88d96e561b421d7ccd212';

const CONTAINER_TIMEOUT =
    Number(
        process.env.SENTINEL_SCANNER_TIMEOUT ||
        180000
    );

const SOURCE_EXTENSIONS = new Set([
    '.js',
    '.jsx',
    '.ts',
    '.tsx',
    '.mjs',
    '.cjs',
    '.py',
    '.java',
    '.c',
    '.h',
    '.cpp',
    '.cc',
    '.cxx',
    '.hpp',
    '.cs',
    '.go',
    '.rs',
    '.php',
    '.rb',
    '.swift',
    '.kt',
    '.kts',
    '.scala',
    '.dart',
    '.sql',
    '.html',
    '.htm',
    '.vue',
    '.svelte',
    '.json',
    '.yaml',
    '.yml',
    '.xml',
    '.sh',
    '.bash',
    '.zsh',
    '.ps1',
    '.env',
]);

const SPECIAL_SOURCE_FILES = new Set([
    'dockerfile',
    'nginx.conf',
    'application.yml',
    'application.yaml',
]);

const IGNORED_PARTS = [
    'node_modules',
    '.git',
    '.svn',
    '.hg',
    '.github',
    '.gitlab',
    'dist',
    'build',
    'coverage',
    '.next',
    '.nuxt',
    '.venv',
    'venv',
    '__pycache__',
    '.pytest_cache',
    '.idea',
    '.vscode',
    'target',
    'vendor',
    'out',
];

const IGNORED_FILES = new Set([
    'package-lock.json',
    'yarn.lock',
    'pnpm-lock.yaml',
    'composer.lock',
    'license',
    'license.md',
    'license.txt',
]);

async function checkDocker() {
    try {
        const info =
            await docker.info();

        return {
            ok: true,
            version:
                info.ServerVersion ||
                '',
        };
    } catch (error) {
        return {
            ok: false,
            reason: String(
                error?.message ||
                error
            ),
        };
    }
}

async function imageExists(
    imageName
) {
    try {
        await docker
            .getImage(imageName)
            .inspect();

        return true;
    } catch {
        return false;
    }
}

function filterSourceFiles(
    files
) {
    if (
        !Array.isArray(files)
    ) {
        return [];
    }

    const filtered =
        files.filter(file => {
            if (
                !file ||
                typeof file !==
                    'object'
            ) {
                return false;
            }

            const filePath =
                String(
                    file.path ||
                    ''
                )
                    .replace(
                        /\\/g,
                        '/'
                    )
                    ;

            if (!filePath) {
                return false;
            }

            const lowerPath =
                filePath.toLowerCase();

            if (
                path.posix.isAbsolute(lowerPath) ||
                /^[a-z]:\//i.test(lowerPath) ||
                lowerPath.split('/').some(part => part === '..')
            ) {
                return false;
            }

            const pathParts =
                lowerPath.split('/');

            if (
                IGNORED_PARTS.some(
                    part =>
                        pathParts.includes(
                            part
                        )
                )
            ) {
                return false;
            }

            const baseName =
                path.basename(
                    lowerPath
                );

            if (
                IGNORED_FILES.has(
                    baseName
                )
            ) {
                return false;
            }

            if (
                baseName.startsWith(
                    'readme'
                )
            ) {
                return false;
            }

            if (
                SPECIAL_SOURCE_FILES.has(
                    baseName
                )
            ) {
                return true;
            }

            const extension =
                path
                    .extname(
                        lowerPath
                    )
                    .toLowerCase();

            return (
                SOURCE_EXTENSIONS.has(
                    extension
                )
            );
        });

    console.log(
        `[docker-scanner] File filter: ${files.length} -> ${filtered.length}`
    );

    return filtered;
}

function writeScanFiles(
    files,
    scanDirectory
) {
    const normalizedRoot =
        path.resolve(
            scanDirectory
        );

    for (
        const file of files
    ) {
        const relativePath =
            String(
                file.path ||
                'file.txt'
            )
                .replace(
                    /\\/g,
                    '/'
                )
                .replace(
                    /^\/+/,
                    ''
                );

        if (!relativePath) {
            continue;
        }

        const destination =
            path.resolve(
                scanDirectory,
                relativePath
            );

        if (
            destination !==
                normalizedRoot &&
            !destination.startsWith(
                normalizedRoot +
                path.sep
            )
        ) {
            console.warn(
                `[docker-scanner] Skipping unsafe path: ${relativePath}`
            );

            continue;
        }

        fs.mkdirSync(
            path.dirname(
                destination
            ),
            {
                recursive: true,
            }
        );

        fs.writeFileSync(
            destination,
            String(
                file.code ||
                ''
            ),
            'utf8'
        );
    }
}

function makeScanFilesReadable(
    scanDirectory
) {
    try {
        fs.chmodSync(scanDirectory, 0o755);
    } catch {
        // The scanner needs directory traversal even when files are individually readable.
    }

    const stack = [
        scanDirectory,
    ];

    while (
        stack.length > 0
    ) {
        const current =
            stack.pop();

        let entries;

        try {
            entries =
                fs.readdirSync(
                    current,
                    {
                        withFileTypes:
                            true,
                    }
                );
        } catch {
            continue;
        }

        for (
            const entry of
                entries
        ) {
            const entryPath =
                path.join(
                    current,
                    entry.name
                );

            if (
                entry.isDirectory()
            ) {
                try {
                    fs.chmodSync(
                        entryPath,
                        0o755
                    );
                } catch {
                    // Ignore permission failures.
                }

                stack.push(
                    entryPath
                );

                continue;
            }

            try {
                fs.chmodSync(
                    entryPath,
                    0o644
                );
            } catch {
                // Ignore permission failures.
            }
        }
    }
}

function buildScannerCommand(
    fileCount
) {
    return [
        'set -u',

        'export HOME=/tmp',
        'export XDG_CACHE_HOME=/tmp/.cache',
        'export XDG_CONFIG_HOME=/tmp/config',
        'export SEMGREP_LOG_FILE=/tmp/.semgrep/log.json',
        'export SEMGREP_SETTINGS_FILE=/tmp/.semgrep/settings.yml',
        'mkdir -p "$HOME" "$XDG_CACHE_HOME/semgrep" "$XDG_CONFIG_HOME" /tmp/.semgrep',
        'chmod 700 /tmp/.semgrep',

        'echo "[scan] Running Semgrep..." >&2',

        'rm -f /tmp/semgrep.json /tmp/semgrep-error.log',

        'find /workspace -type f -print > /tmp/semgrep-targets.txt',
        'if [ -s /tmp/semgrep-targets.txt ]; then xargs -r semgrep --config /opt/sentinelai/rules/javascript.yml --json --no-git-ignore < /tmp/semgrep-targets.txt > /tmp/semgrep.json 2>/tmp/semgrep-error.log; printf "%s" "$?" > /tmp/semgrep-exit-code; else printf \'{"version":"1.0","results":[],"errors":[],"paths":{"scanned":[]}}\' > /tmp/semgrep.json; printf "0" > /tmp/semgrep-exit-code; fi',

        'if [ ! -s /tmp/semgrep.json ]; then',
        '  printf \'{"results":[]}\' > /tmp/semgrep.json',
        'fi',

        'echo "[scan] Running Bandit..." >&2',

        'rm -f /tmp/bandit.json',

        'bandit -r /workspace -f json -o /tmp/bandit.json 2>/tmp/bandit-error.log; printf "%s" "$?" > /tmp/bandit-exit-code',

        'if [ ! -s /tmp/bandit.json ]; then',
        '  printf \'{"results":[]}\' > /tmp/bandit.json',
        'fi',

        'printf "__SENTINEL_RESULT_START__\\n"',

        `python3 -c 'import json, os; s=json.load(open("/tmp/semgrep.json")); b=json.load(open("/tmp/bandit.json")); sc=int(open("/tmp/semgrep-exit-code").read()) if os.path.exists("/tmp/semgrep-exit-code") else 127; bc=int(open("/tmp/bandit-exit-code").read()) if os.path.exists("/tmp/bandit-exit-code") else 127; tools={"semgrep":{"status":"complete" if sc in (0,1) else "failed","exitCode":sc},"bandit":{"status":"complete" if bc in (0,1) else "failed","exitCode":bc}}; overall="complete" if all(t["status"]=="complete" for t in tools.values()) else "inconclusive"; print(json.dumps({"semgrep":s.get("results",[]),"bandit":b.get("results",[]),"filesScanned":${Number(fileCount)},"coverage":{"status":overall,"tools":tools}}))'`,

        'printf "__SENTINEL_RESULT_END__\\n"',
    ].join('\n');
}

function decodeDockerLogs(
    buffer
) {
    if (
        !Buffer.isBuffer(
            buffer
        )
    ) {
        return String(
            buffer ||
            ''
        );
    }

    if (
        buffer.length === 0
    ) {
        return '';
    }

    let offset = 0;
    let output = '';

    while (
        offset + 8 <=
        buffer.length
    ) {
        const streamType =
            buffer[offset];

        const reserved1 =
            buffer[offset + 1];

        const reserved2 =
            buffer[offset + 2];

        const reserved3 =
            buffer[offset + 3];

        const looksLikeHeader =
            (
                streamType === 0 ||
                streamType === 1 ||
                streamType === 2
            ) &&
            reserved1 === 0 &&
            reserved2 === 0 &&
            reserved3 === 0;

        if (
            !looksLikeHeader
        ) {
            return buffer.toString(
                'utf8'
            );
        }

        const payloadLength =
            buffer.readUInt32BE(
                offset + 4
            );

        const payloadStart =
            offset + 8;

        const payloadEnd =
            payloadStart +
            payloadLength;

        if (
            payloadEnd >
            buffer.length
        ) {
            return buffer.toString(
                'utf8'
            );
        }

        output +=
            buffer
                .subarray(
                    payloadStart,
                    payloadEnd
                )
                .toString(
                    'utf8'
                );

        offset =
            payloadEnd;
    }

    if (
        offset !==
        buffer.length
    ) {
        output +=
            buffer
                .subarray(
                    offset
                )
                .toString(
                    'utf8'
                );
    }

    return output;
}

function extractScannerResult(
    logs
) {
    const startMarker =
        '__SENTINEL_RESULT_START__';

    const endMarker =
        '__SENTINEL_RESULT_END__';

    const text =
        decodeDockerLogs(
            logs
        );

    const startIndex =
        text.indexOf(
            startMarker
        );

    if (
        startIndex === -1
    ) {
        console.error(
            '[docker-scanner] Result start marker not found.'
        );

        return null;
    }

    const jsonStart =
        startIndex +
        startMarker.length;

    const endIndex =
        text.indexOf(
            endMarker,
            jsonStart
        );

    if (
        endIndex === -1
    ) {
        console.error(
            '[docker-scanner] Result end marker not found.'
        );

        return null;
    }

    const jsonText =
        text
            .slice(
                jsonStart,
                endIndex
            )
            .trim();

    if (!jsonText) {
        console.error(
            '[docker-scanner] Scanner result JSON is empty.'
        );

        return null;
    }

    try {
        const result =
            JSON.parse(
                jsonText
            );

        if (
            !result ||
            !Array.isArray(
                result.semgrep
            ) ||
            !Array.isArray(
                result.bandit
            )
        ) {
            throw new Error(
                'Scanner result has an invalid structure.'
            );
        }

        return {
            semgrep:
                result.semgrep,

            bandit:
                result.bandit,

            coverage: result.coverage && typeof result.coverage === 'object'
                ? result.coverage
                : { status: 'unknown', reason: 'Scanner did not report per-tool execution coverage.' },

            filesScanned:
                Number(
                    result.filesScanned ||
                    0
                ),
        };
    } catch (error) {
        console.error(
            '[docker-scanner] Result JSON parse failed:',
            error.message
        );

        console.error(
            '[docker-scanner] JSON length:',
            jsonText.length
        );

        return null;
    }
}

async function runScannersInContainer(
    files,
    { signal, onEvent } = {}
) {
    const exists =
        await imageExists(
            SCANNER_IMAGE
        );

    if (!exists) {
        throw new Error(
            `Docker image ${SCANNER_IMAGE} is missing. Build it first.`
        );
    }

    const scanDirectory =
        fs.mkdtempSync(
            path.join(
                os.tmpdir(),
                'sentinelai-scan-'
            )
        );

    let container;
    let timeoutHandle;
    let rejectAbort;
    const abortPromise = new Promise((_, reject) => { rejectAbort = reject; });
    // Cancellation may arrive while Docker is creating the container.
    abortPromise.catch(() => {});
    const onAbort = () => {
        const error = new Error('Static scan cancelled.');
        error.name = 'AbortError';
        rejectAbort(error);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) onAbort();

    try {
        writeScanFiles(files, scanDirectory);
        makeScanFilesReadable(scanDirectory);
        container =
            await docker.createContainer({
                Image:
                    SCANNER_IMAGE,

                Entrypoint:
                    [],

                Cmd: [
                    'sh',
                    '-c',
                    buildScannerCommand(files.length),
                ],

                WorkingDir:
                    '/workspace',

                HostConfig: {
                    UsernsMode: 'private',
                    User: '10001:10001',
                    ReadonlyRootfs: true,
                    Tmpfs: {
                        '/tmp': 'rw,noexec,nosuid,size=64m,uid=10001,gid=10001,mode=1777',
                    },
                    Binds: [
                        `${scanDirectory}:/workspace:ro`,
                        `${path.resolve(__dirname, 'scanner/rules/javascript.yml')}:/opt/sentinelai/rules/javascript.yml:ro`,
                    ],

                    Memory:
                        512 *
                        1024 *
                        1024,

                    NanoCpus:
                        1_000_000_000,

                    PidsLimit:
                        256,

                    CapDrop: [
                        'ALL',
                    ],

                    SecurityOpt: [
                        'no-new-privileges:true',
                    ],

                    AutoRemove:
                        false,
                },
            });

        if (signal?.aborted) await abortPromise;
        await container.start();
        if (signal?.aborted) await abortPromise;

        const timeoutPromise =
            new Promise(
                (
                    _,
                    reject
                ) => {
                    timeoutHandle =
                        setTimeout(
                            () => {
                                reject(
                                    new Error(
                                        'Scanner container timed out.'
                                    )
                                );
                            },
                            CONTAINER_TIMEOUT
                        );
                }
            );

        const waitResult =
            await Promise.race([
                container.wait(),
                timeoutPromise,
                abortPromise,
            ]);

        if (
            timeoutHandle
        ) {
            clearTimeout(
                timeoutHandle
            );

            timeoutHandle =
                null;
        }

        const rawLogs =
            await container.logs({
                stdout: true,
                stderr: true,
            });


        console.log(
            `[docker-scanner] Container exited with code ${waitResult.StatusCode}`
        );

        const result =
            extractScannerResult(
                rawLogs
            );

        if (result) {
            if (
                waitResult.StatusCode !==
                0
            ) {
                console.warn(
                    `[docker-scanner] Scanner container exited with non-zero status ${waitResult.StatusCode}, but returned a valid result.`
                );
            }

            return result;
        }

        throw new Error('Scanner returned no valid result.');
    } finally {
        signal?.removeEventListener('abort', onAbort);
        if (
            timeoutHandle
        ) {
            clearTimeout(
                timeoutHandle
            );
        }

        if (container) {
            try {
                await container.remove({
                    force: true,
                });
            } catch {
                // Ignore cleanup failures.
            }
        }

        try {
            fs.rmSync(
                scanDirectory,
                {
                    recursive: true,
                    force: true,
                }
            );
        } catch {
            // Ignore cleanup failures.
        }
    }
}

function convertSemgrepSeverity(
    severity
) {
    const value =
        String(
            severity ||
            ''
        ).toUpperCase();

    if (
        value === 'ERROR'
    ) {
        return 'HIGH';
    }

    if (
        value === 'WARNING'
    ) {
        return 'MEDIUM';
    }

    if (
        value === 'INFO'
    ) {
        return 'LOW';
    }

    return 'MEDIUM';
}

function convertBanditSeverity(
    severity
) {
    const value =
        String(
            severity ||
            ''
        ).toUpperCase();

    if (
        value === 'HIGH'
    ) {
        return 'HIGH';
    }

    if (
        value === 'MEDIUM'
    ) {
        return 'MEDIUM';
    }

    return 'LOW';
}

function convertSemgrepType(
    checkId,
    message
) {
    const text =
        `${checkId || ''} ${message || ''}`
            .toLowerCase();

    if (
        text.includes(
            'sql'
        )
    ) {
        return 'SQL Injection';
    }

    if (
        text.includes(
            'xss'
        ) ||
        text.includes(
            'cross-site'
        )
    ) {
        return 'Cross-Site Scripting';
    }

    if (
        text.includes(
            'command'
        ) ||
        text.includes(
            'shell'
        )
    ) {
        return 'Command Injection';
    }

    if (
        text.includes(
            'path'
        ) ||
        text.includes(
            'traversal'
        )
    ) {
        return 'Path Traversal';
    }

    if (
        text.includes(
            'deserial'
        )
    ) {
        return 'Insecure Deserialization';
    }

    if (
        text.includes(
            'secret'
        ) ||
        text.includes(
            'credential'
        )
    ) {
        return 'Hardcoded Secret';
    }

    if (
        text.includes(
            'ssrf'
        )
    ) {
        return 'SSRF';
    }

    return (
        checkId ||
        'Security Issue'
    );
}

function convertBanditType(
    testId
) {
    const id =
        String(
            testId ||
            ''
        ).toUpperCase();

    const mapping = {
        B101:
            'Insecure Debug / Assert',

        B102:
            'Exec Used',

        B103:
            'Insecure File Permissions',

        B104:
            'Binding To All Interfaces',

        B105:
            'Hardcoded Password',

        B106:
            'Hardcoded Password',

        B107:
            'Hardcoded Password',

        B108:
            'Insecure Temporary File',

        B110:
            'Try Except Pass',

        B301:
            'Insecure Pickle',

        B302:
            'Insecure Marshal',

        B303:
            'Weak Cryptography',

        B304:
            'Weak Cryptography',

        B305:
            'Weak Cryptography',

        B306:
            'Insecure Temporary File',

        B307:
            'Use Of Eval',

        B308:
            'Insecure Markup',

        B310:
            'URL Open',

        B311:
            'Weak Randomness',

        B324:
            'Weak Hash',

        B501:
            'Request Without Certificate Validation',

        B506:
            'Insecure YAML Load',

        B602:
            'Subprocess With Shell',

        B603:
            'Subprocess Without Shell',

        B604:
            'Function With Shell',
    };

    return (
        mapping[id] ||
        `Bandit ${id}`
    );
}

function normalizeSemgrepFindings(
    results
) {
    if (
        !Array.isArray(
            results
        )
    ) {
        return [];
    }

    return results.map(
        finding => {
            const extra =
                finding.extra ||
                {};

            const message =
                extra.message ||
                'Security issue detected';

            const metadata =
                extra.metadata ||
                {};

            const cwe =
                metadata.cwe;

            return {
                tool:
                    'Semgrep',

                id:
                    finding.check_id ||
                    '',

                type:
                    convertSemgrepType(
                        finding.check_id,
                        message
                    ),

                severity:
                    convertSemgrepSeverity(
                        extra.severity ||
                        finding.severity
                    ),

                file:
                    finding.path ||
                    'Unknown',

                line:
                    finding.start?.line ||
                    0,

                column:
                    finding.start?.col ||
                    0,

                message,

                cwe:
                    Array.isArray(
                        cwe
                    )
                        ? cwe.join(
                            ', '
                        )
                        : String(
                            cwe ||
                            ''
                        ),

                source:
                    'Static Analysis (Docker)',

                metadata,
            };
        }
    );
}

function normalizeBanditFindings(
    results
) {
    if (
        !Array.isArray(
            results
        )
    ) {
        return [];
    }

    return results.map(
        finding => ({
            tool:
                'Bandit',

            id:
                finding.test_id ||
                '',

            type:
                convertBanditType(
                    finding.test_id
                ),

            severity:
                convertBanditSeverity(
                    finding.issue_severity
                ),

            file:
                finding.filename ||
                'Unknown',

            line:
                finding.line_number ||
                0,

            column:
                finding.col_offset ||
                0,

            message:
                finding.issue_text ||
                'Security issue detected',

            cwe:
                finding.issue_cwe?.id
                    ? `CWE-${finding.issue_cwe.id}`
                    : '',

            source:
                'Static Analysis (Docker)',

            confidence:
                finding.issue_confidence ||
                '',
        })
    );
}

function normalizeFindingPath(
    filePath
) {
    return String(
        filePath ||
        ''
    )
        .replace(
            /\\/g,
            '/'
        )
        .replace(
            /^\/workspace\//i,
            ''
        )
        .replace(
            /^workspace\//i,
            ''
        )
        .replace(
            /^\/tmp\/code\//i,
            ''
        )
        .replace(
            /^tmp\/code\//i,
            ''
        )
        .replace(
            /^\/+/,
            ''
        );
}

function attachCodeContext(
    findings,
    files
) {
    if (
        !Array.isArray(
            findings
        ) ||
        !Array.isArray(
            files
        ) ||
        files.length === 0
    ) {
        return findings;
    }

    const fileMap =
        new Map();

    for (
        const file of files
    ) {
        if (
            !file ||
            !file.path
        ) {
            continue;
        }

        const normalizedPath =
            normalizeFindingPath(
                file.path
            ).toLowerCase();

        const code =
            String(
                file.code ||
                ''
            );

        fileMap.set(
            normalizedPath,
            code
        );

        fileMap.set(
            path.basename(
                normalizedPath
            ),
            code
        );
    }

    return findings.map(
        finding => {
            const cleanedPath =
                normalizeFindingPath(
                    finding.file
                );

            const lookupPath =
                cleanedPath.toLowerCase();

            const code =
                fileMap.get(
                    lookupPath
                ) ||
                fileMap.get(
                    path.basename(
                        lookupPath
                    )
                );

            const updated = {
                ...finding,

                file:
                    cleanedPath ||
                    finding.file,
            };

            if (!code) {
                return updated;
            }

            const lines =
                code.split(
                    '\n'
                );

            const lineNo =
                Number.parseInt(
                    finding.line,
                    10
                );

            if (
                Number.isNaN(
                    lineNo
                ) ||
                lineNo <= 0
            ) {
                return updated;
            }

            const start =
                Math.max(
                    0,
                    lineNo - 5
                );

            const end =
                Math.min(
                    lines.length,
                    lineNo + 5
                );

            updated.codeContext =
                lines
                    .slice(
                        start,
                        end
                    )
                    .map(
                        (
                            line,
                            index
                        ) =>
                            `${start + index + 1}: ${line}`
                    )
                    .join(
                        '\n'
                    );

            return updated;
        }
    );
}

function deduplicateFindings(
    findings
) {
    const seen =
        new Set();

    return findings.filter(
        finding => {
            const key = [
                finding.tool,
                finding.id,
                finding.file,
                finding.line,
                finding.message,
            ].join('|');

            if (
                seen.has(key)
            ) {
                return false;
            }

            seen.add(key);

            return true;
        }
    );
}

async function runStaticAnalysis(
    filesOrPath,
    { signal, onEvent } = {}
) {
    if (signal?.aborted) {
        const error = new Error('Static scan cancelled.');
        error.name = 'AbortError';
        throw error;
    }
    if (
        !Array.isArray(
            filesOrPath
        )
    ) {
        return [];
    }

    console.log(
        `[docker-scanner] Received ${filesOrPath.length} workspace files`
    );

    const filteredFiles =
        filterSourceFiles(
            filesOrPath
        );

    if (
        filteredFiles.length ===
        0
    ) {
        console.log(
            '[docker-scanner] No relevant source files to scan'
        );

        return Object.assign([], { coverage: { status: 'skipped', reason: 'No relevant source files were submitted.', filesScanned: 0, tools: { semgrep: { status: 'not_run' }, bandit: { status: 'not_run' } } } });
    }

    let raw;
    try {
        raw = await runScannersInContainer(filteredFiles, { signal, onEvent });
    } catch (error) {
        if (typeof onEvent === 'function') {
            try { onEvent({ stage: 'static', status: error.name === 'AbortError' ? 'cancelled' : 'failed' }); } catch {}
        }
        throw error;
    }

    const coverage = raw.coverage || { status: 'unknown', reason: 'Scanner result did not include tool execution coverage.' };
    if (coverage.status !== 'complete') {
        if (typeof onEvent === 'function') {
            try { onEvent({ stage: 'static', status: 'failed', description: 'Static analysis is incomplete; one or more scanners failed or did not report execution.' }); } catch {}
        }
    }

    const semgrepFindings =
        normalizeSemgrepFindings(
            raw.semgrep ||
            []
        );

    const banditFindings =
        normalizeBanditFindings(
            raw.bandit ||
            []
        );

    const allFindings =
        deduplicateFindings([
            ...semgrepFindings,
            ...banditFindings,
        ]);

    const enrichedFindings =
        attachCodeContext(
            allFindings,
            filteredFiles
        );

    console.log(
        `[docker-scanner] Total: ${enrichedFindings.length} ` +
        `(Semgrep ${semgrepFindings.length}, ` +
        `Bandit ${banditFindings.length})`
    );

    Object.defineProperty(enrichedFindings, 'coverage', {
        enumerable: false,
        value: {
            ...coverage,
            filesScanned: raw.filesScanned,
            filesSubmitted: filteredFiles.length,
        },
    });
    return enrichedFindings;
}

module.exports = {
    checkDocker,
    runStaticAnalysis,
    filterSourceFiles,
    extractScannerResult,
    buildScannerCommand,
};