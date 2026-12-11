'use strict';

const {
    buildSecurityPrompt,
} = require(
    './prompt-builder'
);

const {
    askOllama,
} = require(
    './ollama'
);

const {
    parseFindingsResult,
} = require(
    './parser'
);

const {
    filterSecurityFindings,
    filterSupportedAiFindings,
    deduplicateFindings,
} = require(
    './filters'
);

const {
    filterSourceFiles,
} = require(
    '../docker-scanner'
);

const FILE_BATCH_SIZE =
    3;

const MAX_FINDING_BATCH_CHARS = 6000;

const CONCURRENCY = Math.max(
    1,
    Math.min(2, Number(process.env.SENTINEL_LLM_CONCURRENCY) || 2)
);

if (require.main === module && process.env.SENTINEL_LLM_LOG_RESOURCES === '1') {
    console.log(`[LLM] Batch concurrency capped at ${CONCURRENCY}; file batch size ${FILE_BATCH_SIZE}.`);
}

const LLM_ENABLED =
    String(
        process.env
            .LLM_ENABLED ||
        'false'
    ).toLowerCase() ===
    'true';

function normalizePath(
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
            /^\/+/,
            ''
        )
        .toLowerCase();
}

function getFileNames(
    filePath
) {
    const normalized =
        normalizePath(
            filePath
        );

    return [
        normalized,
        normalized
            .split(
                '/'
            )
            .pop(),
    ].filter(
        Boolean
    );
}

function findingBelongsToFiles(
    finding,
    files
) {
    if (
        !finding?.file
    ) {
        return false;
    }

    return files.some(
        file => {
            const candidatePath = normalizePath(file.path);
            const findingPath = normalizePath(finding.file);
            return candidatePath === findingPath || candidatePath.endsWith(`/${findingPath}`) || findingPath.endsWith(`/${candidatePath}`);
        }
    );
}

function createFileBatches(
    files
) {
    const batches = [];

    for (
        let i = 0;
        i < files.length;
        i += FILE_BATCH_SIZE
    ) {
        batches.push(
            files.slice(
                i,
                i + FILE_BATCH_SIZE
            )
        );
    }

    return batches;
}

function allocateFindingsToBatches(files, findings) {
    const batches = files.map(file => ({ files: [file], findings: [] }));
    const unmatched = [];
    for (const finding of findings) {
        const source = normalizePath(finding?.file);
        const index = files.findIndex(file => {
            const candidate = normalizePath(file.path);
            return source && (candidate === source || candidate.endsWith(`/${source}`) || source.endsWith(`/${candidate}`));
        });
        if (index < 0) unmatched.push(finding);
        else batches[index].findings.push(finding);
    }
    for (const finding of unmatched) {
        const index = batches.reduce((best, batch, current) => batch.findings.length < batches[best].findings.length ? current : best, 0);
        if (batches[index]) batches[index].findings.push(finding);
    }
    return batches.filter(batch => batch.files.length || batch.findings.length);
}

function createAnalysisBatches(
    files,
    findings
) {
    const fileBatches = createFileBatches(files);
    const allocated = allocateFindingsToBatches(files, findings);
    const assignment = new Map(allocated.flatMap(batch => batch.files.map(file => [file, batch.findings])));

    return fileBatches.map(
        batchFiles => {
            const batchFindings = batchFiles.flatMap(file => assignment.get(file) || []);

            let findingBudget = MAX_FINDING_BATCH_CHARS;
            const boundedFindings = [];
            for (const finding of batchFindings) {
                const bounded = { ...finding };
                for (const key of ['explanation', 'fix', 'fixExplanation', 'vulnerableCode', 'fixedCode', 'message']) {
                    if (typeof bounded[key] !== 'string') continue;
                    const remaining = Math.max(0, findingBudget);
                    bounded[key] = bounded[key].slice(0, Math.min(remaining, 1200));
                    findingBudget -= bounded[key].length;
                }
                boundedFindings.push(bounded);
            }
            return { files: batchFiles, findings: boundedFindings };
        }
    );
}

function normalizeStaticFindings(
    staticFindings
) {
    if (
        !Array.isArray(
            staticFindings
        )
    ) {
        return [];
    }

    return staticFindings.map(
        (
            finding,
            index
        ) => ({
            ...finding,
            id:
                String(
                    finding?.id ||
                    `static-${index + 1}`
                ),
            source:
                'static',
        })
    );
}

async function analyzeBatch(
    batch,
    batchIndex,
    totalBatches
) {
    console.log(
        `[LLM] Processing batch ${
            batchIndex + 1
        }/${totalBatches} (` +
        `${batch.files.length} files, ` +
        `${batch.findings.length} static findings)`
    );

    const prompt =
        buildSecurityPrompt({
            findings:
                batch.findings,
            files:
                batch.files,
        });

    try {
        const maxAttempts = 1;
        let lastError;

        for (let attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                console.log(
                    `[LLM] Batch ${batchIndex + 1}/${totalBatches},`
                );

                const raw = await askOllama(prompt.prompt, prompt.system);
                const parsed = parseFindingsResult(raw);

                if (!parsed.valid) {
                    throw new Error(parsed.reason);
                }

                return {
                    ok: true,
                    findings: filterSupportedAiFindings(parsed.findings),
                    error: null
                };
            } catch (error) {
                lastError = error;

                console.warn(
                    `[LLM] Batch ${batchIndex + 1} attempt ${attempt} failed: ${error.message}`
                );

                if (attempt < maxAttempts) {
                    await new Promise(resolve => setTimeout(resolve, 2000));
                }
            }
        }

        throw lastError;
    } catch (
        err
    ) {
        console.error(
            `[LLM] Batch ${
                batchIndex + 1
            } failed: ${
                err.message
            }. `
        );

        return { ok: false, findings: [], error: err.message };
    }
}

async function analyzeFindings(
    staticFindings,
    sourceFiles
) {
    let findings =
        normalizeStaticFindings(
            staticFindings
        );

    if (
        !LLM_ENABLED
    ) {
        console.log(
            '[LLM] Disabled. Using static findings only.'
        );

        return deduplicateFindings(
            findings
        );
    }

    const files =
        filterSourceFiles(
            Array.isArray(
                sourceFiles
            )
                ? sourceFiles
                : []
        );

    console.log(
        `[LLM] Source files after filtering: ${files.length}`
    );

    if (
        findings.length >
        0
    ) {
        console.log(
            `[LLM] Static analysis returned ${findings.length} findings`
        );

        findings =
            deduplicateFindings(
                findings
            );

        console.log(
            `[LLM] Security findings after filtering: ${findings.length}`
        );
    } else {
        console.log(
            '[LLM] Static analysis returned no findings'
        );
    }

    if (
        files.length ===
        0
    ) {
        console.log(
            '[LLM] No source files available for independent AI source review'
        );

        return findings;
    }

    console.log(
        `[LLM] AI will analyze ${files.length} source files and ${findings.length} static findings`
    );

    const batches =
        createAnalysisBatches(
            files,
            findings
        );

    console.log(
        `[LLM] Created ${batches.length} AI source batches`
    );

    const aiFindings = [];
    let successfulBatches = 0;
    const batchFailures = [];

    for (
        let i = 0;
        i < batches.length;
        i += CONCURRENCY
    ) {
        const currentBatches =
            batches.slice(
                i,
                i + CONCURRENCY
            );

        console.log(
            `[LLM] Running ${currentBatches.length} batch(es)`
        );

        const results =
            await Promise.all(
                currentBatches.map(
                    (
                        batch,
                        offset
                    ) =>
                        analyzeBatch(
                            batch,
                            i + offset,
                            batches.length
                        )
                )
            );

        for (const batchResult of results) {
            if (!batchResult.ok) {
                batchFailures.push(batchResult.error || 'unknown batch failure');
                continue;
            }
            successfulBatches += 1;
            aiFindings.push(...batchResult.findings);
        }
    }

    const finalAiFindings =
        deduplicateFindings(
            aiFindings
        );

    console.log(
        `[LLM] Parsed total of ${finalAiFindings.length} supported findings from AI analysis`
    );

    const withPayloads =
        finalAiFindings.filter(
            finding =>
                Array.isArray(
                    finding
                        .attackPayloads
                ) &&
                finding
                    .attackPayloads
                    .length >
                    0
        );

    console.log(
        `[LLM] ${withPayloads.length}/${finalAiFindings.length} AI findings have attack payloads`
    );

    const combined =
        deduplicateFindings([
            ...findings,
            ...finalAiFindings,
        ]);

    console.log(
        `[LLM] Returning ${combined.length} combined static + AI findings`
    );

    return {
        findings: combined,
        llm: {
            status: batchFailures.length === 0 ? 'completed' : successfulBatches > 0 ? 'partial' : 'failed',
            enabled: true,
            used: successfulBatches > 0,
            batches: { total: batches.length, successful: successfulBatches, failed: batchFailures.length },
            reason: batchFailures.length === 0 ? 'Local LLM analysis completed.' : `${batchFailures.length} of ${batches.length} LLM batch(es) failed; static and successful AI findings are preserved.`,
            errors: batchFailures.slice(0, 5),
        },
    };
}

module.exports = {
    analyzeFindings,
    createAnalysisBatches,
    allocateFindingsToBatches,
    getAnalysisSettings: () => ({ fileBatchSize: FILE_BATCH_SIZE, concurrency: CONCURRENCY, maxFindingBatchChars: MAX_FINDING_BATCH_CHARS }),
};