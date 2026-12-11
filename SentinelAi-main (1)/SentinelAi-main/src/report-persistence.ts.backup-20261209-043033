import {
  mergeProjectReport,
  completeProjectReport,
  renderProjectReportMarkdown,
  withBaseline,
  updateReportRetention,
  createSarifReport,
  ProjectReportSection,
  ProjectReport,
} from './project-report';

export interface ReportFileAdapter {
  read(path: string): PromiseLike<Uint8Array>;
  write(path: string, data: Uint8Array): PromiseLike<void>;
  delete(path: string): PromiseLike<void>;
}

function notFound(error: unknown): boolean {
  const code = (error as { code?: string })?.code;
  return code === 'FileNotFound' || code === 'EntryNotFound' || code === 'ENOENT';
}

export async function persistUnifiedReport(
  files: ReportFileAdapter,
  jsonPath: string,
  markdownPath: string,
  section: ProjectReportSection,
  result: Record<string, unknown>,
  updatedAt = new Date().toISOString(),
): Promise<ProjectReport> {
  result = sanitizeReportData(result);
  let previousJson: Uint8Array | undefined;
  let existing: unknown = null;
  try {
    previousJson = await files.read(jsonPath);
    try { existing = JSON.parse(Buffer.from(previousJson).toString('utf8')); }
    catch { throw new Error('Could not parse the existing SentinelAI JSON report; neither report was changed.'); }
  } catch (error) {
    if (!notFound(error)) throw error;
  }
  let previousMarkdown: Uint8Array | undefined;
  try {
    previousMarkdown = await files.read(markdownPath);
    if (!Buffer.from(previousMarkdown).toString('utf8').startsWith('# SentinelAI Security Report\n')) {
      throw new Error('The existing Markdown report is not a SentinelAI report; neither report was changed.');
    }
  } catch (error) { if (!notFound(error)) throw error; }

  const compactedResult = compactProjectReportResult(section, result);
  let report = completeProjectReport(mergeProjectReport(existing, section, sanitizeReportData(compactedResult), updatedAt), updatedAt);
  if (existing && typeof existing === 'object' && (section === 'staticAnalysis' || section === 'projectValidation')) {
    report = withBaseline(report, completeProjectReport(existing as ProjectReport, updatedAt), updatedAt);
  }
  report = enforceReportSize(report);
  const json = Buffer.from(JSON.stringify(report, null, 2) + '\n', 'utf8');
  const markdown = Buffer.from(renderProjectReportMarkdown(report), 'utf8');
  if (json.byteLength > MAX_REPORT_TOTAL_BYTES || markdown.byteLength > MAX_REPORT_TOTAL_BYTES) {
    throw new RangeError('SentinelAI JSON and Markdown reports are limited to 128 KiB each; existing reports were left unchanged.');
  }
  let jsonWritten = false;
  try {
    await files.write(jsonPath, json);
    jsonWritten = true;
    await files.write(markdownPath, markdown);
  } catch (error) {
    if (jsonWritten) {
      if (previousJson) await files.write(jsonPath, previousJson);
      else { try { await files.delete(jsonPath); } catch { /* retain original write failure */ } }
    }
    if (previousMarkdown) await files.write(markdownPath, previousMarkdown);
    else { try { await files.delete(markdownPath); } catch { /* retain original write failure */ } }
    throw error;
  }
  return report;
}

export async function updatePersistedRetention(files: ReportFileAdapter, jsonPath: string, markdownPath: string, days: number): Promise<ProjectReport> {
  if (!Number.isInteger(days) || days < 1 || days > 365) throw new RangeError('Report retention must be between 1 and 365 days.');
  const json = await files.read(jsonPath);
  const report = JSON.parse(Buffer.from(json).toString('utf8')) as ProjectReport;
  if (report.format !== 'sentinelai-project-report' || ![1, 2, 3].includes(report.schemaVersion)) throw new Error('Refusing to change retention on an unrecognized report.');
  const updated = updateReportRetention(report, days);
  return persistReportObject(files, jsonPath, markdownPath, updated);
}

export async function deleteOwnedReports(files: ReportFileAdapter, jsonPath: string, markdownPath: string): Promise<void> {
  let json: Uint8Array | undefined;
  let markdown: Uint8Array | undefined;
  try { json = await files.read(jsonPath); } catch (error) { if (!notFound(error)) throw error; }
  try { markdown = await files.read(markdownPath); } catch (error) { if (!notFound(error)) throw error; }
  if (!json && !markdown) return;
  if (json) {
    let report: ProjectReport;
    try { report = JSON.parse(Buffer.from(json).toString('utf8')) as ProjectReport; }
    catch { throw new Error('Refusing to delete an unrecognized JSON file.'); }
    if (report.format !== 'sentinelai-project-report' || ![1, 2, 3].includes(report.schemaVersion)) throw new Error('Refusing to delete an unrecognized JSON file.');
  }
  if (markdown && !Buffer.from(markdown).toString('utf8').startsWith('# SentinelAI Security Report\n')) throw new Error('Refusing to delete an unrecognized Markdown file.');
  try {
    if (json) await files.delete(jsonPath);
    if (markdown) await files.delete(markdownPath);
  } catch (error) {
    if (json) await files.write(jsonPath, json);
    if (markdown) await files.write(markdownPath, markdown);
    throw error;
  }
}

export async function exportPersistedSarif(files: ReportFileAdapter, jsonPath: string, sarifPath: string): Promise<void> {
  const bytes = await files.read(jsonPath);
  const report = JSON.parse(Buffer.from(bytes).toString('utf8')) as ProjectReport;
  if (report.format !== 'sentinelai-project-report' || ![1, 2, 3].includes(report.schemaVersion)) throw new Error('The file is not a supported SentinelAI report.');
  const sarif = createSarifReport(report);
  await files.write(sarifPath, Buffer.from(JSON.stringify(sarif, null, 2) + '\n', 'utf8'));
}

export async function readPersistedReport(files: ReportFileAdapter, jsonPath: string): Promise<ProjectReport> {
  const bytes = await files.read(jsonPath);
  const report = JSON.parse(Buffer.from(bytes).toString('utf8')) as ProjectReport;
  if (report.format !== 'sentinelai-project-report' || ![1, 2, 3].includes(report.schemaVersion)) throw new Error('The file is not a supported SentinelAI report.');
  return report;
}

async function persistReportObject(files: ReportFileAdapter, jsonPath: string, markdownPath: string, report: ProjectReport): Promise<ProjectReport> {
  const oldJson = await files.read(jsonPath);
  let oldMarkdown: Uint8Array | undefined;
  try { oldMarkdown = await files.read(markdownPath); } catch (error) { if (!notFound(error)) throw error; }
  try {
    await files.write(jsonPath, Buffer.from(JSON.stringify(report, null, 2) + '\n'));
    await files.write(markdownPath, Buffer.from(renderProjectReportMarkdown(report)));
  } catch (error) {
    await files.write(jsonPath, oldJson);
    if (oldMarkdown) await files.write(markdownPath, oldMarkdown);
    else { try { await files.delete(markdownPath); } catch { /* preserve original error */ } }
    throw error;
  }
  return report;
}

const SENSITIVE_REPORT_KEY = /(?:authorization|cookie|token|secret|password|passwd|api[-_]?key|credential|session|private[-_]?key)/i;

function sanitizeReportData<T>(value: T, key = ''): T {
  if (Array.isArray(value)) return value.map(item => sanitizeReportData(item)) as T;
  if (!value || typeof value !== 'object') {
    if (typeof value === 'string' && SENSITIVE_REPORT_KEY.test(key)) return '[REDACTED]' as T;
    return value;
  }
  const output: Record<string, unknown> = {};
  for (const [name, item] of Object.entries(value as Record<string, unknown>)) {
    if (['body', 'bodyPreview', 'evidenceSnippet', 'payload', 'content'].includes(name)) {
      if (['body', 'bodyPreview', 'evidenceSnippet', 'content'].includes(name)) output[`${name}Length`] = typeof item === 'string' ? item.length : 0;
      output[name] = typeof item === 'string' ? `[REDACTED ${item.length} chars]` : item;
      continue;
    }
    if ((name === 'headers' || name === 'requestHeaders') && item && typeof item === 'object') {
      output[name] = Object.fromEntries(Object.entries(item as Record<string, unknown>).map(([header, headerValue]) => [header, SENSITIVE_REPORT_KEY.test(header) ? '[REDACTED]' : headerValue]));
      continue;
    }
    if (SENSITIVE_REPORT_KEY.test(name) && typeof item === 'string') {
      output[name] = '[REDACTED]';
      continue;
    }
    output[name] = sanitizeReportData(item, name);
  }
  return output as T;
}

const MAX_REPORT_ARRAY_ITEMS = 100;
const MAX_REPORT_STRING_CHARS = 2048;
const MAX_REPORT_SECTION_BYTES = 96 * 1024;
const MAX_REPORT_TOTAL_BYTES = 128 * 1024;

function compactRuntimeReport(result: Record<string, unknown>): Record<string, unknown> {
  const stats = { itemsOmitted: 0, charactersTrimmed: 0 };
  const compact = (value: unknown, key = ''): unknown => {
    if (typeof value === 'string') {
      if (value.length <= MAX_REPORT_STRING_CHARS) return value;
      stats.charactersTrimmed += value.length - MAX_REPORT_STRING_CHARS;
      return `${value.slice(0, MAX_REPORT_STRING_CHARS)}…[truncated ${value.length - MAX_REPORT_STRING_CHARS} chars]`;
    }
    if (Array.isArray(value)) {
      const output = value.slice(0, MAX_REPORT_ARRAY_ITEMS).map(item => compact(item));
      stats.itemsOmitted += Math.max(0, value.length - MAX_REPORT_ARRAY_ITEMS);
      return output;
    }
    if (!value || typeof value !== 'object') return value;
    const record = value as Record<string, unknown>;
    const output: Record<string, unknown> = {};
    for (const [name, item] of Object.entries(record)) {
      if (['runtime', 'containers', 'reportFiles', 'containerDetails'].includes(name)) continue;
      if (['events', 'attacks', 'validations', 'findings', 'exposures'].includes(name) && Array.isArray(item)) {
        const bounded = item.slice(0, MAX_REPORT_ARRAY_ITEMS).map(entry => compact(entry));
        stats.itemsOmitted += Math.max(0, item.length - MAX_REPORT_ARRAY_ITEMS);
        output[name] = bounded;
      } else output[name] = compact(item, name);
    }
    return output;
  };

  let bounded = compact(result) as Record<string, unknown>;
  const trimToBytes = (value: Record<string, unknown>, limit: number): Record<string, unknown> => {
    while (Buffer.byteLength(JSON.stringify(value)) > limit) {
      const candidates: { parent: Record<string, unknown>; key: string; length: number }[] = [];
      const visit = (record: Record<string, unknown>) => {
        for (const [name, child] of Object.entries(record)) {
          if (typeof child === 'string' && child.length > 120) candidates.push({ parent: record, key: name, length: child.length });
          else if (Array.isArray(child) && child.length > 1) candidates.push({ parent: record, key: name, length: child.length * 100 });
          else if (child && typeof child === 'object' && !Array.isArray(child)) visit(child as Record<string, unknown>);
        }
      };
      visit(value);
      if (!candidates.length) break;
      candidates.sort((a, b) => b.length - a.length);
      const largest = candidates[0];
      const child = largest.parent[largest.key];
      if (typeof child === 'string') {
        const nextLength = Math.max(80, Math.floor(child.length / 2));
        stats.charactersTrimmed += child.length - nextLength;
        largest.parent[largest.key] = child.slice(0, nextLength) + '…[size limited]';
      } else if (Array.isArray(child)) {
        const keep = Math.max(1, Math.floor(child.length / 2));
        stats.itemsOmitted += child.length - keep;
        largest.parent[largest.key] = child.slice(0, keep);
      }
    }
    return value;
  };

  bounded = trimToBytes(bounded, MAX_REPORT_SECTION_BYTES);
  bounded.reportCompaction = {
    maxSectionBytes: MAX_REPORT_SECTION_BYTES,
    itemsOmitted: stats.itemsOmitted,
    charactersTrimmed: stats.charactersTrimmed,
    duplicateFieldsOmitted: ['runtime', 'containers', 'reportFiles', 'containerDetails'],
  };
  return bounded;
}

export function compactProjectReportResult(section: string, result: Record<string, unknown>): Record<string, unknown> {
  return section === 'safeSimulation' || section === 'projectValidation' ? compactRuntimeReport(result) : result;
}

function enforceReportSize(report: ProjectReport): ProjectReport {
  const resultBytes = () => Buffer.byteLength(JSON.stringify(report));
  const protectedSections: ProjectReportSection[] = ['staticAnalysis', 'llmAnalysis'];
  const optionalOrder: ProjectReportSection[] = ['safeSimulation', 'projectValidation'];
  for (const section of optionalOrder) {
    if (resultBytes() <= MAX_REPORT_TOTAL_BYTES) break;
    if (!protectedSections.includes(section)) {
      const current = report.sections[section];
      if (current.status === 'completed' && current.result) {
        const compacted = compactRuntimeReport(current.result);
        report.sections[section] = { ...current, result: compacted };
      }
    }
  }
  if (resultBytes() > MAX_REPORT_TOTAL_BYTES) {
    for (const section of optionalOrder) {
      if (resultBytes() <= MAX_REPORT_TOTAL_BYTES) break;
      const current = report.sections[section];
      if (current.status === 'completed') {
        report.sections[section] = { status: 'skipped', updatedAt: report.updatedAt, reason: 'Report size limit reached; rerun this workflow to regenerate a compact result.' };
      }
    }
  }
  if (resultBytes() > MAX_REPORT_TOTAL_BYTES) throw new RangeError('SentinelAI report exceeds the 128 KiB size limit after compacting runtime results.');
  return report;
}
