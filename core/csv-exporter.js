/**
 * RFC-4180 compliant FDICSignDossier Local v1.0.0 CSV Exporters.
 * Enforces leading UTF-8 BOM (\uFEFF), leading-whitespace formula neutralization
 * (/^\s*[=+\-@\t\r]/ prefixed with '), and automatic PII snippet redaction.
 * Pure ES Module (zero DOM, zero network, 100% ASCII source).
 */
import { redactSensitiveSnippets } from './fdic-analyzer.js';
import { getRuleById } from './fdic-rule-db.js';

const UTF8_BOM = '\uFEFF';
const FORMULA_TRIGGER_RE = /^\s*[=+\-@\t\r]/;

export function neutralizeCsvFormula(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  const scrubbed = redactSensitiveSnippets(raw);
  if (scrubbed.length > 0 && FORMULA_TRIGGER_RE.test(scrubbed)) {
    return `'${scrubbed}`;
  }
  return scrubbed;
}

export function escapeCsvCell(value) {
  const safe = neutralizeCsvFormula(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toCsvRow(cells) {
  return cells.map(escapeCsvCell).join(',');
}

export function exportFdicPageMatrixCsv(dossier) {
  const headers = [
    'Page Index',
    'Page ID',
    'Page Title',
    'Page Role',
    'Audit Profile',
    'Page URL',
    'Fetch Status',
    'Official Digital Sign (12 CFR 328.5)',
    'Non-Deposit Trio (12 CFR 328.5)',
    'Hidden / Low-Contrast Risk',
    'Fintech Pass-Through Status (12 CFR 328.102)',
    'Detected Banking / BaaS Stack',
    'Critical',
    'High',
    'Medium',
    'Low',
    'Page Score',
    'Status',
    'Rule Snapshot Date',
  ];

  const rows = [toCsvRow(headers)];
  const pages = Array.isArray(dossier?.pages) ? dossier.pages : [];
  const profile = dossier?.auditProfile || 'both';
  const snapshotDate = dossier?.dictionaryUpdatedAt || '2026-12-27';

  for (const p of pages) {
    const fetchLabel = p.fetchFailed
      ? `FAILED (${p.fetchStatus ?? 'ERR'})`
      : p.fetchStatus !== null && p.fetchStatus !== undefined
        ? String(p.fetchStatus)
        : 'LIVE_DOM';
    const signLabel = p.fetchFailed
      ? 'Skipped'
      : p.hasVisibleOfficialDigitalSign
        ? 'OFFICIAL_VISIBLE'
        : p.hasLegacyMemberFdicOnly
          ? 'LEGACY_MEMBER_ONLY'
          : p.requiresOfficialSign
            ? 'MISSING'
            : 'N/A';
    const nonDepLabel = p.fetchFailed
      ? 'Skipped'
      : !p.hasNonDepositContext
        ? 'N/A'
        : p.hasCompleteNonDepositTrio
          ? 'TRIO_COMPLETE'
          : p.hasVisibleNonDepositSignage
            ? 'TRIO_INCOMPLETE'
            : 'MISSING';
    const fintechLabel = p.fetchFailed
      ? 'Skipped'
      : !p.isFintechPassThroughContext
        ? 'N/A'
        : p.fintechDisclosureComplete
          ? 'COMPLETE'
          : 'DEFECT';

    rows.push(
      toCsvRow([
        p.pageNumber ?? '',
        p.pageId || '',
        p.title || '',
        p.pageRole || 'general',
        profile,
        p.url || '',
        fetchLabel,
        signLabel,
        nonDepLabel,
        p.hasHiddenOrLowContrastSign ? 'RISK' : 'OK',
        fintechLabel,
        Array.isArray(p.detectedPlatforms) && p.detectedPlatforms.length > 0 ? p.detectedPlatforms.join('; ') : 'None',
        p.criticalCount ?? 0,
        p.highCount ?? 0,
        p.mediumCount ?? 0,
        p.lowCount ?? 0,
        p.pageScore ?? 0,
        String(p.status || 'fail').toUpperCase(),
        snapshotDate,
      ])
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

export function exportRemediationRegisterCsv(dossier) {
  const headers = [
    'Finding ID',
    'Rule ID',
    'Rule Slug',
    'Severity',
    'Category',
    'Audit Profile',
    'Page ID',
    'Page Title',
    'Page URL',
    'Title',
    'Statutory Anchor (12 CFR Part 328 / 91 FR 3801)',
    'Observed Evidence (PII-Scrubbed)',
    'Recommended Technical Remediation',
  ];

  const rows = [toCsvRow(headers)];
  const findings = Array.isArray(dossier?.findings) ? dossier.findings : [];
  const profile = dossier?.auditProfile || 'both';
  for (const f of findings) {
    const rule = getRuleById(f.ruleId || f.code);
    rows.push(
      toCsvRow([
        f.id || '',
        f.ruleId || f.code || '',
        f.ruleSlug || rule?.slug || '',
        String(f.severity || 'medium').toUpperCase(),
        f.category || rule?.category || '',
        profile,
        f.pageId || '',
        f.pageTitle || '',
        f.pageUrl || '',
        rule?.title || f.title || '',
        rule?.statutoryAnchor || f.statutoryAnchor || '',
        f.evidence || '',
        rule?.remediation || f.remediation || '',
      ])
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}
