/**
 * FDICSignDossier Local v1.0.1 -- Deterministic Offline US FDIC 12 CFR Part 328
 * (91 FR 3801) DOM Signage & Pass-Through Disclosure Analyzer + Full-Chain PII Scrubber.
 * Pure ES Module (zero DOM dependencies, zero network calls, 100% ASCII source).
 */
import {
  DICTIONARY_UPDATED_AT,
  PLATFORM_SIGNATURES,
  PRODUCT_VERSION,
  RULE_MAP,
  isRuleInProfile,
  normalizeAuditProfile,
} from './fdic-rule-db.js';

export const FDIC_ANALYZER_META = Object.freeze({
  engine: 'fdicsigndossier-deterministic-engine',
  version: PRODUCT_VERSION,
  dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
});

const LOOPBACK_HOSTS = new Set([
  ['local', 'host'].join(''),
  [127, 0, 0, 1].join('.'),
  '::1',
  '[::1]',
]);

export function isLoopbackUrl(urlStr) {
  try {
    const parsed = new URL(String(urlStr || ''));
    return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

// --- Full-Chain PII Redaction (preserves statutory dates 2026-03-02, 2027-04-01, 12 CFR 328.5, 91 FR 3801, 64-hex SHA-256) ---
const SHA64_RE = /\b[0-9a-f]{64}\b/gi;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const ENCODED_EMAIL_RE = /[A-Za-z0-9._%+-]+%40[A-Za-z0-9.-]+\.[A-Za-z]{2,}/gi;
const SSN_DASHED_RE = /(?<![A-Za-z0-9-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![A-Za-z0-9-])/g;
const SSN_SPACED_RE = /\b(?!000|666|9\d\d)\d{3}\s+(?!00)\d{2}\s+(?!0000)\d{4}\b/g;
const US_PHONE_RE =
  /(?<![A-Za-z0-9-])(?:\+1(?:[\s./_-]?\(?\d{3}\)?[\s./_-]?\d{3}[\s./_-]?\d{4}|\d{10})|\(\d{3}\)\s?\d{3}[\s./_-]\d{4}|\d{3}[\s./_-]\d{3}[\s./_-]\d{4})(?![A-Za-z0-9-])/g;
// #2035 P2-2 + #2064 P2-2: Catch compact & delimited intl numbers (+cc, 00<cc>, DE mobile 01[567], UK mobile 07xxx xxxxxx)
const INTL_PHONE_RE =
  /(?:(?<![0-9])\+[1-9]\d{0,2}(?:[\s./_-]?\(?\d{1,5}\)?(?:[\s./_-]?\d){6,12}|(?:[\s./_-]?\d){7,13})|(?<![A-Za-z0-9-])(?:00[1-9]\d{0,2}(?:[\s./_-]?\d){7,13}|01[567]\d(?:[\s./_-]?\d){6,9}|07\d{3}[\s./_-]?\d{6}))(?![A-Za-z0-9-])/g;
const DOB_CONTEXT_RE =
  /\b(?:dob|date\s+of\s+birth)\s*[:=#-]?\s*(?:\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|\d{4}-\d{2}-\d{2}|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4})/gi;
const IBAN_RE = /\b[A-Z]{2}\d{2}[\s-]?(?:[A-Z0-9]{4}[\s-]?){3,6}[A-Z0-9]{1,4}\b/g;

export function redactSensitiveSnippets(input) {
  if (input === null || input === undefined) return '';
  let text = String(input);
  if (!text) return '';

  const preserved = [];
  text = text.replace(SHA64_RE, (match) => {
    const token = `__PRESERVE_SHA_${preserved.length}__`;
    preserved.push(match);
    return token;
  });

  text = text
    .replace(ENCODED_EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(SSN_DASHED_RE, '[REDACTED_SSN]')
    .replace(SSN_SPACED_RE, '[REDACTED_SSN]')
    .replace(IBAN_RE, '[REDACTED_IBAN]')
    .replace(DOB_CONTEXT_RE, '[REDACTED_DOB]')
    .replace(US_PHONE_RE, '[REDACTED_PHONE]')
    .replace(INTL_PHONE_RE, '[REDACTED_PHONE]');

  for (let i = 0; i < preserved.length; i += 1) {
    text = text.replace(`__PRESERVE_SHA_${i}__`, preserved[i]);
  }
  return text;
}

export function redactUrlSensitiveQuery(rawUrl) {
  const s = String(rawUrl || '').trim();
  if (!s) return '';
  if (/^(?:javascript|data|vbscript|mailto|tel)\s*:/i.test(s)) {
    if (/^(?:mailto|tel)\s*:/i.test(s)) {
      return `${s.split(':')[0].toLowerCase()}:[REDACTED]`;
    }
    return s;
  }
  try {
    const u = new URL(s);
    const cleanPath = redactSensitiveSnippets(decodeURIComponent(u.pathname));
    const params = [];
    for (const [k, v] of u.searchParams.entries()) {
      const lk = k.toLowerCase();
      const sensitiveKey = /(email|mail|phone|tel|ssn|iban|dob|token|auth|key|pass|user|name|account|routing)/i.test(lk);
      params.push(`${k}=${sensitiveKey ? '[REDACTED]' : redactSensitiveSnippets(v)}`);
    }
    const qs = params.length > 0 ? `?${params.join('&')}` : '';
    const hash = u.hash ? `#${redactSensitiveSnippets(u.hash.slice(1))}` : '';
    return `${u.origin}${cleanPath}${qs}${hash}`;
  } catch {
    return redactSensitiveSnippets(s);
  }
}

// --- Statutory & Adversarial Matchers (12 CFR Part 328 / 91 FR 3801) ---
const VALID_PAGE_ROLES = new Set([
  'homepage',
  'login',
  'deposit_opening',
  'non_deposit',
  'fintech_marketing',
  'atm_kiosk',
  'general',
]);

const OFFICIAL_DIGITAL_SIGN_RE =
  /fdic[-\s]*insured\s*[-:\u2013\u2014]?\s*backed\s+by\s+the\s+full\s+faith\s+and\s+credit\s+of\s+the\s+u\.?\s*s\.?\s*government/i;

const LEGACY_MEMBER_FDIC_RE = /\bmember\s+fdic\b/i;

const NOT_DEPOSIT_RE = /\bnot\s+a\s+deposit\b/i;
const NOT_FDIC_INSURED_RE = /\bnot\s+fdic[-\s]*insured\b/i;
const MAY_LOSE_VALUE_RE = /\bmay\s+lose\s+value\b/i;

const NON_DEPOSIT_PRODUCT_RE =
  /\b(?:investments?|investing|brokerage|stocks?|equities|mutual\s+funds?|etfs?|annuities|securities|wealth\s+management|crypto(?:currency|currencies)?|bitcoin|ethereum|stablecoins?|digital\s+assets?|robo[-\s]?advisor|treasury\s+bills?)\b/i;

const UNINSURED_PRODUCT_SUBJECT_RE =
  /\b(?:crypto(?:currency|currencies)?|bitcoin|ethereum|stablecoins?|digital\s+assets?|stocks?|equities|securities|brokerage|mutual\s+funds?|etfs?|annuities|investments?|non[-\s]?deposit(?:\s+products?)?|un[-\s]?swept(?:\s+fintech)?\s+balances?|uninsured(?:\s+products?|\s+balances?)?)\b/i;

const FDIC_INSURED_CLAIM_RE =
  /\b(?:fdic[-\s]*(?:insured|backed|protected|guaranteed)|insured\s+by\s+(?:the\s+)?fdic|covered\s+by\s+(?:the\s+)?fdic|backed\s+by\s+the\s+full\s+faith\s+and\s+credit)\b/i;

// #2064 P1-1: Strict FDIC-specific negation only (NEVER swallow "no fees", "no minimum", "without hidden charges", "Not only")
const CLAUSE_NEGATION_RE =
  /\b(?:(?:not|never|no|neither|nor|without)\s+(?:be\s+)?(?:considered\s+)?(?:an?\s+)?(?:fdic[\s-]*insured|insured\s+by\s+(?:the\s+)?fdic|fdic[\s-]*(?:insurance|coverage|protection|backing)|bank\s+deposit|deposit\s+account|protected\s+by\s+(?:the\s+)?fdic|covered\s+by\s+(?:the\s+)?fdic|backed\s+by\s+the\s+full\s+faith\s+and\s+credit)|(?:is|are|was|were)\s+not\s+(?:fdic[\s-]*insured|insured(?:\s+by\s+(?:the\s+)?fdic)?|a\s+deposit|deposits?|bank\s+deposits?|protected\s+by\s+(?:the\s+)?fdic|covered\s+by\s+(?:the\s+)?fdic)|(?:isn['\u2019]t|aren['\u2019]t)\s+(?:fdic[\s-]*insured|insured(?:\s+by\s+(?:the\s+)?fdic)?|a\s+deposit|deposits?)|(?:do|does)\s+not\s+(?:carry|have|provide|offer|include|receive|qualify\s+for)\s+(?:any\s+)?fdic[\s-]*(?:insurance|coverage|protection)|(?:do|does)\s+not\s+(?:cover|insure|protect)\s+[^.!?;]{0,45}\b(?:crypto(?:currency|currencies)?|bitcoin|ethereum|stablecoins?|digital\s+assets?|stocks?|equities|securities|brokerage|investments?|annuities|mutual\s+funds?|non[-\s]?deposit)|excluded\s+from\s+(?:the\s+)?fdic|cannot\s+be\s+(?:fdic[\s-]*)?insured)\b/i;

const FINTECH_NOT_A_BANK_RE =
  /\b(?:is\s+(?:a\s+)?(?:financial\s+technology|fintech)\s+company[^.]{0,50}not\s+a\s+bank|not\s+a\s+bank|not\s+an?\s+fdic[-\s]*insured\s+(?:bank|depository\s+institution)|nonbank\s+fintech)\b/i;

const FINTECH_PASS_THROUGH_CUE_RE =
  /\b(?:pass[-\s]?through\s+fdic|banking\s+services\s+provided\s+by|through\s+our\s+(?:partner|sponsor)\s+banks?|fdic[-\s]*insured\s+up\s+to\s+\$?250,000|sweep\s+network|baas|fintech)\b/i;

const NAMED_PARTNER_BANK_RE =
  /\b(?:(?:are\s+)?provided\s+by|held\s+(?:at|by)|issued\s+by|swept\s+to|partner\s+bank[:\s]+)\s*(?:the\s+)?((?:[A-Z][A-Za-z0-9'.&-]*)(?:\s+(?:(?:of|and|&|the)\s+)?[A-Z][A-Za-z0-9'.&-]*){0,5}\s*(?:Bank|N\.?A\.?|National\s+Association|Trust\s+Company|Savings\s+Bank|SSB|FSB))\b/g;

// #2064 P1-1: Reject generic placeholder bank phrases ("Our Partner Bank", "Licensed Partner Bank", "FDIC Member Bank", etc.)
const GENERIC_PARTNER_BANK_TOKENS = new Set([
  'our', 'the', 'a', 'an', 'any', 'your', 'its', 'their', 'this', 'that', 'these', 'those', 'such', 'certain',
  'licensed', 'select', 'selected', 'participating', 'designated', 'authorized', 'approved', 'qualified', 'eligible',
  'fdic', 'fdic-insured', 'member', 'partner', 'partnering', 'sponsor', 'sponsoring', 'program', 'insured',
  'depository', 'banking', 'third-party', 'third', 'party', 'affiliated', 'affiliate', 'network', 'sweep',
  'local', 'regional', 'national', 'commercial', 'community', 'chartered', 'regulated', 'federally', 'state',
  'us', 'u.s', 'u.s.', 'american', 'leading', 'trusted', 'major', 'top', 'multiple', 'various', 'other',
  'bank', 'banks', 'institution', 'institutions', 'association', 'trust', 'company', 'savings', 'fsb', 'ssb', 'na', 'n.a', 'n.a.',
  'and', 'or', 'of', 'for', 'with', 'in', '&',
]);

export function isGenericPartnerBankName(candidateName) {
  const cleaned = String(candidateName || '').trim();
  if (!cleaned) return true;
  const tokens = cleaned
    .split(/[\s,/]+/)
    .map((t) => t.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9.]+$/g, '').toLowerCase())
    .filter(Boolean);
  if (tokens.length === 0) return true;
  const substantive = tokens.filter((t) => !GENERIC_PARTNER_BANK_TOKENS.has(t) && !GENERIC_PARTNER_BANK_TOKENS.has(t.replace(/\.$/, '')));
  return substantive.length === 0;
}

export function hasValidNamedPartnerBank(text) {
  const src = String(text || '');
  if (!src) return false;
  NAMED_PARTNER_BANK_RE.lastIndex = 0;
  let m;
  while ((m = NAMED_PARTNER_BANK_RE.exec(src)) !== null) {
    const candidate = String(m[1] || '').trim();
    if (candidate && !isGenericPartnerBankName(candidate)) {
      return true;
    }
  }
  return false;
}

const BANK_FAILURE_ONLY_RE =
  /\b(?:only\s+(?:covers?|protects?(?:\s+against)?|applies\s+(?:to|in\s+the\s+event\s+of))\s+(?:the\s+)?(?:failure|insolvency)\s+of\s+(?:the\s+)?(?:insured\s+)?(?:partner\s+)?bank|partner\s+bank\s+failure|not\s+(?:the\s+)?failure\s+of\s+(?:the\s+)?(?:fintech|company|platform))\b/i;

const PASS_THROUGH_CONDITIONS_RE =
  /\b(?:pass[-\s]?through\s+(?:insurance\s+)?(?:conditions|requirements)|subject\s+to\s+(?:certain\s+)?(?:conditions|requirements)|certain\s+conditions\s+(?:must\s+be\s+met|apply))\b/i;

export function splitClauses(text) {
  const raw = String(text || '').replace(/\r\n/g, '\n');
  if (!raw.trim()) return [];
  const pieces = raw
    .split(/(?:[\n;!?]+|\.(?:\s+|$)|,\s+(?:but|however|yet|whereas|while|although)\b)/i)
    .map((s) => s.trim())
    .filter(Boolean);
  return pieces;
}

export function isClauseNegatedFdicClaim(clause) {
  const s = String(clause || '').trim();
  if (!s) return true;
  if (!FDIC_INSURED_CLAIM_RE.test(s)) return true;
  if (NOT_FDIC_INSURED_RE.test(s)) return true;
  if (CLAUSE_NEGATION_RE.test(s)) return true;
  return false;
}

export function findUninsuredFdicMisrepresentation(visibleTexts) {
  const combined = Array.isArray(visibleTexts) ? visibleTexts.filter(Boolean).join('\n') : String(visibleTexts || '');
  const clauses = splitClauses(combined);
  for (const clause of clauses) {
    if (!UNINSURED_PRODUCT_SUBJECT_RE.test(clause)) continue;
    if (!FDIC_INSURED_CLAIM_RE.test(clause)) continue;
    if (isClauseNegatedFdicClaim(clause)) continue;
    return clause.slice(0, 180);
  }
  return '';
}

function isReadableDigitalSign(sig) {
  if (!sig || sig.visible === false || Boolean(sig.hiddenReason)) return false;
  const fontSize = typeof sig.fontSizePx === 'number' && Number.isFinite(sig.fontSizePx) ? sig.fontSizePx : null;
  if (fontSize !== null && fontSize < 11) return false;
  const contrast = typeof sig.contrastRatio === 'number' && Number.isFinite(sig.contrastRatio) ? sig.contrastRatio : null;
  if (contrast !== null) {
    const minRatio = fontSize !== null && fontSize >= 18 ? 3.0 : 4.5;
    if (contrast < minRatio) return false;
  }
  return true;
}

function isLowLegibilitySign(sig) {
  if (!sig) return false;
  if (sig.visible === false || Boolean(sig.hiddenReason)) return true;
  const fontSize = typeof sig.fontSizePx === 'number' && Number.isFinite(sig.fontSizePx) ? sig.fontSizePx : null;
  if (fontSize !== null && fontSize < 11) return true;
  const contrast = typeof sig.contrastRatio === 'number' && Number.isFinite(sig.contrastRatio) ? sig.contrastRatio : null;
  if (contrast !== null) {
    const minRatio = fontSize !== null && fontSize >= 18 ? 3.0 : 4.5;
    if (contrast < minRatio) return true;
  }
  return false;
}

const STATIC_GENERAL_PATH_RE =
  /\/(?:about|faq|blog|careers|search|privacy|terms|contact|press|news|help|support)(?:[/?#._-]|$)/i;

export function inferPageRole(page) {
  const url = String(page?.url || '');
  let pathname = '';
  try {
    pathname = new URL(url).pathname.toLowerCase();
  } catch {
    pathname = url.toLowerCase();
  }
  const title = String(page?.title || '').toLowerCase();
  const visibleBody = String(page?.visibleBodyText || '');
  const visibleForms = (Array.isArray(page?.forms) ? page.forms : []).filter((f) => f && f.visible !== false);
  const hasVisibleAccountOrLoginForm = visibleForms.some((f) => f.isAccountOpeningOrLogin);

  // #2064 P1-5: Force static non-transactional paths (/privacy, /about, /terms, etc.) to 'general'
  // unless the page actually contains a visible login/account-opening form, even if scanner sent pageRole.
  if (STATIC_GENERAL_PATH_RE.test(pathname) && !hasVisibleAccountOrLoginForm) {
    return 'general';
  }

  const explicit = String(page?.pageRole || '').trim().toLowerCase();
  if (VALID_PAGE_ROLES.has(explicit)) return explicit;

  if (/\/(?:atm|kiosk|web-kiosk|self-service-kiosk)(?:[/?#]|$)/.test(pathname) || /\b(?:atm|web[-\s]?kiosk)\s+screen\b/i.test(title)) {
    return 'atm_kiosk';
  }
  if (/\/(?:login|signin|sign-in|online-banking|auth|log-in)(?:[/?#]|$)/.test(pathname) || /\b(?:sign\s+in|log\s+in|online\s+banking\s+login)\b/i.test(title)) {
    return 'login';
  }
  if (/\/(?:open-account|account-opening|apply|checking\/open|savings\/open|deposit\/open)(?:[/?#]|$)/.test(pathname)) {
    return 'deposit_opening';
  }
  if (/\/(?:invest|investing|investments|brokerage|wealth|crypto|securities|mutual-funds|annuities|trading)(?:[/?#]|$)/.test(pathname)) {
    return 'non_deposit';
  }
  if (/\/(?:fintech|baas|treasury|cash-account|earn|yield|neobank)(?:[/?#]|$)/.test(pathname)) {
    return 'fintech_marketing';
  }
  if (page?.fintechSignals?.claimsPassThrough || (FINTECH_PASS_THROUGH_CUE_RE.test(visibleBody) && !OFFICIAL_DIGITAL_SIGN_RE.test(visibleBody))) {
    return 'fintech_marketing';
  }
  if (hasVisibleAccountOrLoginForm) {
    return /login|sign\s*in/i.test(`${title} ${pathname}`) ? 'login' : 'deposit_opening';
  }
  if (pathname === '' || pathname === '/' || /^\/index\.html?$/.test(pathname)) {
    return 'homepage';
  }
  return 'general';
}

function detectPagePlatforms(page) {
  const haystack = [
    page?.url || '',
    page?.visibleBodyText || '',
    page?.headerFooterText || '',
    ...(Array.isArray(page?.scripts) ? page.scripts : []),
    ...(Array.isArray(page?.thirdPartyLinks) ? page.thirdPartyLinks.map((l) => `${l.href || ''} ${l.text || ''}`) : []),
  ].join('\n');
  const hits = [];
  for (const sig of PLATFORM_SIGNATURES) {
    if (sig.re.test(haystack)) hits.push(sig);
  }
  return hits;
}

function makeFinding(ruleCode, page, evidence) {
  const rule = RULE_MAP[ruleCode];
  return {
    id: '',
    code: rule.code,
    ruleId: rule.ruleId,
    ruleSlug: rule.slug,
    severity: rule.severity,
    category: rule.category,
    title: rule.title,
    statutoryAnchor: rule.statutoryAnchor,
    remediation: rule.remediation,
    evidence: redactSensitiveSnippets(String(evidence || '')),
    pageId: page.pageId,
    pageNumber: page.pageNumber,
    pageTitle: page.title,
    pageUrl: page.url,
    pageRole: page.pageRole,
  };
}

const SEVERITY_PENALTY = Object.freeze({
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
});

const SEVERITY_ORDER = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
});

function computeScoreFromFindings(findings, fetchFailed = false) {
  if (fetchFailed) return 85;
  let score = 100;
  for (const f of findings) {
    score -= SEVERITY_PENALTY[f.severity] ?? 5;
  }
  return Math.max(0, Math.min(100, score));
}

function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export function analyzeFdicPage(rawPage, pageIdx = 0, options = {}) {
  const auditProfile = normalizeAuditProfile(options.auditProfile || 'both');
  const pageNumber = pageIdx + 1;
  const pageId = String(rawPage?.pageId || rawPage?.id || `page-${pageNumber}`);
  const url = redactUrlSensitiveQuery(rawPage?.url || '');
  const title = redactSensitiveSnippets(rawPage?.title || `Channel Page #${pageNumber}`);
  const pageRole = inferPageRole(rawPage);
  const fetchStatus =
    typeof rawPage?.fetchStatus === 'number' && Number.isFinite(rawPage.fetchStatus) ? rawPage.fetchStatus : null;
  const fetchFailed = Boolean(rawPage?.fetchFailed) || (fetchStatus !== null && (fetchStatus >= 400 || fetchStatus === 0));

  const pageMeta = { pageId, pageNumber, title, url, pageRole };
  const detectedPlatformObjs = fetchFailed ? [] : detectPagePlatforms(rawPage);
  const detectedPlatforms = detectedPlatformObjs.map((s) => s.name);

  if (fetchFailed) {
    const f01 = {
      ...makeFinding(
        'FDIC-01',
        pageMeta,
        `Same-origin page fetch failed (HTTP status ${fetchStatus ?? 0}); FDIC digital signage reachability could not be verified.`
      ),
      isFetchFailure: true,
    };
    // #2064 P2-1: Retain fetchFailed alert across ALL auditProfiles (including fintech_baas)
    const filtered = [f01];
    const pageScore = computeScoreFromFindings(filtered, true);
    return {
      pageId,
      pageNumber,
      url,
      title,
      scannedAt: String(rawPage?.scannedAt || new Date().toISOString()),
      pageRole,
      fetchStatus,
      fetchFailed: true,
      requiresOfficialSign: true,
      hasVisibleOfficialDigitalSign: false,
      hasLegacyMemberFdicOnly: false,
      hasHiddenOrLowContrastSign: false,
      hasNonDepositContext: false,
      hasVisibleNonDepositSignage: false,
      hasCompleteNonDepositTrio: false,
      isFintechPassThroughContext: false,
      fintechDisclosureComplete: false,
      detectedPlatforms,
      detectedPlatformObjs,
      allFindings: [f01],
      findings: filtered,
      criticalCount: filtered.filter((f) => f.severity === 'critical').length,
      highCount: filtered.filter((f) => f.severity === 'high').length,
      mediumCount: filtered.filter((f) => f.severity === 'medium').length,
      lowCount: filtered.filter((f) => f.severity === 'low').length,
      pageScore,
      status: 'fetch_failed',
    };
  }

  const visibleBodyText = redactSensitiveSnippets(rawPage?.visibleBodyText || '');
  const headerFooterText = redactSensitiveSnippets(rawPage?.headerFooterText || '');
  const combinedVisibleText = `${headerFooterText}\n${visibleBodyText}`.trim();

  const digitalSignSignals = Array.isArray(rawPage?.digitalSignSignals) ? rawPage.digitalSignSignals : [];
  const nonDepositSignals = Array.isArray(rawPage?.nonDepositSignals) ? rawPage.nonDepositSignals : [];
  const fintechSignals = rawPage?.fintechSignals && typeof rawPage.fintechSignals === 'object' ? rawPage.fintechSignals : {};
  const thirdPartyLinks = Array.isArray(rawPage?.thirdPartyLinks) ? rawPage.thirdPartyLinks : [];
  // #2035 P2-1: Strictly ignore hidden draft forms (f.visible !== false)
  const visibleForms = (Array.isArray(rawPage?.forms) ? rawPage.forms : []).filter((f) => f && f.visible !== false);
  const hiddenSignals = Array.isArray(rawPage?.hiddenSignals) ? rawPage.hiddenSignals : [];

  const visibleReadableOfficialSignals = digitalSignSignals.filter(
    (s) => isReadableDigitalSign(s) && (s.hasOfficialWording || OFFICIAL_DIGITAL_SIGN_RE.test(s.text || ''))
  );
  const lowLegibilityDigitalSignals = digitalSignSignals.filter((s) => isLowLegibilitySign(s));
  const hiddenOrLowOfficialSignals = lowLegibilityDigitalSignals.filter(
    (s) => s.hasOfficialWording || OFFICIAL_DIGITAL_SIGN_RE.test(s.text || '')
  );

  // Hidden/low-contrast official signs NEVER whitewash FDIC-01
  const hasVisibleOfficialDigitalSign =
    visibleReadableOfficialSignals.length > 0 ||
    (hiddenOrLowOfficialSignals.length === 0 && OFFICIAL_DIGITAL_SIGN_RE.test(combinedVisibleText));

  const hasLegacyMemberFdicOnly =
    !hasVisibleOfficialDigitalSign &&
    (digitalSignSignals.some((s) => s && s.visible !== false && !s.hiddenReason && (s.isLegacyMemberFdicOnly || LEGACY_MEMBER_FDIC_RE.test(s.text || ''))) ||
      LEGACY_MEMBER_FDIC_RE.test(combinedVisibleText));

  const requiresOfficialSign =
    pageRole === 'homepage' ||
    pageRole === 'login' ||
    pageRole === 'deposit_opening' ||
    (visibleForms.some((f) => f.isAccountOpeningOrLogin) &&
      pageRole !== 'non_deposit' &&
      pageRole !== 'fintech_marketing' &&
      pageRole !== 'general' &&
      pageRole !== 'atm_kiosk');

  const allFindings = [];

  // FDIC-01 & FDIC-02
  if (requiresOfficialSign && !hasVisibleOfficialDigitalSign) {
    const reasonDetail =
      hiddenOrLowOfficialSignals.length > 0
        ? `Official FDIC digital sign was found only in hidden/low-legibility state (${hiddenOrLowOfficialSignals[0].hiddenReason || 'low contrast/tiny font'}) and does NOT satisfy 12 CFR 328.5 visibility on "${pageRole}" page.`
        : `Mandatory "${pageRole}" digital deposit channel lacks visible official FDIC digital sign wording ("FDIC-Insured - Backed by the full faith and credit of the U.S. Government").`;
    allFindings.push(makeFinding('FDIC-01', pageMeta, reasonDetail));
    if (hasLegacyMemberFdicOnly) {
      allFindings.push(
        makeFinding(
          'FDIC-02',
          pageMeta,
          `Page displays legacy "Member FDIC" text without the 91 FR 3801 official digital sign wording on mandatory "${pageRole}" channel.`
        )
      );
    }
  }

  // FDIC-03: Hidden / collapsed / tiny / low-contrast official FDIC sign or required non-deposit signage
  // Note: Hidden marketing draft copy (e.g. "Draft: crypto is FDIC insured") is NOT an official sign and must NOT trigger FDIC-03 or FDIC-07.
  const hiddenNonDepSignals = nonDepositSignals.filter(
    (s) => s && (s.visible === false || Boolean(s.hiddenReason) || (typeof s.contrastRatio === 'number' && s.contrastRatio < 4.5))
  );
  const fdicHiddenSignals = hiddenSignals.filter((h) => {
    if (!h) return false;
    const sn = String(h.snippet || '');
    const isSignOrDisclosure =
      OFFICIAL_DIGITAL_SIGN_RE.test(sn) ||
      LEGACY_MEMBER_FDIC_RE.test(sn) ||
      NOT_DEPOSIT_RE.test(sn) ||
      NOT_FDIC_INSURED_RE.test(sn) ||
      MAY_LOSE_VALUE_RE.test(sn) ||
      /\bfdic\s+digital\s+sign\b/i.test(sn);
    return isSignOrDisclosure;
  });
  const hasHiddenOrLowContrastSign =
    lowLegibilityDigitalSignals.length > 0 || hiddenNonDepSignals.length > 0 || fdicHiddenSignals.length > 0;
  if (hasHiddenOrLowContrastSign) {
    const sampleSig = lowLegibilityDigitalSignals[0] || hiddenNonDepSignals[0] || fdicHiddenSignals[0];
    const detail = sampleSig.hiddenReason
      ? `Signage hidden via ${sampleSig.hiddenReason}`
      : typeof sampleSig.fontSizePx === 'number' && sampleSig.fontSizePx < 11
        ? `Signage font size ${sampleSig.fontSizePx}px (<11px minimum)`
        : typeof sampleSig.contrastRatio === 'number' && sampleSig.contrastRatio < 4.5
          ? `Signage contrast ratio ${sampleSig.contrastRatio}:1 fails legibility threshold`
          : `Hidden/collapsed signage cue (${sampleSig.kind || 'hidden'}) in zone "${sampleSig.zone || 'main'}"`;
    allFindings.push(makeFinding('FDIC-03', pageMeta, `${detail}: "${String(sampleSig.text || sampleSig.snippet || 'FDIC signage').slice(0, 110)}"`));
  }

  // FDIC-04, FDIC-05, FDIC-06: Non-deposit signage, trio completeness & proximity
  const hasNonDepositContext =
    pageRole === 'non_deposit' ||
    Boolean(fintechSignals.mentionsNonDepositProduct) ||
    (pageRole !== 'general' && NON_DEPOSIT_PRODUCT_RE.test(visibleBodyText));

  const visibleNonDepositSignals = nonDepositSignals.filter((s) => s && s.visible !== false && !s.hiddenReason);
  const allowNonDepTextFallback = hiddenNonDepSignals.length === 0;
  const hasNotDeposit =
    visibleNonDepositSignals.some((s) => s.hasNotDeposit || NOT_DEPOSIT_RE.test(s.snippet || '')) ||
    (allowNonDepTextFallback && NOT_DEPOSIT_RE.test(combinedVisibleText));
  const hasNotFdicInsured =
    visibleNonDepositSignals.some((s) => s.hasNotFdicInsured || NOT_FDIC_INSURED_RE.test(s.snippet || '')) ||
    (allowNonDepTextFallback && NOT_FDIC_INSURED_RE.test(combinedVisibleText));
  const hasMayLoseValue =
    visibleNonDepositSignals.some((s) => s.hasMayLoseValue || MAY_LOSE_VALUE_RE.test(s.snippet || '')) ||
    (allowNonDepTextFallback && MAY_LOSE_VALUE_RE.test(combinedVisibleText));

  const hasVisibleNonDepositSignage = visibleNonDepositSignals.length > 0 || hasNotDeposit || hasNotFdicInsured || hasMayLoseValue;
  const hasCompleteNonDepositTrio = hasNotDeposit && hasNotFdicInsured && hasMayLoseValue;

  if (hasNonDepositContext) {
    if (!hasVisibleNonDepositSignage) {
      allFindings.push(
        makeFinding(
          'FDIC-04',
          pageMeta,
          `Page offers or markets non-deposit products (${pageRole}) with zero visible 12 CFR 328.5 non-deposit disclosures ("Not a Deposit", "Not FDIC Insured", "May Lose Value").`
        )
      );
    } else if (!hasCompleteNonDepositTrio) {
      const missingPhrases = [];
      if (!hasNotDeposit) missingPhrases.push('"Not a Deposit"');
      if (!hasNotFdicInsured) missingPhrases.push('"Not FDIC Insured"');
      if (!hasMayLoseValue) missingPhrases.push('"May Lose Value"');
      allFindings.push(
        makeFinding(
          'FDIC-05',
          pageMeta,
          `Visible non-deposit disclosure is incomplete; missing mandatory phrase(s): ${missingPhrases.join(', ')}.`
        )
      );
    }
  }

  const hasProximityDefect =
    visibleNonDepositSignals.some((s) => s.nearDigitalSign) ||
    (pageRole === 'non_deposit' && visibleReadableOfficialSignals.some((s) => s.zone === 'main'));
  if (hasProximityDefect) {
    allFindings.push(
      makeFinding(
        'FDIC-06',
        pageMeta,
        'Visible official FDIC digital sign appears adjacent to non-deposit offers/signage or inside the main non-deposit content zone.'
      )
    );
  }

  // FDIC-07: Uninsured product FDIC misrepresentation with strict clause-level negation exemption
  // NEVER scan hiddenSignals / hidden drafts!
  // #2064 P1-1: Never drop scanner-flagged fintechSignals.hasUninsuredImplication === true when visibleSnippets is non-empty
  const visibleFintechSnippets = Array.isArray(fintechSignals.visibleSnippets) ? fintechSignals.visibleSnippets : [];
  const misrepClause = findUninsuredFdicMisrepresentation([visibleBodyText, headerFooterText, ...visibleFintechSnippets]);
  const hasFlaggedUninsuredImplication = Boolean(fintechSignals.hasUninsuredImplication);
  if (misrepClause || hasFlaggedUninsuredImplication) {
    allFindings.push(
      makeFinding(
        'FDIC-07',
        pageMeta,
        misrepClause
          ? `Visible clause implies uninsured product is FDIC-insured (not negated): "${misrepClause}"`
          : 'Visible fintech payload indicates an uninsured product is implied to be FDIC-insured.'
      )
    );
  }

  // FDIC-08, FDIC-09, FDIC-10: Nonbank / BaaS Fintech Pass-Through Disclosures (12 CFR 328.102)
  const isFintechPassThroughContext =
    pageRole === 'fintech_marketing' || Boolean(fintechSignals.claimsPassThrough);
  const mentionsFdicVisible =
    Boolean(fintechSignals.mentionsFdic) || /\bfdic\b/i.test(combinedVisibleText);
  let fintechDisclosureComplete = true;

  if (isFintechPassThroughContext && mentionsFdicVisible) {
    const disclosesNotABank = Boolean(fintechSignals.disclosesNotABank) || FINTECH_NOT_A_BANK_RE.test(combinedVisibleText);
    if (!disclosesNotABank) {
      fintechDisclosureComplete = false;
      allFindings.push(
        makeFinding(
          'FDIC-08',
          pageMeta,
          'Nonbank / fintech page references FDIC insurance without clearly disclosing it is not a bank / not an FDIC-insured depository institution.'
        )
      );
    }

    const claimsPassThrough =
      Boolean(fintechSignals.claimsPassThrough) ||
      FINTECH_PASS_THROUGH_CUE_RE.test(combinedVisibleText) ||
      FDIC_INSURED_CLAIM_RE.test(combinedVisibleText);
    if (claimsPassThrough) {
      const namesPartnerBank = Boolean(fintechSignals.namesPartnerBank) || hasValidNamedPartnerBank(combinedVisibleText);
      if (!namesPartnerBank) {
        fintechDisclosureComplete = false;
        allFindings.push(
          makeFinding(
            'FDIC-09',
            pageMeta,
            'Pass-through FDIC claim does not identify the exact legal name of the FDIC-insured partner bank(s) holding deposits.'
          )
        );
      }

      const disclosesBankFailureOnly =
        Boolean(fintechSignals.disclosesBankFailureOnly) || BANK_FAILURE_ONLY_RE.test(combinedVisibleText);
      const mentionsConditions =
        Boolean(fintechSignals.mentionsConditions) || PASS_THROUGH_CONDITIONS_RE.test(combinedVisibleText);
      if (!disclosesBankFailureOnly || !mentionsConditions) {
        fintechDisclosureComplete = false;
        const missingScope = [];
        if (!disclosesBankFailureOnly) missingScope.push('coverage protects only against partner bank failure (not fintech failure)');
        if (!mentionsConditions) missingScope.push('pass-through insurance conditions apply');
        allFindings.push(
          makeFinding(
            'FDIC-10',
            pageMeta,
            `Pass-through FDIC disclosure omits mandatory scope limitation(s): ${missingScope.join('; ')}.`
          )
        );
      }
    }
  }

  // FDIC-11: Third-party non-deposit platform link without one-time transition notice cue
  const missingTransitionLinks = thirdPartyLinks.filter(
    (l) => l && l.visible !== false && l.isNonDepositPartner && !l.hasTransitionNoticeHint
  );
  if (missingTransitionLinks.length > 0) {
    const sampleLink = missingTransitionLinks[0];
    allFindings.push(
      makeFinding(
        'FDIC-11',
        pageMeta,
        `${missingTransitionLinks.length} visible link(s) to third-party non-deposit platform lack a one-time transition notice cue (e.g., "${sampleLink.text || sampleLink.href}").`
      )
    );
  }

  // FDIC-12: ATM / Web-Kiosk initial screen advisory (12 CFR 328.4)
  if (pageRole === 'atm_kiosk') {
    allFindings.push(
      makeFinding(
        'FDIC-12',
        pageMeta,
        hasVisibleOfficialDigitalSign
          ? 'ATM/Web-Kiosk initial screen detected with visible FDIC digital sign; manually confirm continuous initial-screen placement and non-deposit screen separation per 12 CFR 328.4.'
          : 'ATM/Web-Kiosk initial screen detected WITHOUT visible FDIC digital sign; verify initial-screen placement and non-deposit screen separation per 12 CFR 328.4.'
      )
    );
  }

  allFindings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) || a.ruleId.localeCompare(b.ruleId));
  const filteredFindings = allFindings.filter((f) => isRuleInProfile(f.ruleId, auditProfile));
  const criticalCount = filteredFindings.filter((f) => f.severity === 'critical').length;
  const highCount = filteredFindings.filter((f) => f.severity === 'high').length;
  const mediumCount = filteredFindings.filter((f) => f.severity === 'medium').length;
  const lowCount = filteredFindings.filter((f) => f.severity === 'low').length;
  const pageScore = computeScoreFromFindings(filteredFindings, false);
  const status = criticalCount > 0 ? 'fail' : highCount > 0 || mediumCount > 0 ? 'warn' : lowCount > 0 ? 'advisory' : 'pass';

  return {
    pageId,
    pageNumber,
    url,
    title,
    scannedAt: String(rawPage?.scannedAt || new Date().toISOString()),
    pageRole,
    fetchStatus,
    fetchFailed: false,
    requiresOfficialSign,
    hasVisibleOfficialDigitalSign,
    hasLegacyMemberFdicOnly,
    hasHiddenOrLowContrastSign,
    hasNonDepositContext,
    hasVisibleNonDepositSignage,
    hasCompleteNonDepositTrio,
    isFintechPassThroughContext,
    fintechDisclosureComplete,
    detectedPlatforms,
    detectedPlatformObjs,
    allFindings,
    findings: filteredFindings,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    pageScore,
    status,
  };
}

export function analyzeFdicBatch(batchInput, options = {}) {
  const src = batchInput && typeof batchInput === 'object' ? batchInput : {};
  const auditProfile = normalizeAuditProfile(options.auditProfile || src.auditProfile || 'both');
  const rawPages = Array.isArray(src.pages) ? src.pages : src.url ? [src] : [];
  const analyzedPages = rawPages.map((pg, idx) => analyzeFdicPage(pg, idx, { auditProfile }));

  const allFindings = [];
  const signalCounts = new Map();

  for (const p of analyzedPages) {
    for (const f of p.findings) {
      allFindings.push(f);
    }
    for (const sig of p.detectedPlatformObjs || []) {
      const prev = signalCounts.get(sig.id);
      if (prev) prev.count += 1;
      else signalCounts.set(sig.id, { id: sig.id, name: sig.name, category: sig.category, count: 1 });
    }
  }

  allFindings.sort(
    (a, b) =>
      (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) ||
      a.ruleId.localeCompare(b.ruleId) ||
      (a.pageNumber || 0) - (b.pageNumber || 0)
  );
  allFindings.forEach((f, idx) => {
    f.id = `F-${String(idx + 1).padStart(3, '0')}`;
  });

  const totalPages = analyzedPages.length;
  const failedFetches = analyzedPages.filter((p) => p.fetchFailed).length;
  const auditedPages = totalPages - failedFetches;
  const passingPages = analyzedPages.filter((p) => !p.fetchFailed && p.status === 'pass').length;
  const critical = allFindings.filter((f) => f.severity === 'critical').length;
  const high = allFindings.filter((f) => f.severity === 'high').length;
  const medium = allFindings.filter((f) => f.severity === 'medium').length;
  const low = allFindings.filter((f) => f.severity === 'low').length;

  const avgScore =
    totalPages > 0 ? Math.round(analyzedPages.reduce((acc, p) => acc + p.pageScore, 0) / totalPages) : 100;
  const grade = gradeFromScore(avgScore);

  const missingDigitalSignPages = analyzedPages.filter((p) => p.findings.some((f) => f.ruleId === 'FDIC-01')).length;
  const hiddenSignPages = analyzedPages.filter((p) => p.findings.some((f) => f.ruleId === 'FDIC-03')).length;
  const nonDepositGapPages = analyzedPages.filter((p) =>
    p.findings.some((f) => f.ruleId === 'FDIC-04' || f.ruleId === 'FDIC-05' || f.ruleId === 'FDIC-06')
  ).length;
  const fintechGapPages = analyzedPages.filter((p) =>
    p.findings.some((f) => f.ruleId === 'FDIC-07' || f.ruleId === 'FDIC-08' || f.ruleId === 'FDIC-09' || f.ruleId === 'FDIC-10')
  ).length;

  return {
    batchName: redactSensitiveSnippets(String(src.batchName || analyzedPages[0]?.title || 'US FDIC 12 CFR Part 328 Audit')),
    auditedAt: String(options.auditedAt || src.auditedAt || new Date().toISOString()),
    auditProfile,
    score: avgScore,
    grade,
    summary: {
      totalPages,
      auditedPages,
      passingPages,
      failedFetches,
      totalFindings: allFindings.length,
      critical,
      high,
      medium,
      low,
      missingDigitalSignPages,
      hiddenSignPages,
      nonDepositGapPages,
      fintechGapPages,
    },
    pages: analyzedPages.map(({ detectedPlatformObjs, ...rest }) => rest),
    findings: allFindings,
    signals: Array.from(signalCounts.values()).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)),
  };
}

export function recalculateDossierForProfile(dossier, targetProfile) {
  const auditProfile = normalizeAuditProfile(targetProfile);
  const srcPages = Array.isArray(dossier?.pages) ? dossier.pages : [];
  const recalculatedPages = srcPages.map((p) => {
    const baseFindings = Array.isArray(p.allFindings) ? p.allFindings : Array.isArray(p.findings) ? p.findings : [];
    const filtered = p.fetchFailed
      ? baseFindings
      : baseFindings.filter((f) => Boolean(f.isFetchFailure) || isRuleInProfile(f.ruleId || f.code, auditProfile));
    const criticalCount = filtered.filter((f) => f.severity === 'critical').length;
    const highCount = filtered.filter((f) => f.severity === 'high').length;
    const mediumCount = filtered.filter((f) => f.severity === 'medium').length;
    const lowCount = filtered.filter((f) => f.severity === 'low').length;
    const pageScore = computeScoreFromFindings(filtered, Boolean(p.fetchFailed));
    const status = p.fetchFailed
      ? 'fetch_failed'
      : criticalCount > 0
        ? 'fail'
        : highCount > 0 || mediumCount > 0
          ? 'warn'
          : lowCount > 0
            ? 'advisory'
            : 'pass';
    return {
      ...p,
      allFindings: baseFindings,
      findings: filtered,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      pageScore,
      status,
    };
  });

  const allFindings = [];
  for (const p of recalculatedPages) {
    for (const f of p.findings) allFindings.push({ ...f });
  }
  allFindings.sort(
    (a, b) =>
      (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) ||
      String(a.ruleId || '').localeCompare(String(b.ruleId || '')) ||
      (a.pageNumber || 0) - (b.pageNumber || 0)
  );
  allFindings.forEach((f, idx) => {
    f.id = `F-${String(idx + 1).padStart(3, '0')}`;
  });

  const totalPages = recalculatedPages.length;
  const failedFetches = recalculatedPages.filter((p) => p.fetchFailed).length;
  const auditedPages = totalPages - failedFetches;
  const passingPages = recalculatedPages.filter((p) => !p.fetchFailed && p.status === 'pass').length;
  const critical = allFindings.filter((f) => f.severity === 'critical').length;
  const high = allFindings.filter((f) => f.severity === 'high').length;
  const medium = allFindings.filter((f) => f.severity === 'medium').length;
  const low = allFindings.filter((f) => f.severity === 'low').length;
  const score =
    totalPages > 0 ? Math.round(recalculatedPages.reduce((acc, p) => acc + p.pageScore, 0) / totalPages) : 100;

  return {
    ...dossier,
    auditProfile,
    brand: dossier?.brand ? { ...dossier.brand, auditProfile } : undefined,
    score,
    grade: gradeFromScore(score),
    summary: {
      totalPages,
      auditedPages,
      passingPages,
      failedFetches,
      totalFindings: allFindings.length,
      critical,
      high,
      medium,
      low,
      missingDigitalSignPages: recalculatedPages.filter((p) => p.findings.some((f) => f.ruleId === 'FDIC-01')).length,
      hiddenSignPages: recalculatedPages.filter((p) => p.findings.some((f) => f.ruleId === 'FDIC-03')).length,
      nonDepositGapPages: recalculatedPages.filter((p) =>
        p.findings.some((f) => f.ruleId === 'FDIC-04' || f.ruleId === 'FDIC-05' || f.ruleId === 'FDIC-06')
      ).length,
      fintechGapPages: recalculatedPages.filter((p) =>
        p.findings.some((f) => f.ruleId === 'FDIC-07' || f.ruleId === 'FDIC-08' || f.ruleId === 'FDIC-09' || f.ruleId === 'FDIC-10')
      ).length,
    },
    pages: recalculatedPages,
    findings: allFindings,
  };
}
