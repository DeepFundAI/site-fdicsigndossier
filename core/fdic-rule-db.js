/**
 * FDICSignDossier Local v1.0.2 -- Verified Statutory Rule DB & Offline Banking/BaaS Signature Catalog.
 * Anchored exclusively to verified US FDIC 12 CFR Part 328 (Final Rule 91 FR 3801,
 * published 2026-01-29, effective 2026-03-02, mandatory digital compliance date 2027-04-01).
 * Pure ES Module (zero DOM, zero network calls, 100% ASCII source).
 */

export const PRODUCT_NAME = 'FDICSignDossier Local';
export const PRODUCT_VERSION = '1.0.2';
export const DICTIONARY_UPDATED_AT = '2027-01-02';

export const COPYRIGHT_NOTICE = '\u00a9 2026-2027 DeepFundAI \u00b7 Original Work. All Rights Reserved.';
export const COPYRIGHT_NOTICE_FULL =
  '\u00a9 2026-2027 DeepFundAI \u00b7 Original Work. All Rights Reserved. Unauthorized mirroring, scraping, re-uploading, or redistribution is prohibited.';

export const STATUTORY_NOTICE =
  'Anchored to US FDIC 12 CFR Part 328 (Final Rule 91 FR 3801, published Jan 29, 2026, effective Mar 2, 2026; mandatory digital compliance date: April 1, 2027): 12 CFR \u00a7 328.4 (ATMs & Like Devices), 12 CFR \u00a7 328.5 (Digital Deposit-Taking Channels), and 12 CFR \u00a7 328.102 (Subpart B Misrepresentation & Pass-Through).';

export const SCOPE_DISCLAIMER =
  'TECHNICAL PRE-CHECK SCOPE ONLY: Local DOM accessibility & signage pre-check and evidence dossier ONLY. Does NOT replace Bank Chief Compliance Officer (CCO) review, official FDIC determination, or legal advice. Never bundles or generates replica FDIC official sign artwork.';

export const AUDIT_PROFILES = Object.freeze({
  both: Object.freeze({
    id: 'both',
    label: 'All Channels (IDI Bank + Fintech/BaaS \u00b7 12 Rules)',
    shortLabel: 'Both (IDI + Fintech)',
    description: 'Full 12-rule 12 CFR Part 328 technical pre-check across bank digital channels, non-deposit offers, and BaaS/fintech pass-through disclosures.',
    rules: Object.freeze([
      'FDIC-01', 'FDIC-02', 'FDIC-03', 'FDIC-04', 'FDIC-05', 'FDIC-06',
      'FDIC-07', 'FDIC-08', 'FDIC-09', 'FDIC-10', 'FDIC-11', 'FDIC-12',
    ]),
  }),
  idi_bank: Object.freeze({
    id: 'idi_bank',
    label: 'Insured Depository Institution (IDI Bank \u00b7 9 Rules)',
    shortLabel: 'IDI Bank',
    description: 'Focuses on 12 CFR \u00a7\u00a7 328.4 / 328.5 bank homepage, login, deposit account-opening, non-deposit signage, transition cues, and \u00a7 328.102 misrepresentation.',
    rules: Object.freeze([
      'FDIC-01', 'FDIC-02', 'FDIC-03', 'FDIC-04', 'FDIC-05', 'FDIC-06',
      'FDIC-07', 'FDIC-11', 'FDIC-12',
    ]),
  }),
  fintech_baas: Object.freeze({
    id: 'fintech_baas',
    label: 'Nonbank / BaaS Fintech (Subpart B \u00b7 8 Rules)',
    shortLabel: 'Fintech / BaaS',
    description: 'Focuses on 12 CFR \u00a7 328.102 nonbank pass-through disclosures (not a bank, named partner bank, failure scope/conditions), uninsured misrepresentation, and non-deposit signage.',
    rules: Object.freeze([
      'FDIC-03', 'FDIC-04', 'FDIC-05', 'FDIC-06', 'FDIC-07', 'FDIC-08', 'FDIC-09', 'FDIC-10',
    ]),
  }),
});

export const REGULATORY_REFERENCE_PROFILES = Object.freeze({
  cfr328_5: Object.freeze({
    id: 'cfr328_5',
    label: '12 CFR \u00a7 328.5 (Digital Deposit-Taking Channels)',
    effectiveDate: '2027-04-01',
    anchorRef: 'Final Rule 91 FR 3801 (Eff. 2026-03-02; Mandatory 2027-04-01)',
    note: 'Official FDIC digital sign on homepage, login, and first page of deposit account opening; separated non-deposit 3-phrase signage; one-time transition cue to third-party non-deposit platforms.',
  }),
  cfr328_4: Object.freeze({
    id: 'cfr328_4',
    label: '12 CFR \u00a7 328.4 (ATMs & Like Devices)',
    effectiveDate: '2027-04-01',
    anchorRef: 'Final Rule 91 FR 3801 (Eff. 2026-03-02; Mandatory 2027-04-01)',
    note: 'Web-kiosk and ATM initial-screen FDIC digital sign placement and clear visual separation on screens offering non-deposit products.',
  }),
  cfr328_102: Object.freeze({
    id: 'cfr328_102',
    label: '12 CFR \u00a7 328.102 (Subpart B Misrepresentation & Pass-Through)',
    effectiveDate: '2026-03-02',
    anchorRef: '12 CFR Part 328 Subpart B (Active Prohibition)',
    note: 'Prohibits implying uninsured products (crypto, stocks, annuities, un-swept fintech funds) are FDIC-insured; requires nonbank status, named partner bank, bank-failure-only scope, and pass-through conditions.',
  }),
});

export const FDIC_RULES = Object.freeze([
  Object.freeze({
    code: 'FDIC-01',
    ruleId: 'FDIC-01',
    slug: 'MISSING_OFFICIAL_DIGITAL_SIGN',
    severity: 'critical',
    category: 'Official Digital Sign',
    statutoryAnchor: '12 CFR \u00a7 328.5 (91 FR 3801; Mandatory 2027-04-01)',
    profiles: Object.freeze(['both', 'idi_bank']),
    title: 'Missing visible FDIC official digital sign on mandatory bank channel',
    remediation:
      'Display the official FDIC digital sign ("FDIC-Insured - Backed by the full faith and credit of the U.S. Government") clearly, continuously, and conspicuously on the homepage, login page, and first page of deposit account opening using official FDIC-provided assets.',
  }),
  Object.freeze({
    code: 'FDIC-02',
    ruleId: 'FDIC-02',
    slug: 'LEGACY_MEMBER_FDIC_ONLY',
    severity: 'high',
    category: 'Official Digital Sign',
    statutoryAnchor: '12 CFR \u00a7 328.5 (91 FR 3801; Mandatory 2027-04-01)',
    profiles: Object.freeze(['both', 'idi_bank']),
    title: 'Legacy "Member FDIC" text displayed without official FDIC digital sign wording',
    remediation:
      'Upgrade legacy "Member FDIC" footer text on mandatory deposit-taking digital pages to the official FDIC digital sign format specified in 12 CFR \u00a7 328.5 before the April 1, 2027 compliance deadline.',
  }),
  Object.freeze({
    code: 'FDIC-03',
    ruleId: 'FDIC-03',
    slug: 'DIGITAL_SIGN_HIDDEN_OR_LOW_CONTRAST',
    severity: 'critical',
    category: 'Visibility & Contrast',
    statutoryAnchor: '12 CFR \u00a7 328.5 (91 FR 3801)',
    profiles: Object.freeze(['both', 'idi_bank', 'fintech_baas']),
    title: 'FDIC digital sign or required disclosure hidden, collapsed, tiny, or low contrast',
    remediation:
      'Remove CSS hiding (display:none, visibility:hidden, opacity:0, collapsed <details>, aria-hidden) on self or ancestors, render at >= 11px legible sizing, and meet >= 4.5:1 normal (>= 3.0:1 large) contrast using navy #003256 + black on light or white on dark backgrounds.',
  }),
  Object.freeze({
    code: 'FDIC-04',
    ruleId: 'FDIC-04',
    slug: 'MISSING_NON_DEPOSIT_SIGNAGE',
    severity: 'critical',
    category: 'Non-Deposit Signage',
    statutoryAnchor: '12 CFR \u00a7 328.5 (91 FR 3801)',
    profiles: Object.freeze(['both', 'idi_bank', 'fintech_baas']),
    title: 'Non-deposit product page lacks visible non-deposit signage',
    remediation:
      'Add clear, continuous, conspicuous non-deposit signage stating "Not a Deposit", "Not FDIC Insured", and "May Lose Value" on every page dedicated to or marketing investments, securities, crypto, mutual funds, or annuities.',
  }),
  Object.freeze({
    code: 'FDIC-05',
    ruleId: 'FDIC-05',
    slug: 'INCOMPLETE_NON_DEPOSIT_TRIO',
    severity: 'high',
    category: 'Non-Deposit Signage',
    statutoryAnchor: '12 CFR \u00a7 328.5 (91 FR 3801)',
    profiles: Object.freeze(['both', 'idi_bank', 'fintech_baas']),
    title: 'Non-deposit disclosure omits one or more mandatory 3-phrase elements',
    remediation:
      'Include all three required statements together in visible non-deposit signage: (1) "Not a Deposit", (2) "Not FDIC Insured", and (3) "May Lose Value".',
  }),
  Object.freeze({
    code: 'FDIC-06',
    ruleId: 'FDIC-06',
    slug: 'DIGITAL_SIGN_NON_DEPOSIT_PROXIMITY',
    severity: 'high',
    category: 'Channel Separation',
    statutoryAnchor: '12 CFR \u00a7 328.5 (91 FR 3801)',
    profiles: Object.freeze(['both', 'idi_bank', 'fintech_baas']),
    title: 'Official FDIC digital sign placed in close proximity to non-deposit offers or signage',
    remediation:
      'Visually separate the FDIC official digital sign from non-deposit product offers and non-deposit disclosures, and avoid displaying the FDIC digital sign near investment, brokerage, or crypto promotions.',
  }),
  Object.freeze({
    code: 'FDIC-07',
    ruleId: 'FDIC-07',
    slug: 'UNINSURED_PRODUCT_FDIC_MISREPRESENTATION',
    severity: 'critical',
    category: 'Subpart B Misrepresentation',
    statutoryAnchor: '12 CFR \u00a7 328.102 (Subpart B)',
    profiles: Object.freeze(['both', 'idi_bank', 'fintech_baas']),
    title: 'Uninsured product (crypto, securities, annuities, or nonbank balance) implied FDIC-insured',
    remediation:
      'Remove all wording implying that crypto assets, stocks, mutual funds, annuities, or un-swept nonbank balances are FDIC-insured or government-backed, and clearly distinguish insured deposits from uninsured products.',
  }),
  Object.freeze({
    code: 'FDIC-08',
    ruleId: 'FDIC-08',
    slug: 'FINTECH_MISSING_NOT_A_BANK_DISCLOSURE',
    severity: 'critical',
    category: 'Fintech Pass-Through',
    statutoryAnchor: '12 CFR \u00a7 328.102 (Subpart B)',
    profiles: Object.freeze(['both', 'fintech_baas']),
    title: 'Nonbank / BaaS fintech references FDIC insurance without "not a bank" disclosure',
    remediation:
      'State clearly and conspicuously alongside FDIC references that the company is a financial technology company, not a bank / not an FDIC-insured depository institution.',
  }),
  Object.freeze({
    code: 'FDIC-09',
    ruleId: 'FDIC-09',
    slug: 'FINTECH_MISSING_PARTNER_BANK_NAME',
    severity: 'high',
    category: 'Fintech Pass-Through',
    statutoryAnchor: '12 CFR \u00a7 328.102 (Subpart B)',
    profiles: Object.freeze(['both', 'fintech_baas']),
    title: 'Pass-through FDIC claim fails to name specific FDIC-insured partner bank(s)',
    remediation:
      'Identify the exact legal name of each FDIC-insured partner bank holding customer deposits (e.g., "Banking services provided by [Partner Bank Name], Member FDIC") rather than generic "partner banks" wording.',
  }),
  Object.freeze({
    code: 'FDIC-10',
    ruleId: 'FDIC-10',
    slug: 'FINTECH_MISSING_PASS_THROUGH_SCOPE',
    severity: 'high',
    category: 'Fintech Pass-Through',
    statutoryAnchor: '12 CFR \u00a7 328.102 (Subpart B)',
    profiles: Object.freeze(['both', 'fintech_baas']),
    title: 'Pass-through claim omits bank-failure-only scope or pass-through conditions',
    remediation:
      'Disclose clearly that pass-through FDIC deposit insurance covers only the failure of the named FDIC-insured partner bank (not the failure of the fintech company) and applies only if pass-through requirements are satisfied.',
  }),
  Object.freeze({
    code: 'FDIC-11',
    ruleId: 'FDIC-11',
    slug: 'MISSING_THIRD_PARTY_TRANSITION_NOTICE',
    severity: 'medium',
    category: 'Third-Party Links',
    statutoryAnchor: '12 CFR \u00a7 328.5 (91 FR 3801)',
    profiles: Object.freeze(['both', 'idi_bank']),
    title: 'Link to third-party non-deposit platform lacks observable one-time transition notice cue',
    remediation:
      'Implement a one-time notification cue informing logged-in or bank channel visitors that they are leaving the insured depository institution channel for a third-party non-deposit platform where products are not FDIC insured.',
  }),
  Object.freeze({
    code: 'FDIC-12',
    ruleId: 'FDIC-12',
    slug: 'ATM_KIOSK_INITIAL_SIGNAGE_ADVISORY',
    severity: 'low',
    category: 'ATM & Web Kiosk',
    statutoryAnchor: '12 CFR \u00a7 328.4 (91 FR 3801)',
    profiles: Object.freeze(['both', 'idi_bank']),
    title: 'Web-kiosk / ATM initial-screen FDIC digital sign & non-deposit screen separation advisory',
    remediation:
      'Verify under 12 CFR \u00a7 328.4 that the initial ATM/web-kiosk welcome screen displays the official FDIC digital sign continuously and that any non-deposit product screens omit the FDIC digital sign and display the 3-phrase non-deposit disclosure.',
  }),
]);

export const RULE_MAP = Object.freeze(
  Object.fromEntries(FDIC_RULES.flatMap((r) => [[r.ruleId, r], [r.slug, r]]))
);

export const PLATFORM_SIGNATURES = Object.freeze([
  Object.freeze({ id: 'SIG-Q2', name: 'Q2 Digital Banking', category: 'Digital Banking Core', re: /\bq2(?:ebanking|digital|banking)\b/i }),
  Object.freeze({ id: 'SIG-BANNO', name: 'Jack Henry Banno', category: 'Digital Banking Core', re: /\b(?:banno|jackhenry)\b/i }),
  Object.freeze({ id: 'SIG-ALKAMI', name: 'Alkami Digital Banking', category: 'Digital Banking Core', re: /\balkami\b/i }),
  Object.freeze({ id: 'SIG-FISERV', name: 'Fiserv Digital Channels', category: 'Digital Banking Core', re: /\bfiserv\b/i }),
  Object.freeze({ id: 'SIG-FIS', name: 'FIS Digital One', category: 'Digital Banking Core', re: /\bfisglobal\b/i }),
  Object.freeze({ id: 'SIG-NCINO', name: 'nCino Bank Operating System', category: 'Account Opening', re: /\bncino\b/i }),
  Object.freeze({ id: 'SIG-MANTL', name: 'MANTL Account Opening', category: 'Account Opening', re: /\bmantl\b/i }),
  Object.freeze({ id: 'SIG-PLAID', name: 'Plaid Link / Open Finance', category: 'Open Banking', re: /\bplaid\.com|cdn\.plaid\b/i }),
  Object.freeze({ id: 'SIG-UNIT', name: 'Unit BaaS Platform', category: 'BaaS Middleware', re: /\bunit\.co|unit-finance\b/i }),
  Object.freeze({ id: 'SIG-TREASURY-PRIME', name: 'Treasury Prime', category: 'BaaS Middleware', re: /\btreasuryprime\b/i }),
  Object.freeze({ id: 'SIG-SYNCTERA', name: 'Synctera BaaS', category: 'BaaS Middleware', re: /\bsynctera\b/i }),
  Object.freeze({ id: 'SIG-STRIPE-TREASURY', name: 'Stripe Treasury', category: 'BaaS Middleware', re: /\bstripe\s+treasury|js\.stripe\.com\b/i }),
  Object.freeze({ id: 'SIG-COLUMN', name: 'Column N.A. API', category: 'Sponsor Bank API', re: /\bcolumn\.com|column\s+n\.?a\.?\b/i }),
  Object.freeze({ id: 'SIG-LITHIC', name: 'Lithic Card Issuing', category: 'Card / BaaS', re: /\blithic\.com\b/i }),
  Object.freeze({ id: 'SIG-MARQETA', name: 'Marqeta Issuing', category: 'Card / BaaS', re: /\bmarqeta\b/i }),
  Object.freeze({ id: 'SIG-MOOV', name: 'Moov Financial', category: 'Payments / BaaS', re: /\bmoov\.io\b/i }),
  Object.freeze({ id: 'SIG-ALLOY', name: 'Alloy Identity / KYC', category: 'Compliance / KYC', re: /\balloy\.com|alloy\.co\b/i }),
  Object.freeze({ id: 'SIG-APEX', name: 'Apex Clearing', category: 'Brokerage / Non-Deposit', re: /\bapex\s+clearing|apexfintech\b/i }),
  Object.freeze({ id: 'SIG-DRIVEWEALTH', name: 'DriveWealth Brokerage', category: 'Brokerage / Non-Deposit', re: /\bdrivewealth\b/i }),
  Object.freeze({ id: 'SIG-PERSHING', name: 'BNY Pershing', category: 'Brokerage / Non-Deposit', re: /\bpershing\b/i }),
  Object.freeze({ id: 'SIG-SCHWAB', name: 'Charles Schwab Advisory', category: 'Brokerage / Non-Deposit', re: /\bschwab\b/i }),
  Object.freeze({ id: 'SIG-FIDELITY', name: 'Fidelity Institutional', category: 'Brokerage / Non-Deposit', re: /\bfidelity\b/i }),
  Object.freeze({ id: 'SIG-IBKR', name: 'Interactive Brokers', category: 'Brokerage / Non-Deposit', re: /\binteractive\s+brokers|ibkr\b/i }),
  Object.freeze({ id: 'SIG-COINBASE', name: 'Coinbase Prime / Crypto', category: 'Crypto / Non-Deposit', re: /\bcoinbase\b/i }),
]);

export const FDIC_RULE_DB = Object.freeze({
  meta: Object.freeze({
    product: PRODUCT_NAME,
    version: PRODUCT_VERSION,
    dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
    ruleCount: FDIC_RULES.length,
    signatureCount: PLATFORM_SIGNATURES.length,
    statutoryFramework: 'US FDIC 12 CFR Part 328 (91 FR 3801)',
  }),
  rules: FDIC_RULES,
  signatures: PLATFORM_SIGNATURES,
  profiles: AUDIT_PROFILES,
});

export function normalizeAuditProfile(profile) {
  const s = String(profile || '').trim().toLowerCase();
  if (s === 'idi_bank' || s === 'fintech_baas' || s === 'both') return s;
  return 'both';
}

export function getRuleById(idOrCode) {
  const key = String(idOrCode || '').trim().toUpperCase();
  return RULE_MAP[key] || null;
}

export function isRuleInProfile(ruleIdOrCode, profile = 'both') {
  const norm = normalizeAuditProfile(profile);
  const rule = getRuleById(ruleIdOrCode);
  if (!rule) return true;
  return rule.profiles.includes(norm);
}

export function normalizeHostname(urlStr) {
  try {
    return new URL(String(urlStr || '')).hostname.toLowerCase();
  } catch {
    return '';
  }
}

