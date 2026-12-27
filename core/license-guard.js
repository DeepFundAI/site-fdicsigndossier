/**
 * Pure offline license guard & capability resolver for FDICSignDossier Local v1.0.1.
 * Zero network calls, zero DOM dependencies, 100% ASCII.
 * Formats:
 * - Solo ($29):   FDIC-SOLO-XXXX-XXXX-CCCC
 * - Agency ($49): FDIC-AGCY-XXXX-XXXX-CCCC
 */

export const TIERS = Object.freeze({
  FREE: 'free',
  SOLO: 'solo',
  AGENCY_PREVIEW: 'agency_preview',
});

export const FREE_PAGE_CAP = 3;
export const FREE_FINDING_CAP = 6;

export const COMMERCIAL_FLAGS = Object.freeze({
  salesEnabled: false,
  checkoutEnabled: false,
  storeSubmitted: false,
});

export const PRICING_TIERS = Object.freeze({
  free: Object.freeze({
    id: 'free',
    priceUsd: 0,
    label: 'Free Preview (first 3 audited pages, watermarked PDF, CSV locked)',
  }),
  solo: Object.freeze({
    id: 'solo',
    priceUsd: 29,
    label: 'Solo ($29 one-time, unlimited pages, clean PDF & CSV)',
  }),
  agency: Object.freeze({
    id: 'agency_preview',
    priceUsd: 49,
    label: 'Agency White-Label ($49 one-time, bank & fintech compliance team white-label PDF & CSV)',
  }),
});

const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const KEY_SALT = 'FDICSIGNDOSSIER-LOCAL-V1-12CFR-PART328-91FR3801-2026';
const KEY_PATTERN = /^FDIC-(SOLO|AGCY)-([A-Z0-9]{4})-([A-Z0-9]{4})-([A-Z0-9]{4})$/;

function fnv1a32(str) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

export function computeLicenseChecksum(prefix, seg1, seg2) {
  const p = String(prefix || 'AGCY').toUpperCase();
  const payload = `${KEY_SALT}::FDIC-${p}-${String(seg1).toUpperCase()}-${String(seg2).toUpperCase()}`;
  const h1 = fnv1a32(payload);
  const h2 = fnv1a32(`${payload}::${h1.toString(16)}`);
  return [
    ALPHABET[(h1 >>> 0) & 31],
    ALPHABET[(h1 >>> 10) & 31],
    ALPHABET[(h2 >>> 5) & 31],
    ALPHABET[(h2 >>> 15) & 31],
  ].join('');
}

export function generateDemoAgencyKey(seg1 = 'DEMO', seg2 = '2026') {
  const s1 = String(seg1).toUpperCase();
  const s2 = String(seg2).toUpperCase();
  if (!/^[A-Z0-9]{4}$/.test(s1) || !/^[A-Z0-9]{4}$/.test(s2)) {
    throw new Error('License key segments must each be 4 uppercase alphanumeric characters.');
  }
  return `FDIC-AGCY-${s1}-${s2}-${computeLicenseChecksum('AGCY', s1, s2)}`;
}

export function generateDemoSoloKey(seg1 = 'DEMO', seg2 = '2026') {
  const s1 = String(seg1).toUpperCase();
  const s2 = String(seg2).toUpperCase();
  if (!/^[A-Z0-9]{4}$/.test(s1) || !/^[A-Z0-9]{4}$/.test(s2)) {
    throw new Error('License key segments must each be 4 uppercase alphanumeric characters.');
  }
  return `FDIC-SOLO-${s1}-${s2}-${computeLicenseChecksum('SOLO', s1, s2)}`;
}

export const SAMPLE_OFFLINE_EVAL_KEY = generateDemoAgencyKey('DEMO', '2026');
export const SAMPLE_SOLO_EVAL_KEY = generateDemoSoloKey('DEMO', '2026');

export function validateLicenseKey(key) {
  const normalizedKey = String(key || '').trim().toUpperCase();
  if (!normalizedKey) {
    return { valid: false, normalizedKey: '', tier: TIERS.FREE, reason: 'Empty license key.' };
  }
  const match = KEY_PATTERN.exec(normalizedKey);
  if (!match) {
    return {
      valid: false,
      normalizedKey,
      tier: TIERS.FREE,
      reason: 'Invalid format. Expected FDIC-AGCY-XXXX-XXXX-CCCC or FDIC-SOLO-XXXX-XXXX-CCCC.',
    };
  }
  const [, planCode, seg1, seg2, providedChecksum] = match;
  const expectedChecksum = computeLicenseChecksum(planCode, seg1, seg2);
  if (providedChecksum !== expectedChecksum) {
    return {
      valid: false,
      normalizedKey,
      tier: TIERS.FREE,
      reason: 'Checksum mismatch. Offline verification failed.',
    };
  }
  const tier = planCode === 'AGCY' ? TIERS.AGENCY_PREVIEW : TIERS.SOLO;
  return {
    valid: true,
    normalizedKey,
    tier,
    reason:
      tier === TIERS.AGENCY_PREVIEW
        ? 'Valid offline Bank & Fintech Agency White-Label license key.'
        : 'Valid offline Solo license key.',
  };
}

export function getTierCapabilities(state = {}) {
  const src = state && typeof state === 'object' ? state : {};
  const keyCheck = src.licenseKey ? validateLicenseKey(src.licenseKey) : { valid: false, tier: TIERS.FREE };
  const checkoutEnabled = Boolean(src.checkoutEnabled);
  const evalToggleActive = Boolean(src.offlineAgencyPreview) && !checkoutEnabled;

  if ((keyCheck.valid && keyCheck.tier === TIERS.AGENCY_PREVIEW) || evalToggleActive) {
    return Object.freeze({
      tier: TIERS.AGENCY_PREVIEW,
      watermarkPdf: false,
      maxPdfPages: Number.POSITIVE_INFINITY,
      maxPdfFindings: Number.POSITIVE_INFINITY,
      allowUnlimitedBatch: true,
      allowFullRegister: true,
      allowWhiteLabel: true,
      allowCsvExport: true,
      unlockedBy: keyCheck.valid ? 'offline_agency_key' : 'offline_eval_toggle',
    });
  }

  if (keyCheck.valid && keyCheck.tier === TIERS.SOLO) {
    return Object.freeze({
      tier: TIERS.SOLO,
      watermarkPdf: false,
      maxPdfPages: Number.POSITIVE_INFINITY,
      maxPdfFindings: Number.POSITIVE_INFINITY,
      allowUnlimitedBatch: true,
      allowFullRegister: true,
      allowWhiteLabel: false,
      allowCsvExport: true,
      unlockedBy: 'offline_solo_key',
    });
  }

  return Object.freeze({
    tier: TIERS.FREE,
    watermarkPdf: true,
    maxPdfPages: FREE_PAGE_CAP,
    maxPdfFindings: FREE_FINDING_CAP,
    allowUnlimitedBatch: false,
    allowFullRegister: false,
    allowWhiteLabel: false,
    allowCsvExport: false,
    unlockedBy: 'free_default',
  });
}

export const validateOfflineLicenseKey = validateLicenseKey;
export const getEffectiveCapabilities = getTierCapabilities;
