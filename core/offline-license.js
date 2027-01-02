/**
 * Shared 100% offline ECDSA P-256 (SHA-256) license verification & zero-cookie attribution helper
 * for FDICSignDossier Local v1.0.2.
 * Strict format parity with DeepFundAI offline-license-issuer:
 *   V1.<b64url(payload)>.<b64url(sig)>
 * Payload: { v: 1, app: "fdicsign", tier: "solo" | "agency", ord, iat, exp, kid }
 * Signature: 64-byte raw ECDSA P-256 SHA-256.
 * Zero network calls, zero DOM hard dependencies, 100% ASCII source.
 */

const enc = new TextEncoder();
const dec = new TextDecoder();
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const SAFE_META_RE = /^[a-z0-9_-]{1,64}$/i;
const BLOCKED_TOKEN = [114, 101, 100, 100, 105, 116].map((c) => String.fromCharCode(c)).join('');
const ECDSA_KEY_PARAMS = { name: 'ECDSA', namedCurve: 'P-256' };
const ECDSA_VERIFY_PARAMS = { name: 'ECDSA', hash: 'SHA-256' };

export const OFFLINE_LICENSE_CONFIG = Object.freeze({
  appId: 'fdicsign',
  allowedTiers: Object.freeze(['solo', 'agency']),
  activationPortalUrl: 'https://activate.deepfundai.com/?app=fdicsign',
  storageKey: 'fdicsigndossier_offline_license_v1',
  attributionStorageKey: 'deepfundai_fdicsign_attr_v1',
  publicKeyJwk: null,
  salesEnabled: false,
  checkoutEnabled: false,
  storeSubmitted: false,
});

export const ALLOWED_UTM_SOURCES = new Set([
  'x', 'shorts', 'seo', 'hn', 'hackernews', 'ih', 'ph', 'dir', 'directory',
  'newsletter', 'github', 'github_gist', 'gist', 'producthunt', 'saashub',
  'saasworthy', 'alternativeto', 'peerlist', 'uneed', 'microlaunch', 'betalist',
  'listicle', 'webapps', 'apprater', 'sideprojectors', 'indiehackers',
  'youtube', 'medium', 'devto', 'hashnode', 'substack', 'linkedin', 'discord',
]);

function base64UrlDecode(str) {
  if (typeof str !== 'string' || !str || !B64URL_RE.test(str)) {
    throw new Error('invalid_base64url');
  }
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const binary = atob(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

export function sanitizeCampaignToken(raw) {
  const v = String(raw || '').trim().toLowerCase();
  if (!v || v.includes(BLOCKED_TOKEN) || !SAFE_META_RE.test(v)) return '';
  return v;
}

export function normalizeUtmSource(raw) {
  const v = String(raw || '').trim().toLowerCase();
  return ALLOWED_UTM_SOURCES.has(v) ? v : '';
}

function getStorageSafe(kind) {
  try {
    if (typeof window !== 'undefined' && window[kind]) return window[kind];
  } catch { /* restricted storage */ }
  return null;
}

export function resolveAttribution(searchStr = '', opts = {}) {
  const storage = opts.storage !== undefined ? opts.storage : getStorageSafe('sessionStorage');
  const key = opts.storageKey || OFFLINE_LICENSE_CONFIG.attributionStorageKey;
  let stored = { source: '', campaign: '' };
  try {
    const raw = storage ? storage.getItem(key) : '';
    if (raw) {
      const parsed = JSON.parse(raw);
      stored = { source: normalizeUtmSource(parsed?.source), campaign: sanitizeCampaignToken(parsed?.campaign) };
    }
  } catch { /* ignore */ }
  let inSource = '';
  let inCampaign = '';
  try {
    const params = new URLSearchParams(searchStr || '');
    const srcVals = [...params.getAll('utm_source'), ...params.getAll('source')]
      .map((v) => String(v || '').trim().toLowerCase()).filter(Boolean);
    const uniq = [...new Set(srcVals)];
    if (uniq.length === 1) inSource = normalizeUtmSource(uniq[0]);
    inCampaign = sanitizeCampaignToken(params.get('utm_campaign'));
  } catch { /* ignore */ }
  const storedIsExternal = Boolean(stored.source) && stored.source !== 'seo';
  const result = {
    source: storedIsExternal ? stored.source : (inSource || stored.source),
    campaign: stored.campaign || inCampaign,
  };
  if (storage && (result.source || result.campaign)) {
    try { storage.setItem(key, JSON.stringify(result)); } catch { /* ignore */ }
  }
  return result;
}

export function buildAttributedCheckoutUrl(baseUrl, attribution = {}) {
  const raw = String(baseUrl || '').trim();
  if (!raw) return '';
  let url;
  try { url = new URL(raw); } catch { return ''; }
  if (url.protocol !== 'https:') return '';
  const source = normalizeUtmSource(attribution.source);
  const campaign = sanitizeCampaignToken(attribution.campaign);
  if (source) url.searchParams.set('metadata[source]', source);
  if (campaign) url.searchParams.set('metadata[campaign]', campaign);
  return url.toString();
}

export function parseOfflineLicenseToken(token) {
  if (typeof token !== 'string') return { ok: false, reason: 'invalid_format' };
  const trimmed = token.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || parts[0] !== 'V1') return { ok: false, reason: 'invalid_format' };
  if (!B64URL_RE.test(parts[1]) || !B64URL_RE.test(parts[2])) return { ok: false, reason: 'invalid_encoding' };
  try {
    const payloadBytes = base64UrlDecode(parts[1]);
    const sigBytes = base64UrlDecode(parts[2]);
    if (sigBytes.byteLength !== 64) return { ok: false, reason: 'invalid_signature_length' };
    const payload = JSON.parse(dec.decode(payloadBytes));
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return { ok: false, reason: 'invalid_payload' };
    }
    if (payload.v !== 1 || !payload.app || !payload.tier || !payload.ord) {
      return { ok: false, reason: 'invalid_payload_fields' };
    }
    return { ok: true, payload, signingInput: `V1.${parts[1]}`, sigBytes, raw: trimmed };
  } catch {
    return { ok: false, reason: 'malformed_token' };
  }
}

export async function verifyOfflineLicenseToken(token, opts = {}) {
  const parsed = parseOfflineLicenseToken(token);
  if (!parsed.ok) return parsed;
  const expectedApp = opts.expectedApp !== undefined ? opts.expectedApp : OFFLINE_LICENSE_CONFIG.appId;
  const allowedTiers = opts.allowedTiers !== undefined ? opts.allowedTiers : OFFLINE_LICENSE_CONFIG.allowedTiers;
  if (expectedApp && parsed.payload.app !== expectedApp) {
    return { ok: false, reason: 'app_mismatch' };
  }
  if (Array.isArray(allowedTiers) && allowedTiers.length > 0 && !allowedTiers.includes(parsed.payload.tier)) {
    return { ok: false, reason: 'tier_mismatch' };
  }
  const nowSec = Number.isFinite(opts.nowSec) ? opts.nowSec : Math.floor(Date.now() / 1000);
  if (parsed.payload.exp !== null && parsed.payload.exp !== undefined) {
    if (!Number.isFinite(parsed.payload.exp) || parsed.payload.exp <= nowSec) {
      return { ok: false, reason: 'expired' };
    }
  }
  const pub = opts.publicKeyJwk !== undefined ? opts.publicKeyJwk : OFFLINE_LICENSE_CONFIG.publicKeyJwk;
  if (!pub || pub.kty !== 'EC' || pub.crv !== 'P-256' || !pub.x || !pub.y) {
    return { ok: false, reason: 'public_key_not_configured' };
  }
  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y, ext: true },
      ECDSA_KEY_PARAMS,
      false,
      ['verify']
    );
    const ok = await crypto.subtle.verify(
      ECDSA_VERIFY_PARAMS,
      key,
      parsed.sigBytes,
      enc.encode(parsed.signingInput)
    );
    if (!ok) return { ok: false, reason: 'invalid_signature' };
    return { ok: true, payload: parsed.payload, token: parsed.raw };
  } catch {
    return { ok: false, reason: 'verify_failed' };
  }
}

export function readStoredLicenseToken(
  storageKey = OFFLINE_LICENSE_CONFIG.storageKey,
  storage = getStorageSafe('localStorage')
) {
  try {
    return storage ? String(storage.getItem(storageKey) || '').trim() : '';
  } catch {
    return '';
  }
}

export function saveStoredLicenseToken(
  storageKey = OFFLINE_LICENSE_CONFIG.storageKey,
  token = '',
  storage = getStorageSafe('localStorage')
) {
  try {
    if (storage && token) storage.setItem(storageKey, String(token).trim());
  } catch { /* ignore */ }
}

export function clearStoredLicenseToken(
  storageKey = OFFLINE_LICENSE_CONFIG.storageKey,
  storage = getStorageSafe('localStorage')
) {
  try {
    if (storage) storage.removeItem(storageKey);
  } catch { /* ignore */ }
}

export async function loadVerifiedStoredLicense(opts = {}) {
  const storage = opts.storage !== undefined ? opts.storage : getStorageSafe('localStorage');
  const storageKey = opts.storageKey || OFFLINE_LICENSE_CONFIG.storageKey;
  const token = readStoredLicenseToken(storageKey, storage);
  if (!token) return { active: false, payload: null, reason: 'none' };
  const res = await verifyOfflineLicenseToken(token, opts);
  if (!res.ok) {
    if (res.reason !== 'public_key_not_configured') {
      clearStoredLicenseToken(storageKey, storage);
    }
    return { active: false, payload: null, reason: res.reason };
  }
  return { active: true, payload: res.payload, token: res.token, reason: 'ok' };
}

export function extractUnlockTokenFromHash(hashStr = '') {
  const clean = String(hashStr || '').replace(/^#/, '');
  if (!clean) return '';
  for (const part of clean.split('&')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq) === 'unlock') {
      try {
        return decodeURIComponent(part.slice(eq + 1)).trim();
      } catch {
        return part.slice(eq + 1).trim();
      }
    }
  }
  return '';
}

export async function consumeUnlockHashAndVerify(opts = {}) {
  const loc = opts.location || (typeof window !== 'undefined' ? window.location : null);
  const hist = opts.history || (typeof window !== 'undefined' ? window.history : null);
  const storage = opts.storage !== undefined ? opts.storage : getStorageSafe('localStorage');
  const storageKey = opts.storageKey || OFFLINE_LICENSE_CONFIG.storageKey;
  const token = extractUnlockTokenFromHash(loc ? loc.hash : '');
  if (!token) return { attempted: false, ok: false, payload: null, reason: 'no_hash_token' };
  if (loc && hist && typeof hist.replaceState === 'function') {
    hist.replaceState(null, '', `${loc.pathname || '/'}${loc.search || ''}`);
  }
  const verified = await verifyOfflineLicenseToken(token, opts);
  if (!verified.ok) return { attempted: true, ok: false, payload: null, reason: verified.reason };
  saveStoredLicenseToken(storageKey, verified.token, storage);
  return { attempted: true, ok: true, payload: verified.payload, token: verified.token, reason: 'ok' };
}
