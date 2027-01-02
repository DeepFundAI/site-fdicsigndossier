/**
 * Pure offline in-browser DOMParser extractor for FDICSignDossier Local v1.0.2.
 * Extracts US FDIC 12 CFR Part 328 signals from pasted HTML or uploaded local .html files
 * strictly in browser RAM (zero network calls, zero external fetches, 100% ASCII).
 */
import {
  findUninsuredFdicMisrepresentation,
  hasValidNamedPartnerBank,
  inferPageRole as coreInferPageRole,
  redactSensitiveSnippets,
  redactUrlSensitiveQuery,
} from './core/fdic-analyzer.js';

const PLACEHOLDER_HREF_RE = /^(?:$|#|javascript\s*:|about:blank$|void\s*\()/i;
const MAILTO_TEL_RE = /^(?:mailto|tel)\s*:/i;
const NAV_NOISE_SEL = 'script, style, noscript, template, nav, header, footer, [role="navigation"], [role="banner"], [role="contentinfo"]';
const OFFICIAL_WORDING_RE = /fdic[- ]insured[\s\S]{0,40}backed\s+by\s+the\s+full\s+faith\s+and\s+credit\s+of\s+the\s+u\.?\s*s\.?\s*government/i;
const LEGACY_MEMBER_FDIC_RE = /\bmember\s+fdic\b/i;
const ANY_FDIC_SIGN_RE = /(?:fdic[- ]insured[\s\S]{0,40}backed\s+by\s+the\s+full\s+faith\s+and\s+credit|\bmember\s+fdic\b)/i;
const NOT_DEPOSIT_RE = /\bnot\s+a\s+deposit\b/i;
const NOT_FDIC_INSURED_RE = /\bnot\s+fdic[- ]insured\b/i;
const MAY_LOSE_VALUE_RE = /\bmay\s+lose\s+value\b/i;
const NON_DEPOSIT_PRODUCT_RE = /\b(?:invest(?:ment|ing|ments)|brokerage|securities|stocks?|equities|mutual\s+funds?|etfs?|crypto(?:currency|currencies)?|bitcoin|stablecoin|digital\s+assets?|annuit(?:y|ies)|wealth\s+management|robo[- ]advisor)\b/i;
const FINTECH_PASSTHROUGH_RE = /\b(?:pass[- ]through\s+fdic|fdic\s+insured\s+(?:up\s+to\s+\$?250|through\s+our\s+partner)|banking\s+services\s+provided\s+by|sweep\s+network|partner\s+bank|baas|fintech\s+(?:app|platform|wallet|account))\b/i;
const NOT_A_BANK_RE = /\b(?:is\s+not\s+a\s+bank|not\s+a\s+bank|not\s+an\s+fdic[- ]insured\s+(?:bank|depository\s+institution)|financial\s+technology\s+company,?\s+not\s+a\s+bank)\b/i;
const BANK_FAILURE_ONLY_RE = /\b(?:only\s+(?:covers?|protects?(?:\s+against)?|applies\s+(?:to|in\s+the\s+event\s+of))\s+(?:the\s+)?(?:failure|insolvency)\s+of\s+(?:the\s+)?(?:insured\s+)?(?:partner\s+)?bank|partner\s+bank\s+failure|not\s+(?:the\s+)?failure\s+of\s+(?:the\s+)?(?:fintech|company|platform))\b/i;
const CONDITIONS_RE = /\b(?:pass[-\s]?through\s+(?:insurance\s+)?(?:conditions|requirements)|subject\s+to\s+(?:certain\s+)?(?:conditions|requirements)|certain\s+conditions\s+(?:must\s+be\s+(?:met|satisfied)|apply))\b/i;
const TRANSITION_NOTICE_RE = /\b(?:leaving\s+(?:our|the)\s+bank|third[- ]party\s+(?:website|platform)|one[- ]time\s+notification|separate\s+non[- ]deposit|not\s+fdic[- ]insured)\b/i;
const SIGN_CANDIDATE_SEL = 'header, footer, nav, main, article, div, section, aside, p, span, a, small, figure, figcaption, ul, ol, li, strong, b, em, i, h1, h2, h3, h4, h5, h6, td, th, label, img, svg, [data-fdic-sign], .fdic-sign, .fdic-digital-sign';
const NON_DEPOSIT_CANDIDATE_SEL = 'header, footer, nav, main, article, div, section, aside, p, span, small, figure, figcaption, ul, ol, li, strong, b, em, i, h1, h2, h3, h4, h5, h6, td, th, label, [data-non-deposit]';

function normText(s, maxLen = 14000) {
  return String(s || '').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

function parseStyleDecl(rawStyle) {
  const out = {};
  for (const part of String(rawStyle || '').split(';')) {
    const idx = part.indexOf(':');
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim().toLowerCase();
    const v = part.slice(idx + 1).replace(/!important/gi, '').trim().toLowerCase();
    if (k && v) out[k] = v;
  }
  return out;
}

function stripAtRuleBlocks(css) {
  let out = '';
  let i = 0;
  const n = css.length;
  while (i < n) {
    if (css[i] === '@') {
      let j = i;
      while (j < n && css[j] !== '{' && css[j] !== ';') j += 1;
      if (j >= n) break;
      if (css[j] === ';') { i = j + 1; continue; }
      let depth = 1;
      j += 1;
      while (j < n && depth > 0) {
        if (css[j] === '{') depth += 1;
        else if (css[j] === '}') depth -= 1;
        j += 1;
      }
      i = j;
    } else {
      out += css[i];
      i += 1;
    }
  }
  return out;
}

function parseEmbeddedStyleRules(doc) {
  const rules = [];
  if (!doc || !doc.querySelectorAll) return rules;
  for (const styleEl of Array.from(doc.querySelectorAll('style'))) {
    const media = String(styleEl.getAttribute('media') || '').trim().toLowerCase();
    if (media && media !== 'all' && media !== 'screen') continue;
    const raw = String(styleEl.textContent || '').replace(/\/\*[\s\S]*?\*\//g, '');
    const top = stripAtRuleBlocks(raw);
    const blockRe = /([^{}]+)\{([^{}]+)\}/g;
    let m;
    while ((m = blockRe.exec(top)) !== null) {
      const decls = parseStyleDecl(m[2]);
      if (!Object.keys(decls).length) continue;
      for (const rawSel of m[1].split(',')) {
        const sel = rawSel.trim();
        if (!sel || sel.includes(':')) continue;
        rules.push({ selector: sel, decls });
      }
    }
  }
  return rules;
}

function effectiveStyle(el, styleRules) {
  let out = {};
  for (const r of styleRules) {
    try {
      if (el.matches && el.matches(r.selector)) out = { ...out, ...r.decls };
    } catch { /* ignore */ }
  }
  return { ...out, ...parseStyleDecl(el.getAttribute('style') || '') };
}

function parseCssColor(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  if (s === 'transparent') return [0, 0, 0, 0];
  if (s === 'white') return [255, 255, 255, 1];
  if (s === 'black') return [0, 0, 0, 1];
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/.exec(s);
  if (hex) {
    const h = hex[1].length === 3 ? hex[1].split('').map((c) => c + c).join('') : hex[1];
    return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16), 1];
  }
  const rgba = /^rgba?\(\s*(\d+(?:\.\d+)?)\s*[,\s]\s*(\d+(?:\.\d+)?)\s*[,\s]\s*(\d+(?:\.\d+)?)(?:\s*[,/]\s*(\d+(?:\.\d+)?)(%)?)?\s*\)$/.exec(s);
  if (rgba) {
    let a = rgba[4] !== undefined ? parseFloat(rgba[4]) : 1;
    if (rgba[5] === '%') a /= 100;
    return [parseFloat(rgba[1]), parseFloat(rgba[2]), parseFloat(rgba[3]), Number.isFinite(a) ? a : 1];
  }
  return null;
}

function rgbToHex(rgb) {
  if (!rgb) return '';
  return '#' + [rgb[0], rgb[1], rgb[2]].map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('').toUpperCase();
}

function computeContrast(fg, bg) {
  if (!fg || !bg) return null;
  const effFg = fg[3] < 0.99
    ? [fg[0] * fg[3] + bg[0] * (1 - fg[3]), fg[1] * fg[3] + bg[1] * (1 - fg[3]), fg[2] * fg[3] + bg[2] * (1 - fg[3]), 1]
    : fg;
  const lum = ([r, g, b]) => {
    const lin = [r, g, b].map((v) => {
      const c = Math.max(0, Math.min(255, v)) / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
  };
  const l1 = lum(effFg);
  const l2 = lum(bg);
  return Math.round(((Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05)) * 100) / 100;
}

function parseFontPx(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  if (s === '0') return 0;
  const px = /^(\d+(?:\.\d+)?)\s*px$/.exec(s);
  if (px) return Math.round(parseFloat(px[1]) * 100) / 100;
  const pt = /^(\d+(?:\.\d+)?)\s*pt$/.exec(s);
  if (pt) return Math.round(parseFloat(pt[1]) * 1.333 * 100) / 100;
  const em = /^(\d+(?:\.\d+)?)\s*(?:r?em)$/.exec(s);
  if (em) return Math.round(parseFloat(em[1]) * 16 * 100) / 100;
  return null;
}

function getZone(el) {
  if (!el || !el.closest) return 'main';
  if (el.closest('footer, [role="contentinfo"]')) return 'footer';
  if (el.closest('header, [role="banner"]')) return 'header';
  if (el.closest('nav, [role="navigation"]')) return 'nav';
  return 'main';
}

function getDirectHiddenReason(el, styleRules) {
  if (!el || el.nodeType !== 1) return '';
  if (el.hasAttribute('hidden')) return 'hidden-attr';
  if (String(el.getAttribute('aria-hidden') || '').toLowerCase() === 'true') return 'aria-hidden';
  const st = effectiveStyle(el, styleRules);
  if (st.display === 'none') return 'display:none';
  if (st.visibility === 'hidden' || st.visibility === 'collapse') return 'visibility:hidden';
  if (st.opacity !== undefined) {
    const op = parseFloat(st.opacity);
    if (Number.isFinite(op) && op <= 0.05) return 'opacity:0';
  }
  if (/\b(?:hidden|sr-only|visually-hidden)\b/i.test(String(el.className || ''))) return 'hidden-class';
  return '';
}

function getAncestorVisibility(el, styleRules) {
  let hiddenReason = '';
  let inCollapsedDetails = false;
  let cur = el;
  let prev = null;
  while (cur && cur.nodeType === 1) {
    const tag = cur.tagName ? cur.tagName.toLowerCase() : '';
    if (tag === 'html') break;
    if (tag === 'details' && !cur.hasAttribute('open')) {
      const prevIsOwnSummary = Boolean(prev && prev.tagName && prev.tagName.toLowerCase() === 'summary' && prev.parentElement === cur);
      if (!prevIsOwnSummary) inCollapsedDetails = true;
    }
    if (!hiddenReason) {
      const direct = getDirectHiddenReason(cur, styleRules);
      if (direct) hiddenReason = cur === el ? direct : `ancestor-${direct}`;
    }
    if (tag === 'body') break;
    prev = cur;
    cur = cur.parentElement;
  }
  return { hiddenReason, inCollapsedDetails, visible: !hiddenReason && !inCollapsedDetails };
}

function readElementMetrics(el, styleRules) {
  const anc = getAncestorVisibility(el, styleRules);
  let hiddenReason = anc.hiddenReason;
  const inCollapsedDetails = anc.inCollapsedDetails;
  let fontSizePx = null;
  let fontWeight = 400;
  let fg = null;
  let bg = null;
  let cur = el;
  while (cur && cur.nodeType === 1) {
    const st = effectiveStyle(cur, styleRules);
    if (fontSizePx === null && st['font-size'] !== undefined) {
      fontSizePx = parseFontPx(st['font-size']);
    }
    if (fontWeight === 400 && st['font-weight'] !== undefined) {
      if (st['font-weight'] === 'bold' || st['font-weight'] === 'bolder') fontWeight = 700;
      else {
        const fw = parseInt(st['font-weight'], 10);
        if (Number.isFinite(fw) && fw > 0) fontWeight = fw;
      }
    }
    if (!fg && st.color !== undefined) fg = parseCssColor(st.color);
    if (!bg) {
      const rawBg = st['background-color'] || st.background;
      if (rawBg) {
        const parsedBg = parseCssColor(rawBg);
        if (parsedBg && parsedBg[3] > 0.1) bg = parsedBg;
      }
    }
    cur = cur.parentElement;
  }
  if (!hiddenReason && fontSizePx !== null && fontSizePx <= 0) hiddenReason = 'zero-font-size';
  if (!hiddenReason && fg && fg[3] <= 0.05) hiddenReason = 'transparent-text';
  const effBg = bg || [255, 255, 255, 1];
  const fgHex = fg ? rgbToHex(fg) : '';
  const bgHex = fg ? rgbToHex(effBg) : '';
  const contrastRatio = fg ? computeContrast(fg, effBg) : null;
  const visible = !hiddenReason && !inCollapsedDetails;
  return { visible, hiddenReason, inCollapsedDetails, fontSizePx, fontWeight, fgHex, bgHex, contrastRatio, rectTopPx: null };
}

function stripHiddenInClone(root, styleRules) {
  root.querySelectorAll('details:not([open])').forEach((det) => {
    Array.from(det.children).forEach((ch) => {
      if (!ch.tagName || ch.tagName.toLowerCase() !== 'summary') ch.remove();
    });
  });
  for (const el of Array.from(root.querySelectorAll('*'))) {
    if (getDirectHiddenReason(el, styleRules)) el.remove();
  }
}

function extractJoinedText(doc, root, maxLen = 14000) {
  const parts = [];
  const tw = doc.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  let node;
  while ((node = tw.nextNode())) {
    const t = String(node.nodeValue || '').trim();
    if (t) parts.push(t);
  }
  return normText(parts.join(' '), maxLen);
}

function extractVisibleBodyAndHeaderFooter(doc, styleRules) {
  if (!doc || !doc.body) return { visibleBodyText: '', headerFooterText: '' };
  const hfChunks = [];
  for (const el of Array.from(doc.querySelectorAll('header, footer, [role="banner"], [role="contentinfo"]'))) {
    if (!getAncestorVisibility(el, styleRules).visible) continue;
    const clone = el.cloneNode(true);
    clone.querySelectorAll('script, style, noscript, template, nav, [role="navigation"]').forEach((n) => n.remove());
    stripHiddenInClone(clone, styleRules);
    const t = extractJoinedText(doc, clone, 3000);
    if (t) hfChunks.push(t);
  }
  const bodyClone = doc.body.cloneNode(true);
  bodyClone.querySelectorAll(NAV_NOISE_SEL).forEach((n) => n.remove());
  stripHiddenInClone(bodyClone, styleRules);
  return {
    visibleBodyText: redactSensitiveSnippets(extractJoinedText(doc, bodyClone, 14000)),
    headerFooterText: redactSensitiveSnippets(normText(hfChunks.join(' '), 5000)),
  };
}

function extractDigitalSignSignals(doc, styleRules) {
  const signals = [];
  const matchedEls = [];
  const seen = new Set();
  for (const el of Array.from(doc.querySelectorAll(SIGN_CANDIDATE_SEL))) {
    if (el.closest('script, style, noscript, template')) continue;
    const tag = el.tagName.toLowerCase();
    const rawLabel = tag === 'img'
      ? String(el.getAttribute('alt') || el.getAttribute('title') || '')
      : tag === 'svg'
        ? String(el.getAttribute('aria-label') || el.textContent || '')
        : normText(el.textContent || '', 320);
    if (!rawLabel || !ANY_FDIC_SIGN_RE.test(rawLabel)) continue;
    if (tag !== 'img' && tag !== 'svg') {
      const hasTighterChild = Array.from(el.children || []).some((ch) => {
        const ct = normText(ch.textContent || ch.getAttribute?.('alt') || ch.getAttribute?.('aria-label') || '', 320);
        return ct && ANY_FDIC_SIGN_RE.test(ct) && ct.length <= rawLabel.length;
      });
      if (hasTighterChild || rawLabel.length > 260) continue;
    }
    const clean = redactSensitiveSnippets(normText(rawLabel, 240));
    const isExplicit = tag === 'img' || tag === 'svg' || el.hasAttribute('data-fdic-sign') || /\bfdic-(?:digital-)?sign\b/i.test(String(el.className || ''));
    const hasOfficialWording = OFFICIAL_WORDING_RE.test(clean);
    const isLegacyMemberFdicOnly = !hasOfficialWording && LEGACY_MEMBER_FDIC_RE.test(clean);
    if (isLegacyMemberFdicOnly && !isExplicit && hasValidNamedPartnerBank(clean)) continue;
    const metrics = readElementMetrics(el, styleRules);
    const zone = getZone(el);
    const key = `${zone}|${metrics.visible}|${clean.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    signals.push({
      text: clean, zone, visible: metrics.visible,
      hiddenReason: metrics.hiddenReason || (metrics.inCollapsedDetails ? 'collapsed-details' : ''),
      fontSizePx: metrics.fontSizePx, fontWeight: metrics.fontWeight,
      fgHex: metrics.fgHex, bgHex: metrics.bgHex, contrastRatio: metrics.contrastRatio,
      hasOfficialWording, isLegacyMemberFdicOnly, rectTopPx: null,
    });
    if (hasOfficialWording || isExplicit) matchedEls.push({ el, visible: metrics.visible, zone });
    if (signals.length >= 20) break;
  }
  return { signals, matchedEls };
}

function isNearSign(el, elZone, signEls) {
  for (const s of signEls) {
    if (!s.visible) continue;
    if (el.parentElement && (el.parentElement === s.el.parentElement || el.parentElement.contains(s.el) || s.el.parentElement?.contains(el))) return true;
    if (elZone === s.zone && elZone === 'main') return true;
  }
  return false;
}

function extractNonDepositSignals(doc, styleRules, signEls) {
  const out = [];
  const seen = new Set();
  const pushSig = (sig) => {
    const key = `${sig.zone}|${sig.visible}|${sig.hasNotDeposit}|${sig.hasNotFdicInsured}|${sig.hasMayLoseValue}|${sig.snippet.toLowerCase()}`;
    if (seen.has(key) || out.length >= 24) return;
    seen.add(key);
    out.push(sig);
  };
  for (const listEl of Array.from(doc.querySelectorAll('ul, ol'))) {
    if (listEl.closest('script, style, noscript, template')) continue;
    const matched = [];
    for (const li of Array.from(listEl.querySelectorAll(':scope > li'))) {
      const rawLi = normText(li.textContent || '', 300);
      if (!rawLi || rawLi.length > 260) continue;
      const hasND = NOT_DEPOSIT_RE.test(rawLi), hasNFI = NOT_FDIC_INSURED_RE.test(rawLi), hasMLV = MAY_LOSE_VALUE_RE.test(rawLi);
      if (!hasND && !hasNFI && !hasMLV) continue;
      const m = readElementMetrics(li, styleRules);
      const zone = getZone(li);
      const sig = {
        zone, visible: m.visible, hiddenReason: m.hiddenReason || (m.inCollapsedDetails ? 'collapsed-details' : ''),
        hasNotDeposit: hasND, hasNotFdicInsured: hasNFI, hasMayLoseValue: hasMLV,
        nearDigitalSign: isNearSign(li, zone, signEls), fontSizePx: m.fontSizePx, contrastRatio: m.contrastRatio,
        snippet: redactSensitiveSnippets(rawLi.slice(0, 220)),
      };
      matched.push(sig);
      pushSig(sig);
    }
    const vis = matched.filter((it) => it.visible);
    if (vis.length >= 2) {
      const lm = readElementMetrics(listEl, styleRules);
      const cs = vis.map((it) => it.contrastRatio).filter((c) => typeof c === 'number' && Number.isFinite(c));
      const fs = vis.map((it) => it.fontSizePx).filter((f) => typeof f === 'number' && Number.isFinite(f));
      pushSig({
        zone: getZone(listEl), visible: lm.visible, hiddenReason: lm.hiddenReason || (lm.inCollapsedDetails ? 'collapsed-details' : ''),
        hasNotDeposit: vis.some((it) => it.hasNotDeposit), hasNotFdicInsured: vis.some((it) => it.hasNotFdicInsured),
        hasMayLoseValue: vis.some((it) => it.hasMayLoseValue),
        nearDigitalSign: vis.some((it) => it.nearDigitalSign) || isNearSign(listEl, getZone(listEl), signEls),
        fontSizePx: fs.length ? Math.min(...fs) : lm.fontSizePx, contrastRatio: cs.length ? Math.min(...cs) : lm.contrastRatio,
        snippet: redactSensitiveSnippets(vis.map((it) => it.snippet).join(' | ').slice(0, 220)),
      });
    }
  }
  for (const el of Array.from(doc.querySelectorAll(NON_DEPOSIT_CANDIDATE_SEL))) {
    if (el.closest('script, style, noscript, template')) continue;
    const tag = el.tagName.toLowerCase();
    if (tag === 'ul' || tag === 'ol') continue;
    const raw = normText(el.textContent || '', 420);
    if (!raw || raw.length > 380) continue;
    const hasND = NOT_DEPOSIT_RE.test(raw), hasNFI = NOT_FDIC_INSURED_RE.test(raw), hasMLV = MAY_LOSE_VALUE_RE.test(raw);
    if (!hasND && !hasNFI && !hasMLV) continue;
    const hasTighter = Array.from(el.children || []).some((ch) => {
      const ct = normText(ch.textContent || '', 420);
      return ct && ct.length <= raw.length && (NOT_DEPOSIT_RE.test(ct) || NOT_FDIC_INSURED_RE.test(ct) || MAY_LOSE_VALUE_RE.test(ct));
    });
    if (hasTighter) continue;
    const m = readElementMetrics(el, styleRules);
    const zone = getZone(el);
    pushSig({
      zone, visible: m.visible, hiddenReason: m.hiddenReason || (m.inCollapsedDetails ? 'collapsed-details' : ''),
      hasNotDeposit: hasND, hasNotFdicInsured: hasNFI, hasMayLoseValue: hasMLV,
      nearDigitalSign: isNearSign(el, zone, signEls), fontSizePx: m.fontSizePx, contrastRatio: m.contrastRatio,
      snippet: redactSensitiveSnippets(raw.slice(0, 220)),
    });
    if (out.length >= 24) break;
  }
  return out;
}

export function parsePastedHtmlOffline(htmlStr, rawUrl = 'https://bank-channel.example.com/') {
  const safeUrl = /^https?:\/\//i.test(String(rawUrl || '').trim())
    ? redactUrlSensitiveQuery(String(rawUrl).trim())
    : 'https://bank-channel.example.com/';
  const doc = new DOMParser().parseFromString(String(htmlStr || ''), 'text/html');
  const styleRules = parseEmbeddedStyleRules(doc);
  const { visibleBodyText, headerFooterText } = extractVisibleBodyAndHeaderFooter(doc, styleRules);
  const { signals: digitalSignSignals, matchedEls } = extractDigitalSignSignals(doc, styleRules);
  const nonDepositSignals = extractNonDepositSignals(doc, styleRules, matchedEls);
  const forms = [];
  for (const form of Array.from(doc.querySelectorAll('form')).slice(0, 16)) {
    const m = readElementMetrics(form, styleRules);
    const rawAct = String(form.getAttribute('action') || '').trim();
    const txt = normText(form.textContent || '', 600);
    const isAccountOpeningOrLogin = Boolean(form.querySelector('input[type="password"]'))
      || /\b(?:sign\s*in|log\s*in|open\s+(?:an?\s+)?(?:checking|savings|deposit)|account\s+opening|apply\s+now|routing\s+number)\b/i.test(`${rawAct} ${txt}`);
    const nearText = normText((form.parentElement?.textContent || '') + ' ' + txt, 1200);
    forms.push({
      action: redactUrlSensitiveQuery(rawAct), visible: m.visible, isAccountOpeningOrLogin,
      hasDisclosuresNearby: OFFICIAL_WORDING_RE.test(nearText) || (NOT_DEPOSIT_RE.test(nearText) && NOT_FDIC_INSURED_RE.test(nearText)),
    });
  }
  const thirdPartyLinks = [];
  let baseOrigin = '';
  try { baseOrigin = new URL(safeUrl).origin; } catch { /* ignore */ }
  for (const a of Array.from(doc.querySelectorAll('a'))) {
    const rawHref = String(a.getAttribute('href') || '').trim();
    const text = redactSensitiveSnippets(normText(a.textContent || a.getAttribute('aria-label') || '', 120));
    const isPlaceholderHref = PLACEHOLDER_HREF_RE.test(rawHref);
    let resolved = rawHref, isExternal = false;
    if (!isPlaceholderHref && !MAILTO_TEL_RE.test(rawHref)) {
      try { const u = new URL(rawHref, safeUrl); resolved = u.href; isExternal = Boolean(baseOrigin && u.origin !== baseOrigin); } catch { /* keep */ }
    }
    const ctx = `${text} ${rawHref} ${normText(a.closest('section, div, p, li')?.textContent || '', 260)}`;
    const isNonDepositPartner = (isExternal || /partner|brokerage|invest|crypto|wealth|annuit/i.test(rawHref)) && NON_DEPOSIT_PRODUCT_RE.test(ctx);
    if (!isNonDepositPartner && !isExternal) continue;
    const m = readElementMetrics(a, styleRules);
    thirdPartyLinks.push({
      href: isPlaceholderHref ? rawHref : redactUrlSensitiveQuery(resolved), rawHref: redactUrlSensitiveQuery(rawHref),
      isPlaceholderHref, text, visible: m.visible, isNonDepositPartner,
      hasTransitionNoticeHint: TRANSITION_NOTICE_RE.test(`${ctx} ${String(a.getAttribute('data-transition-notice') || '')} ${String(a.getAttribute('title') || '')}`),
    });
    if (thirdPartyLinks.length >= 20) break;
  }
  const hiddenSignals = [];
  for (const s of digitalSignSignals) {
    const isLarge = (s.fontSizePx || 14) >= 18 || ((s.fontSizePx || 14) >= 14 && (s.fontWeight || 400) >= 700);
    if (!s.visible) hiddenSignals.push({ kind: s.hiddenReason.includes('collapsed') ? 'collapsed' : 'hidden', zone: s.zone, snippet: s.text, contrastRatio: s.contrastRatio });
    else if ((s.contrastRatio !== null && s.contrastRatio < (isLarge ? 3.0 : 4.5)) || (s.fontSizePx !== null && s.fontSizePx < 11)) {
      hiddenSignals.push({ kind: 'low_contrast', zone: s.zone, snippet: s.text, contrastRatio: s.contrastRatio });
    }
  }
  for (const n of nonDepositSignals) {
    if (!n.visible) hiddenSignals.push({ kind: n.hiddenReason.includes('collapsed') ? 'collapsed' : 'hidden', zone: n.zone, snippet: n.snippet, contrastRatio: n.contrastRatio, fontSizePx: n.fontSizePx ?? null });
    else if ((n.contrastRatio !== null && n.contrastRatio < 4.5) || (n.fontSizePx !== null && n.fontSizePx < 11)) {
      hiddenSignals.push({ kind: 'low_contrast', zone: n.zone, snippet: n.snippet, contrastRatio: n.contrastRatio, fontSizePx: n.fontSizePx ?? null });
    }
  }
  const scripts = Array.from(doc.querySelectorAll('script[src]')).map((el) => redactUrlSensitiveQuery(String(el.getAttribute('src') || '').trim())).filter(Boolean).slice(0, 120);
  const title = redactSensitiveSnippets(normText(doc.title || safeUrl, 160)) || 'Pasted Local HTML Page';
  const pageRole = coreInferPageRole({ url: safeUrl, title, visibleBodyText, headerFooterText, forms });
  const combined = `${visibleBodyText} ${headerFooterText}`.trim();
  const visibleSnippets = combined.split(/(?<=[.!?;])\s+|\n+/).map((s) => s.trim()).filter((s) => /(?:fdic|not\s+a\s+bank|partner\s+bank|pass[- ]through|crypto|brokerage|securities|annuit|mutual\s+fund|investment)/i.test(s)).slice(0, 12).map((s) => redactSensitiveSnippets(s.slice(0, 240)));
  return {
    url: safeUrl, title, scannedAt: new Date().toISOString(), pageRole, visibleBodyText, headerFooterText,
    digitalSignSignals, nonDepositSignals, thirdPartyLinks, forms, hiddenSignals: hiddenSignals.slice(0, 20), scripts,
    fintechSignals: {
      mentionsFdic: /\bfdic\b/i.test(combined),
      mentionsNonDepositProduct: pageRole !== 'general' && NON_DEPOSIT_PRODUCT_RE.test(visibleBodyText),
      claimsPassThrough: FINTECH_PASSTHROUGH_RE.test(combined),
      disclosesNotABank: NOT_A_BANK_RE.test(combined),
      namesPartnerBank: hasValidNamedPartnerBank(combined),
      disclosesBankFailureOnly: BANK_FAILURE_ONLY_RE.test(combined),
      mentionsConditions: CONDITIONS_RE.test(combined),
      hasUninsuredImplication: findUninsuredFdicMisrepresentation(combined).length > 0,
      visibleSnippets,
    },
    fetchFailed: false, fetchStatus: 200,
  };
}
