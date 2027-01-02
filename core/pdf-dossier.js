/**
 * Pure-local vector A4 White-Label PDF Dossier generator for FDICSignDossier Local v1.0.2
 * (US FDIC 12 CFR Part 328 -- 12 CFR \u00a7\u00a7 328.4 / 328.5 / 328.102, Final Rule 91 FR 3801).
 * Zero DOM dependencies, zero network calls, 100% ASCII source.
 *
 * Guarantees:
 * - Exact font.widthOfTextAtSize wrapping -> maxRightX1 <= 545.5pt (0.00pt overflow), minFont >= 7.6pt, 0 overlaps.
 * - keepWithNext pre-measurement -> 0 orphan table headers & 0 orphan section headings.
 * - Defense-in-depth isStrictSafeContactEmail on Contact: row + real SHA-256 footer.
 * - Mandatory #1215 Copyright Notice on every page footer + non-CCO / non-FDIC / non-legal disclaimer.
 */
import { FREE_FINDING_CAP, FREE_PAGE_CAP } from './license-guard.js';
import {
  AUDIT_PROFILES,
  COPYRIGHT_NOTICE,
  PRODUCT_NAME,
  PRODUCT_VERSION,
  REGULATORY_REFERENCE_PROFILES,
  SCOPE_DISCLAIMER,
  getRuleById,
  normalizeAuditProfile,
} from './fdic-rule-db.js';
import {
  DEFAULT_BRAND_CONFIG,
  buildFdicDossier,
  computeDossierSha256,
  isStrictSafeContactEmail,
  sliceDossierForTier,
  validateBrandConfig,
} from './fdic-dossier-model.js';
import {
  PDF_LAYOUT,
  SEVERITY_RGB,
  createLayoutContext,
  decodeBase64ToBytes,
  hexToRgbTuple,
  sanitizeWinAnsi,
  wrapTextByWidth,
} from './pdf-layout-util.js';

export { PDF_LAYOUT, sanitizeWinAnsi, wrapTextByWidth };

export function buildContactMetaRow(contactEmail) {
  const safeEmail = isStrictSafeContactEmail(contactEmail);
  return {
    text: `Contact: ${contactEmail || 'n/a'}`,
    redact: !safeEmail,
  };
}

function normalizePdfCallArgs(dossierOrOpts, maybeOptions) {
  if (maybeOptions !== undefined) {
    return {
      dossier: dossierOrOpts,
      brand: maybeOptions?.brand,
      capabilities: maybeOptions?.capabilities,
      PDFLib: maybeOptions?.PDFLib,
      auditProfile: maybeOptions?.auditProfile,
    };
  }
  if (dossierOrOpts && typeof dossierOrOpts === 'object' && ('dossier' in dossierOrOpts || 'PDFLib' in dossierOrOpts)) {
    return dossierOrOpts;
  }
  return { dossier: dossierOrOpts };
}

export async function generateFdicDossierPdf(dossierOrOpts, maybeOptions) {
  const { dossier, brand, capabilities, PDFLib, auditProfile: explicitProfile } = normalizePdfCallArgs(
    dossierOrOpts,
    maybeOptions
  );
  if (!PDFLib || !PDFLib.PDFDocument) {
    throw new Error('PDFLib instance is required to generate A4 PDF bytes.');
  }

  const caps = {
    tier: 'free',
    watermarkPdf: true,
    maxPdfPages: FREE_PAGE_CAP,
    maxPdfFindings: FREE_FINDING_CAP,
    allowUnlimitedBatch: false,
    allowFullRegister: false,
    allowWhiteLabel: false,
    ...(capabilities || {}),
  };

  const brandCheck = validateBrandConfig(brand || dossier?.brand || DEFAULT_BRAND_CONFIG);
  if (!brandCheck.ok) {
    throw new Error(brandCheck.errors.join(' | '));
  }

  const auditProfile = normalizeAuditProfile(
    explicitProfile || brandCheck.normalized.auditProfile || dossier?.auditProfile || 'both'
  );

  // #2064 P1-4: Separate Agency White-Label ($49), Solo ($29), and Free Preview tiers cleanly.
  const activeBrand = caps.allowWhiteLabel
    ? { ...brandCheck.normalized, auditProfile }
    : caps.tier === 'solo'
      ? {
          ...DEFAULT_BRAND_CONFIG,
          clientName: brandCheck.normalized.clientName || DEFAULT_BRAND_CONFIG.clientName,
          auditorName: brandCheck.normalized.auditorName || DEFAULT_BRAND_CONFIG.auditorName,
          contactEmail: brandCheck.normalized.contactEmail || DEFAULT_BRAND_CONFIG.contactEmail,
          projectTitle: 'FDICSignDossier Local -- US 12 CFR Part 328 (91 FR 3801) Compliance Dossier',
          agencyName: 'FDICSignDossier Local (Solo Edition)',
          logoDataUrl: '',
          auditProfile,
        }
      : {
          ...DEFAULT_BRAND_CONFIG,
          clientName: brandCheck.normalized.clientName || DEFAULT_BRAND_CONFIG.clientName,
          auditorName: brandCheck.normalized.auditorName || DEFAULT_BRAND_CONFIG.auditorName,
          contactEmail: DEFAULT_BRAND_CONFIG.contactEmail,
          projectTitle: 'FDICSignDossier Local -- US 12 CFR Part 328 (91 FR 3801) Preview',
          agencyName: 'FDICSignDossier Local (Free Preview)',
          logoDataUrl: '',
          auditProfile,
        };

  const fullBuilt = buildFdicDossier(dossier, activeBrand, {
    auditProfile,
    generatedAt: dossier?.generatedAt || new Date().toISOString(),
  });
  const { includedPages, includedFindings } = sliceDossierForTier(fullBuilt, caps);

  const effectiveDossier = {
    ...fullBuilt,
    auditProfile,
    pages: includedPages,
    findings: includedFindings,
    pdfProfile: {
      tier: String(caps.tier || 'free'),
      auditProfile,
      watermarkPdf: Boolean(caps.watermarkPdf),
      allowUnlimitedBatch: Boolean(caps.allowUnlimitedBatch),
      allowFullRegister: Boolean(caps.allowFullRegister),
      allowWhiteLabel: Boolean(caps.allowWhiteLabel),
      pagesIncluded: includedPages.length,
      totalPagesRecorded: fullBuilt.pages.length,
      findingsIncluded: includedFindings.length,
      totalFindingsDetected: fullBuilt.findings.length,
    },
  };
  const effectiveSha256 = await computeDossierSha256(effectiveDossier);

  const { PDFDocument, StandardFonts, rgb, degrees } = PDFLib;
  const { A4_WIDTH, A4_HEIGHT, MARGIN_X, CONTENT_WIDTH } = PDF_LAYOUT;
  const pdfDoc = await PDFDocument.create();
  pdfDoc.setTitle(sanitizeWinAnsi(activeBrand.projectTitle));
  pdfDoc.setAuthor(sanitizeWinAnsi(activeBrand.agencyName));
  pdfDoc.setSubject('US FDIC 12 CFR Part 328 (91 FR 3801) Digital Signage Technical Pre-Check');
  pdfDoc.setCreator(`${PRODUCT_NAME} v${PRODUCT_VERSION}`);

  const fonts = {
    regular: await pdfDoc.embedFont(StandardFonts.Helvetica),
    bold: await pdfDoc.embedFont(StandardFonts.HelveticaBold),
    mono: await pdfDoc.embedFont(StandardFonts.Courier),
  };

  const [pr, pg, pb] = hexToRgbTuple(activeBrand.primaryColor, [0.0, 0.2, 0.34]);
  const [ar, ag, ab] = hexToRgbTuple(activeBrand.accentColor, [0.05, 0.58, 0.53]);
  const colors = {
    primary: rgb(pr, pg, pb),
    accent: rgb(ar, ag, ab),
    tableHeaderBg: rgb(pr, pg, pb),
    ink: rgb(0.11, 0.14, 0.2),
    muted: rgb(0.36, 0.41, 0.49),
    border: rgb(0.84, 0.87, 0.91),
    zebraBg: rgb(0.97, 0.98, 0.99),
    softBox: rgb(0.95, 0.97, 0.99),
    noticeBg: rgb(0.99, 0.97, 0.92),
    noticeBorder: rgb(0.85, 0.65, 0.2),
    white: rgb(1, 1, 1),
    helpers: { rgb },
  };

  const ctx = createLayoutContext(pdfDoc, fonts, colors, activeBrand.projectTitle, activeBrand.agencyName);

  // --- Cover Banner ---
  let titleStartX = MARGIN_X;
  let embeddedLogo = null;
  let logoDrawW = 0;
  let logoDrawH = 0;
  if (caps.allowWhiteLabel && activeBrand.logoDataUrl) {
    const m = /^data:(image\/(?:png|jpeg));base64,([A-Za-z0-9+/=\r\n]+)$/.exec(activeBrand.logoDataUrl);
    if (m) {
      const imgBytes = decodeBase64ToBytes(m[2]);
      embeddedLogo = m[1] === 'image/png' ? await pdfDoc.embedPng(imgBytes) : await pdfDoc.embedJpg(imgBytes);
      const scale = Math.min(52 / embeddedLogo.width, 52 / embeddedLogo.height, 1);
      logoDrawW = embeddedLogo.width * scale;
      logoDrawH = embeddedLogo.height * scale;
      titleStartX = MARGIN_X + logoDrawW + 14;
    }
  }

  const titleMaxW = Math.min(A4_WIDTH - MARGIN_X - titleStartX - 4, 544.5 - titleStartX);
  const titleLines = wrapTextByWidth(activeBrand.projectTitle, fonts.bold, 16.2, titleMaxW);
  const titleLineH = 20.8;
  const bannerH = Math.max(92, 46 + titleLines.length * titleLineH);
  ctx.page.drawRectangle({ x: 0, y: A4_HEIGHT - bannerH, width: A4_WIDTH, height: bannerH, color: colors.primary });

  if (embeddedLogo) {
    ctx.page.drawImage(embeddedLogo, {
      x: MARGIN_X,
      y: A4_HEIGHT - bannerH / 2 - logoDrawH / 2,
      width: logoDrawW,
      height: logoDrawH,
    });
  }

  let titleY = A4_HEIGHT - 32;
  for (const line of titleLines) {
    ctx.page.drawText(line, { x: titleStartX, y: titleY, size: 16.2, font: fonts.bold, color: colors.white });
    titleY -= titleLineH;
  }
  const bannerSub = 'US FDIC 12 CFR Part 328 (91 FR 3801; Mandatory 2027-04-01) | Local DOM Pre-Check';
  const subLines = wrapTextByWidth(`${activeBrand.agencyName}  |  ${bannerSub}`, fonts.regular, 8.2, titleMaxW);
  ctx.page.drawText(subLines[0], {
    x: titleStartX,
    y: A4_HEIGHT - bannerH + 12,
    size: 8.2,
    font: fonts.regular,
    color: rgb(0.9, 0.95, 1),
  });
  ctx.y = A4_HEIGHT - bannerH - 14;

  // --- Metadata & Scope Box ---
  const profileLabel = AUDIT_PROFILES[auditProfile]?.shortLabel || auditProfile;
  const modeLabel = caps.allowWhiteLabel
    ? 'Bank & Fintech Agency White-Label Full Batch ($49)'
    : caps.tier === 'solo'
      ? 'Solo Full Batch Clean PDF ($29)'
      : `Free Preview (First ${FREE_PAGE_CAP} Pages / Top-${FREE_FINDING_CAP} Findings Watermarked)`;
  const rawMetaRows = [
    { text: `Prepared By: ${activeBrand.agencyName}   |   Auditor: ${activeBrand.auditorName}`, redact: true },
    { text: `Client: ${activeBrand.clientName}`, redact: true },
    buildContactMetaRow(activeBrand.contactEmail),
    { text: `Batch: ${fullBuilt.batchName}   |   Audit Profile: ${profileLabel}`, redact: true },
    {
      text: `Rule DB: ${fullBuilt.dictionaryUpdatedAt} (${fullBuilt.ruleDbMeta.ruleCount} rules / ${fullBuilt.ruleDbMeta.signatureCount} sigs)   |   Primary URL: ${fullBuilt.targetUrl || 'n/a'}`,
      redact: true,
    },
    { text: `Report Mode: ${modeLabel}   |   Generated: ${fullBuilt.generatedAt}`, redact: true },
  ];
  if (caps.allowWhiteLabel && activeBrand.reportNotes) {
    rawMetaRows.push({ text: `Audit Notes: ${activeBrand.reportNotes}`, redact: true });
  }
  const wrappedMetaLines = [];
  for (const row of rawMetaRows) {
    wrappedMetaLines.push(...wrapTextByWidth(row.text, fonts.regular, 8.2, CONTENT_WIDTH - 24, { redact: row.redact }));
  }
  const metaBoxH = wrappedMetaLines.length * 11.6 + 14;
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - metaBoxH,
    width: CONTENT_WIDTH,
    height: metaBoxH,
    color: colors.softBox,
    borderColor: colors.border,
    borderWidth: 0.8,
  });
  let my = ctx.y - 15;
  for (const line of wrappedMetaLines) {
    ctx.page.drawText(line, { x: MARGIN_X + 10, y: my, size: 8.2, font: fonts.regular, color: colors.ink });
    my -= 11.6;
  }
  ctx.y -= metaBoxH + 14;

  // --- Executive KPI Cards ---
  ctx.drawSectionHeading('Executive Summary & 12 CFR Part 328 Readiness Score', 96);
  const s = fullBuilt.summary;
  const scoreCol =
    fullBuilt.score >= 85
      ? rgb(0.06, 0.46, 0.34)
      : fullBuilt.score >= 60
        ? rgb(0.76, 0.25, 0.05)
        : rgb(0.72, 0.11, 0.11);
  const kpis = [
    ['Readiness Score', `${fullBuilt.score}/100 (${fullBuilt.grade})`, scoreCol],
    ['Pages Audited', `${s.auditedPages}/${s.totalPages} (${s.passingPages} Pass)`, colors.primary],
    ['Findings (Crit/High)', `${s.totalFindings} (${s.critical}C / ${s.high}H)`, s.critical > 0 ? rgb(0.72, 0.11, 0.11) : colors.accent],
    [
      'Sign / Non-Dep Gaps',
      `${s.missingDigitalSignPages} Sign / ${s.nonDepositGapPages} NonDep`,
      s.missingDigitalSignPages + s.nonDepositGapPages > 0 ? rgb(0.72, 0.11, 0.11) : colors.accent,
    ],
  ];
  const cardGap = 10;
  const cardW = (CONTENT_WIDTH - cardGap * 3) / 4;
  const cardH = 52;
  ctx.ensureSpace(cardH + 20);
  kpis.forEach(([label, val, col], idx) => {
    const cx = MARGIN_X + idx * (cardW + cardGap);
    ctx.page.drawRectangle({ x: cx, y: ctx.y - cardH, width: cardW, height: cardH, color: colors.white, borderColor: colors.border, borderWidth: 1 });
    ctx.page.drawRectangle({ x: cx, y: ctx.y - 4, width: cardW, height: 4, color: col });
    const valLines = wrapTextByWidth(val, fonts.bold, 10.2, cardW - 12);
    ctx.page.drawText(valLines[0], { x: cx + 6, y: ctx.y - 27, size: 10.2, font: fonts.bold, color: col });
    const lblLines = wrapTextByWidth(label, fonts.regular, 7.8, cardW - 12);
    ctx.page.drawText(lblLines[0], { x: cx + 6, y: ctx.y - 43, size: 7.8, font: fonts.regular, color: colors.muted });
  });
  ctx.y -= cardH + 10;

  const summaryLine = `Signals -- Hidden/Contrast: ${s.hiddenSignPages} | Non-Deposit Gaps: ${s.nonDepositGapPages} | Fintech Gaps: ${s.fintechGapPages} | Fetch Errors: ${s.failedFetches}`;
  const sevLine = `Findings -- Critical: ${s.critical} | High: ${s.high} | Medium: ${s.medium} | Low: ${s.low} (Total: ${s.totalFindings}) | In PDF: ${includedPages.length} Pages / ${includedFindings.length} Findings`;
  for (const rowTxt of [summaryLine, sevLine]) {
    const wrapped = wrapTextByWidth(rowTxt, fonts.bold, 8.1, CONTENT_WIDTH - 6);
    for (const ln of wrapped) {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 10, size: 8.1, font: fonts.bold, color: colors.ink });
      ctx.y -= 12.0;
    }
  }
  ctx.y -= 6;

  // --- Mandatory Scope Boundary & Non-CCO / Non-FDIC Disclaimer Box ---
  const noticeLines = wrapTextByWidth(SCOPE_DISCLAIMER, fonts.bold, 7.8, CONTENT_WIDTH - 24);
  const noticeH = noticeLines.length * 11.0 + 14;
  ctx.ensureSpace(noticeH + 12);
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - noticeH,
    width: CONTENT_WIDTH,
    height: noticeH,
    color: colors.noticeBg,
    borderColor: colors.noticeBorder,
    borderWidth: 0.9,
  });
  noticeLines.forEach((line, idx) => {
    ctx.page.drawText(line, {
      x: MARGIN_X + 10,
      y: ctx.y - 14 - idx * 11.0,
      size: 7.8,
      font: idx === 0 ? fonts.bold : fonts.regular,
      color: colors.ink,
    });
  });
  ctx.y -= noticeH + 14;

  // --- Table 1: Audited Pages Matrix (widths sum = 499.28) ---
  const pageCallout =
    !caps.allowUnlimitedBatch && fullBuilt.pages.length > includedPages.length
      ? `Free Preview shows first ${includedPages.length} of ${fullBuilt.pages.length} audited pages. Unlock Solo ($29) or Agency White-Label ($49) for unlimited batching, clean PDFs, and BOM CSV exports.`
      : '';
  ctx.drawTitledTable({
    title: 'Audited Digital Channel, Signage & Pass-Through Matrix',
    calloutText: pageCallout,
    columns: [
      { label: 'Page & Role', width: 142 },
      { label: 'Official Sign (328.5)', width: 122 },
      { label: 'Non-Dep & Fintech', width: 124 },
      { label: 'Status & Counts', width: 111.28 },
    ],
    rows: includedPages.map((p) => {
      const signCell = p.fetchFailed
        ? 'Fetch Failed'
        : p.hasVisibleOfficialDigitalSign
          ? 'Sign: OFFICIAL OK\nVis: Clear'
          : p.hasLegacyMemberFdicOnly
            ? `Sign: LEGACY ONLY\nVis: ${p.hasHiddenOrLowContrastSign ? 'HIDDEN/LOW' : 'Upgrade'}`
            : p.requiresOfficialSign
              ? `Sign: MISSING\nVis: ${p.hasHiddenOrLowContrastSign ? 'HIDDEN/LOW' : 'Missing'}`
              : `Sign: N/A\nVis: ${p.hasHiddenOrLowContrastSign ? 'HIDDEN/LOW' : 'OK'}`;
      const depCell = p.fetchFailed
        ? 'Skipped'
        : `${p.hasNonDepositContext ? (p.hasCompleteNonDepositTrio ? 'NonDep: TRIO OK' : p.hasVisibleNonDepositSignage ? 'NonDep: INCOMPLETE' : 'NonDep: MISSING') : 'NonDep: N/A'}\n${p.isFintechPassThroughContext ? (p.fintechDisclosureComplete ? 'BaaS: OK' : 'BaaS: DEFECT') : 'BaaS: N/A'}`;
      return [
        `#${p.pageNumber}: ${p.title}\n(${p.pageRole})`,
        signCell,
        depCell,
        `[${String(p.status).toUpperCase()}] ${p.pageScore}/100\n(${p.criticalCount}C/${p.highCount}H/${p.mediumCount}M/${p.lowCount}L)`,
      ];
    }),
    opts: { boldFirstCol: true },
  });

  // --- Table 2: Detected Banking & BaaS Stack ---
  if (fullBuilt.signals.length > 0) {
    ctx.drawTitledTable({
      title: 'Detected Digital Banking, Brokerage & BaaS Stack',
      columns: [
        { label: 'Detected Platform / Provider', width: 180 },
        { label: 'Category', width: 138 },
        { label: 'Signature ID', width: 114 },
        { label: 'Pages', width: 67.28 },
      ],
      rows: fullBuilt.signals.map((sig) => [sig.name, sig.category, sig.id, String(sig.count || 1)]),
      opts: { boldFirstCol: true },
    });
  }

  // --- Prioritized Technical Findings & Remediation Register ---
  const findingsCallout =
    !caps.allowFullRegister && fullBuilt.findings.length > includedFindings.length
      ? `Free Preview shows top ${includedFindings.length} of ${fullBuilt.findings.length} findings. Unlock Solo ($29) or Agency White-Label ($49) for the full register and CSV exports.`
      : '';
  ctx.drawSectionHeading('Prioritized Technical Findings & Remediation Register', 92);
  if (findingsCallout) {
    const cLines = wrapTextByWidth(findingsCallout, fonts.bold, 8.2, CONTENT_WIDTH - 6);
    ctx.ensureSpace(cLines.length * 11.8 + 72);
    cLines.forEach((ln, i) => {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 10 - i * 11.8, size: 8.2, font: fonts.bold, color: rgb(0.65, 0.2, 0.1) });
    });
    ctx.y -= cLines.length * 11.8 + 8;
  }

  if (includedFindings.length === 0) {
    const emptyLines = wrapTextByWidth('No frontend DOM defects were flagged across the audited pages in this dossier.', fonts.regular, 8.4, CONTENT_WIDTH - 6);
    ctx.ensureSpace(emptyLines.length * 11.8 + 12);
    emptyLines.forEach((ln, i) => {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 12 - i * 11.8, size: 8.4, font: fonts.regular, color: colors.ink });
    });
    ctx.y -= emptyLines.length * 11.8 + 10;
  } else {
    for (const f of includedFindings) {
      const rule = getRuleById(f.ruleId || f.code);
      const sevLabel = String(f.severity || 'medium').toUpperCase();
      const [sr, sg, sb] = SEVERITY_RGB[f.severity] || SEVERITY_RGB.medium;
      const cardTextW = CONTENT_WIDTH - 24;
      const headerLines = wrapTextByWidth(`${f.id} [${sevLabel}] ${f.ruleId} ${rule?.title || f.title}`, fonts.bold, 9.8, cardTextW);
      const metaLines = wrapTextByWidth(
        `#${f.pageNumber || 1}: ${f.pageTitle} (${f.pageId})  |  Statutory Ref: ${rule?.statutoryAnchor || f.statutoryAnchor}`,
        fonts.bold,
        7.9,
        cardTextW
      );
      const evLines = wrapTextByWidth(`Observed: ${f.evidence}`, fonts.regular, 8.0, cardTextW);
      const remLines = wrapTextByWidth(`Action: ${rule?.remediation || f.remediation}`, fonts.regular, 8.0, cardTextW);

      const cardHCalc =
        11 + headerLines.length * 12.2 + metaLines.length * 10.9 + evLines.length * 10.9 + remLines.length * 10.9 + 9;
      ctx.ensureSpace(cardHCalc + 8);
      ctx.page.drawRectangle({
        x: MARGIN_X,
        y: ctx.y - cardHCalc,
        width: CONTENT_WIDTH,
        height: cardHCalc,
        color: colors.white,
        borderColor: colors.border,
        borderWidth: 0.8,
      });
      ctx.page.drawRectangle({ x: MARGIN_X, y: ctx.y - cardHCalc, width: 4, height: cardHCalc, color: rgb(sr, sg, sb) });

      let cy = ctx.y - 14;
      for (const ln of headerLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: cy, size: 9.8, font: fonts.bold, color: rgb(sr, sg, sb) });
        cy -= 12.2;
      }
      for (const ln of metaLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: cy, size: 7.9, font: fonts.bold, color: colors.ink });
        cy -= 10.9;
      }
      for (const ln of evLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: cy, size: 8.0, font: fonts.regular, color: colors.ink });
        cy -= 10.9;
      }
      for (const ln of remLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: cy, size: 8.0, font: fonts.regular, color: colors.muted });
        cy -= 10.9;
      }
      ctx.y -= cardHCalc + 8;
    }
  }

  // --- Full-Mode Appendix: Verified Statutory Reference Notes ---
  if (caps.allowFullRegister) {
    const regRows = Object.values(REGULATORY_REFERENCE_PROFILES).map((r) => [
      r.label,
      r.effectiveDate,
      `${r.anchorRef} -- ${r.note}`,
    ]);
    ctx.drawTitledTable({
      title: 'Verified Statutory Reference Scope (Verify with Bank CCO / Legal Counsel)',
      columns: [
        { label: 'Statutory Anchor', width: 152 },
        { label: 'Deadline', width: 62 },
        { label: 'Technical Pre-Check Scope Note (Not Legal Advice)', width: 285.28 },
      ],
      rows: regRows,
      opts: { boldFirstCol: true },
    });
  }

  // --- Footers (SHA-256 + Non-CCO/Non-FDIC Notice + #1215 Mandatory Copyright Notice) & Optional Watermark ---
  const pages = pdfDoc.getPages();
  const totalPages = pages.length;
  const footerNotice = wrapTextByWidth(
    'Local DOM technical pre-check ONLY -- does NOT replace Bank CCO review, official FDIC determination, or legal advice.',
    fonts.regular,
    7.6,
    CONTENT_WIDTH - 6
  )[0];
  const copyrightLine = wrapTextByWidth(COPYRIGHT_NOTICE, fonts.bold, 7.6, CONTENT_WIDTH - 6, { redact: false })[0];

  for (let pIdx = 0; pIdx < totalPages; pIdx += 1) {
    const pgObj = pages[pIdx];
    pgObj.drawLine({
      start: { x: MARGIN_X, y: 54 },
      end: { x: A4_WIDTH - MARGIN_X, y: 54 },
      thickness: 0.6,
      color: colors.border,
    });
    const fpText = wrapTextByWidth(`SHA-256: ${effectiveSha256}`, fonts.mono, 7.6, CONTENT_WIDTH - 80, {
      redact: false,
    })[0];
    pgObj.drawText(fpText, { x: MARGIN_X, y: 42, size: 7.6, font: fonts.mono, color: colors.muted });
    const pageNumText = `Page ${pIdx + 1} of ${totalPages}`;
    const pageNumW = fonts.bold.widthOfTextAtSize(pageNumText, 7.9);
    pgObj.drawText(pageNumText, {
      x: Math.min(A4_WIDTH - MARGIN_X - pageNumW - 4, 544.5 - pageNumW),
      y: 42,
      size: 7.9,
      font: fonts.bold,
      color: colors.ink,
    });
    pgObj.drawText(footerNotice, { x: MARGIN_X, y: 30, size: 7.6, font: fonts.regular, color: colors.muted });
    pgObj.drawText(copyrightLine, { x: MARGIN_X, y: 18, size: 7.6, font: fonts.bold, color: colors.ink });

    if (caps.watermarkPdf === true) {
      pgObj.drawText('FREE PREVIEW -- FDICSIGNDOSSIER LOCAL', {
        x: 56,
        y: 256,
        size: 20,
        font: fonts.bold,
        color: rgb(0.55, 0.58, 0.65),
        opacity: 0.16,
        rotate: degrees(40),
      });
    }
  }

  const pdfBytes = await pdfDoc.save();
  return {
    pdfBytes,
    bytes: pdfBytes,
    pageCount: totalPages,
    auditProfile,
    effectiveSha256,
    fingerprintSha256: effectiveSha256,
    sha256: effectiveSha256,
    effectiveDossier,
  };
}

export const generateFdicPdfBytes = generateFdicDossierPdf;
