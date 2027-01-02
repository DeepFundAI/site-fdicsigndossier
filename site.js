import { DEFAULT_BRAND_CONFIG, FIELD_LIMITS, buildFdicDossier, normalizeFdicBatch, validateBrandConfig, validateFdicBatchInput } from './core/fdic-dossier-model.js';
import { FDIC_RULES, PLATFORM_SIGNATURES, normalizeAuditProfile } from './core/fdic-rule-db.js';
import { exportFdicPageMatrixCsv, exportRemediationRegisterCsv } from './core/csv-exporter.js';
import { COMMERCIAL_FLAGS, getTierCapabilities, validateLicenseKey } from './core/license-guard.js';
import {
  OFFLINE_LICENSE_CONFIG,
  clearStoredLicenseToken,
  consumeUnlockHashAndVerify,
  loadVerifiedStoredLicense,
  saveStoredLicenseToken,
  verifyOfflineLicenseToken,
} from './core/offline-license.js';
import { generateFdicDossierPdf } from './core/pdf-dossier.js';
import { getSampleFdicBatchSnapshot } from './core/sample-dossier.js';
import { parsePastedHtmlOffline } from './site-paste-parser.js';

const state = {
  logoDataUrl: '',
  auditProfile: 'both',
  checkoutEnabled: Boolean(COMMERCIAL_FLAGS.checkoutEnabled),
  verifiedToken: null,
  legacyLicenseKey: '',
  snapshot: getSampleFdicBatchSnapshot(),
  dossier: null,
};
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function setStatus(msg, isErr = false) {
  const el = document.getElementById('wbStatus');
  el.textContent = String(msg || '');
  el.className = isErr ? 'status err' : 'status';
}
function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
function currentBrand() {
  return {
    ...DEFAULT_BRAND_CONFIG,
    agencyName: document.getElementById('wbAgencyName').value,
    clientName: document.getElementById('wbClientName').value,
    auditorName: document.getElementById('wbAuditorName').value,
    contactEmail: document.getElementById('wbContactEmail').value,
    primaryColor: document.getElementById('wbPrimaryHex').value,
    logoDataUrl: state.logoDataUrl,
    auditProfile: state.auditProfile,
  };
}
const currentCaps = () => getTierCapabilities({
  verifiedToken: state.verifiedToken,
  licenseKey: state.checkoutEnabled ? '' : state.legacyLicenseKey,
  offlineAgencyPreview: !state.checkoutEnabled && Boolean(document.getElementById('wbAgencyToggle')?.checked),
  checkoutEnabled: state.checkoutEnabled,
});

function syncLicenseUi(note = '') {
  const toggleRow = document.getElementById('wbPreviewToggleRow');
  const toggleEl = document.getElementById('wbAgencyToggle');
  if (toggleRow) toggleRow.classList.toggle('hidden', state.checkoutEnabled);
  if (state.checkoutEnabled && toggleEl) toggleEl.checked = false;
  const statusEl = document.getElementById('wbLicenseStatus');
  if (!statusEl) return;
  const caps = currentCaps();
  if (note) {
    statusEl.textContent = note;
    return;
  }
  if (caps.unlockedBy === 'ecdsa_agency_token' || caps.unlockedBy === 'ecdsa_solo_token') {
    const ord = state.verifiedToken?.ord || 'offline';
    statusEl.textContent = `Unlocked offline via signed ECDSA P-256 token (${caps.tier}, order ${ord}).`;
  } else if (caps.unlockedBy === 'offline_solo_key') {
    statusEl.textContent = 'Tier: Solo ($29) pre-launch evaluation unlocked (unlimited pages, clean zero-Preview PDF & CSV).';
  } else if (caps.unlockedBy === 'offline_agency_key' || caps.unlockedBy === 'offline_eval_toggle') {
    statusEl.textContent = 'Tier: Agency White-Label ($49) pre-launch preview active (custom branding, logo, unwatermarked PDF & CSV).';
  } else {
    statusEl.textContent = state.checkoutEnabled
      ? 'Tier: Free Preview (first 3 pages, watermarked PDF, CSV locked). Paste a signed V1 offline token to unlock.'
      : 'Tier: Free Preview (first 3 pages, watermarked PDF, CSV locked). Checkout is disabled in v1.0.2 pre-launch.';
  }
}

function validateBrandUi() {
  const check = validateBrandConfig(currentBrand());
  const errEl = document.getElementById('wbBrandErrors');
  const emailEl = document.getElementById('wbContactEmail');
  if (emailEl) {
    const emailBlocked = !check.ok && check.errors.some((e) => e.includes('contactEmail'));
    emailEl.setAttribute('aria-invalid', emailBlocked ? 'true' : 'false');
  }
  errEl.textContent = check.ok ? '' : check.errors.join(' ');
  errEl.classList.toggle('hidden', check.ok);
  return check;
}
function tagFor(val) {
  const v = String(val || 'low').toLowerCase();
  if (v === 'pass' || v === 'ok') return '<span class="tag tag-ok">PASS</span>';
  if (v === 'medium' || v === 'warn') return `<span class="tag tag-medium">${esc(v.toUpperCase())}</span>`;
  if (v === 'high') return '<span class="tag tag-high">HIGH</span>';
  if (v === 'critical' || v === 'fail' || v === 'fetch_failed') return `<span class="tag tag-critical">${esc(v.toUpperCase())}</span>`;
  return `<span class="tag tag-low">${esc(v.toUpperCase())}</span>`;
}

function renderTables() {
  const d = state.dossier, s = d.summary, caps = currentCaps();
  document.getElementById('wbPages').textContent = String(s.totalPages);
  document.getElementById('wbScore').textContent = `${d.score} (${d.grade})`;
  document.getElementById('wbCritical').textContent = String(s.critical);
  document.getElementById('wbFindings').textContent = String(s.totalFindings);
  const pdfShown = caps.allowUnlimitedBatch ? s.totalPages : Math.min(s.totalPages, caps.maxPdfPages);
  document.getElementById('wbTierCap').textContent = `${pdfShown} / ${s.totalPages}`;

  const pageRows = d.pages.map((p) => {
    const signTxt = p.fetchFailed ? 'Fetch Failed / Skipped' : p.hasVisibleOfficialDigitalSign ? 'Official Sign OK' : p.hasLegacyMemberFdicOnly ? 'Legacy Only' : p.requiresOfficialSign ? 'Missing' : 'N/A';
    const ndTxt = p.fetchFailed ? 'Skipped' : !p.hasNonDepositContext ? 'N/A' : p.hasCompleteNonDepositTrio ? 'Trio Complete' : p.hasVisibleNonDepositSignage ? 'Incomplete' : 'Missing';
    const baasTxt = p.fetchFailed ? 'Skipped' : !p.isFintechPassThroughContext ? 'N/A' : p.fintechDisclosureComplete ? 'Complete' : 'Disclosure Gaps';
    const signCell = p.fetchFailed
      ? `<span class="tag tag-critical">Fetch Failed / Skipped</span><div class="sub">HTTP ${esc(p.fetchStatus ?? 0)} unreachable</div>`
      : `Sign: <strong>${esc(signTxt)}</strong><div class="sub">Hidden/Contrast: ${p.hasHiddenOrLowContrastSign ? 'RISK' : 'Clean'}</div>`;
    return `<tr>
      <td><strong>#${p.pageNumber} &middot; ${esc(p.title)}</strong><div class="sub">${esc(p.pageRole)} &middot; ${esc(p.url)}</div></td>
      <td>${signCell}</td>
      <td>Non-Deposit: <strong>${esc(ndTxt)}</strong><div class="sub">Score: ${p.pageScore}/100</div></td>
      <td>BaaS: <strong>${esc(baasTxt)}</strong><div class="sub">Stack: ${esc(p.detectedPlatforms?.length ? p.detectedPlatforms.join(', ') : 'None')}</div></td>
      <td>${tagFor(p.fetchFailed ? 'fetch_failed' : p.status)}</td>
    </tr>`;
  }).join('');
  document.getElementById('wbPagesTable').innerHTML = `<table><thead><tr><th>Digital Channel Page</th><th>Official Sign (&sect; 328.5)</th><th>Non-Deposit Trio</th><th>Fintech BaaS (&sect; 328.102)</th><th>Status</th></tr></thead><tbody>${pageRows}</tbody></table>`;

  const allFindings = d.findings || [];
  document.getElementById('wbFindingsMeta').textContent = `(Showing ${allFindings.length} active findings for profile "${state.auditProfile}")`;
  const findRows = allFindings.map((f) => `<tr>
    <td><strong>${esc(f.id)}</strong><div class="sub"><code>${esc(f.ruleId || f.code)}</code> &middot; ${esc(f.ruleSlug || '')}</div></td>
    <td>${tagFor(f.severity)}</td>
    <td>${esc(f.pageTitle || f.pageId)}</td>
    <td><strong>${esc(f.title)}</strong><div class="sub">${esc(f.statutoryAnchor)} &middot; ${esc(f.evidence)}</div></td>
    <td>${esc(f.remediation)}</td>
  </tr>`).join('');
  document.getElementById('wbFindingsTable').innerHTML = `<table><thead><tr><th>ID</th><th>Severity</th><th>Page</th><th>Finding &amp; PII-Scrubbed Evidence</th><th>Technical Remediation</th></tr></thead><tbody>${findRows}</tbody></table>`;
}

function rebuildAndRender() {
  state.dossier = buildFdicDossier(state.snapshot, currentBrand(), { auditProfile: state.auditProfile });
  renderTables();
}

function runOfflineHtmlAudit(htmlStr, rawUrl, sourceLabel) {
  const raw = String(htmlStr || '').trim();
  if (!raw) {
    setStatus('Paste HTML markup or choose a local .html file first.', true);
    return;
  }
  const pageSnap = parsePastedHtmlOffline(raw, rawUrl);
  state.snapshot = normalizeFdicBatch({
    batchName: `Direct Offline HTML Audit (${sourceLabel})`,
    auditedAt: new Date().toISOString(),
    auditProfile: state.auditProfile,
    pages: [pageSnap],
  });
  rebuildAndRender();
  const p0 = state.dossier.pages[0];
  setStatus(
    `Analyzed ${sourceLabel} locally: role=${p0?.pageRole || 'general'}, score=${state.dossier.score} (${state.dossier.grade}), findings=${state.dossier.summary.totalFindings}.`
  );
}

async function setupWorkbench() {
  document.getElementById('wbAuditProfile').value = state.auditProfile;
  const verifyOpts = {
    expectedApp: OFFLINE_LICENSE_CONFIG.appId,
    allowedTiers: OFFLINE_LICENSE_CONFIG.allowedTiers,
    publicKeyJwk: OFFLINE_LICENSE_CONFIG.publicKeyJwk,
    storageKey: OFFLINE_LICENSE_CONFIG.storageKey,
  };
  let initialLicenseNote = '';
  const handleUnlockHash = async () => {
    const hashRes = await consumeUnlockHashAndVerify(verifyOpts);
    if (!hashRes.attempted) return null;
    let note = '';
    if (hashRes.ok) {
      state.verifiedToken = hashRes.payload;
      note = `Unlocked ${hashRes.payload.tier.toUpperCase()} tier offline from #unlock link (order ${hashRes.payload.ord}).`;
    } else {
      note = hashRes.reason === 'public_key_not_configured'
        ? 'Unlock hash cleared from URL. Production ECDSA verification key is not yet configured in v1.0.2 pre-launch.'
        : `Unlock hash cleared from URL, but token was rejected (${hashRes.reason}).`;
    }
    return { hashRes, note };
  };
  const firstHash = await handleUnlockHash();
  if (firstHash) {
    initialLicenseNote = firstHash.note;
  } else {
    const storedRes = await loadVerifiedStoredLicense(verifyOpts);
    if (storedRes.active) state.verifiedToken = storedRes.payload;
  }
  syncLicenseUi(initialLicenseNote);
  rebuildAndRender();
  if (initialLicenseNote) setStatus(initialLicenseNote, Boolean(firstHash && !firstHash.hashRes.ok));

  window.addEventListener('hashchange', async () => {
    const nextHash = await handleUnlockHash();
    if (!nextHash) return;
    syncLicenseUi(nextHash.note);
    renderTables();
    setStatus(nextHash.note, !nextHash.hashRes.ok);
  });

  document.getElementById('wbAuditProfile').addEventListener('change', (e) => {
    state.auditProfile = normalizeAuditProfile(e.target.value);
    rebuildAndRender();
    setStatus(`Re-evaluated batch under "${state.auditProfile}" profile (${state.dossier.summary.totalFindings} active findings, score ${state.dossier.score}).`);
  });
  document.getElementById('wbAgencyToggle').addEventListener('change', () => {
    syncLicenseUi();
    renderTables();
  });

  document.getElementById('wbAnalyzeHtmlBtn').addEventListener('click', () => {
    runOfflineHtmlAudit(
      document.getElementById('wbPasteHtml').value,
      document.getElementById('wbPasteUrl').value,
      'pasted HTML'
    );
  });
  document.getElementById('wbResetSampleBtn').addEventListener('click', () => {
    document.getElementById('wbPasteHtml').value = '';
    const htmlFileEl = document.getElementById('wbHtmlFile');
    if (htmlFileEl) htmlFileEl.value = '';
    state.snapshot = getSampleFdicBatchSnapshot();
    rebuildAndRender();
    setStatus('Restored built-in 5-page 12 CFR Part 328 sample batch.');
  });
  const htmlFileInput = document.getElementById('wbHtmlFile');
  if (htmlFileInput) {
    htmlFileInput.addEventListener('change', () => {
      const f = htmlFileInput.files && htmlFileInput.files[0];
      if (!f) return;
      if (f.size === 0 || f.size > 2 * 1024 * 1024) {
        setStatus(`BLOCKED: Local HTML file must be 1 byte..2 MB (got ${f.size} bytes).`, true);
        htmlFileInput.value = '';
        return;
      }
      const reader = new FileReader();
      reader.onerror = () => { setStatus('Failed to read local HTML file.', true); htmlFileInput.value = ''; };
      reader.onload = () => {
        const htmlText = String(reader.result || '');
        document.getElementById('wbPasteHtml').value = htmlText;
        runOfflineHtmlAudit(htmlText, document.getElementById('wbPasteUrl').value, f.name);
        htmlFileInput.value = '';
      };
      reader.readAsText(f);
    });
  }

  document.getElementById('wbApplyLicenseBtn').addEventListener('click', async () => {
    const raw = document.getElementById('wbLicenseInput').value.trim();
    if (!raw) { setStatus('Paste a signed V1 offline license token first.', true); return; }
    if (raw.startsWith('V1.')) {
      const res = await verifyOfflineLicenseToken(raw, verifyOpts);
      if (!res.ok) {
        const msg = res.reason === 'public_key_not_configured'
          ? 'Production ECDSA verification key is not yet configured in v1.0.2 pre-launch.'
          : `Offline token rejected (${res.reason}).`;
        syncLicenseUi(msg); setStatus(msg, true); return;
      }
      state.verifiedToken = res.payload;
      state.legacyLicenseKey = '';
      saveStoredLicenseToken(OFFLINE_LICENSE_CONFIG.storageKey, res.token);
      syncLicenseUi(); renderTables();
      setStatus(`Unlocked ${res.payload.tier.toUpperCase()} tier offline (order ${res.payload.ord}).`);
      return;
    }
    const chk = validateLicenseKey(raw, { checkoutEnabled: state.checkoutEnabled });
    if (!chk.valid) { syncLicenseUi(chk.reason); setStatus(chk.reason, true); return; }
    state.legacyLicenseKey = chk.normalizedKey;
    state.verifiedToken = null;
    syncLicenseUi(); renderTables();
    setStatus(chk.reason);
  });
  document.getElementById('wbClearLicenseBtn').addEventListener('click', () => {
    state.verifiedToken = null;
    state.legacyLicenseKey = '';
    clearStoredLicenseToken(OFFLINE_LICENSE_CONFIG.storageKey);
    document.getElementById('wbLicenseInput').value = '';
    const tEl = document.getElementById('wbAgencyToggle');
    if (tEl) tEl.checked = false;
    syncLicenseUi(); renderTables();
    setStatus('Cleared offline token and reverted to Free Preview tier.');
  });

  const lookupInput = document.getElementById('wbLookupInput'), lookupOut = document.getElementById('wbLookupOutput');
  lookupInput.addEventListener('input', () => {
    const q = lookupInput.value.trim().toLowerCase();
    if (!q) { lookupOut.textContent = 'Type a rule code (FDIC-01..FDIC-12) or Part 328 topic to query the offline compliance dictionary.'; lookupOut.className = 'status'; return; }
    const rule = FDIC_RULES.find((r) => `${r.code} ${r.ruleId} ${r.slug} ${r.title} ${r.statutoryAnchor}`.toLowerCase().includes(q));
    if (rule) { lookupOut.textContent = `${rule.ruleId} (${rule.severity.toUpperCase()}): ${rule.title} -- ${rule.statutoryAnchor}`; lookupOut.className = 'status'; return; }
    const sigs = PLATFORM_SIGNATURES.filter((s) => `${s.name} ${s.category} ${s.id}`.toLowerCase().includes(q));
    lookupOut.textContent = sigs.length
      ? sigs.slice(0, 4).map((m) => `Matched ${m.name} (${m.category})`).join(' | ')
      : `No built-in Part 328 rule or banking platform signature match for "${q}".`;
    lookupOut.className = 'status';
  });

  ['wbAgencyName', 'wbClientName', 'wbAuditorName', 'wbContactEmail', 'wbPrimaryHex'].forEach((id) => document.getElementById(id).addEventListener('input', () => validateBrandUi()));
  const logoInput = document.getElementById('wbLogoFile'), logoName = document.getElementById('wbLogoName'), removeBtn = document.getElementById('wbRemoveLogo');
  const clearBadLogo = (msg) => {
    state.logoDataUrl = ''; logoInput.value = ''; logoName.textContent = ''; removeBtn.classList.add('hidden');
    const errEl = document.getElementById('wbBrandErrors'); errEl.textContent = msg; errEl.classList.remove('hidden'); setStatus(msg, true);
  };
  logoInput.addEventListener('change', () => {
    const file = logoInput.files && logoInput.files[0]; if (!file) return;
    const mime = String(file.type || '').toLowerCase();
    if (!FIELD_LIMITS.logoAllowedMimes.includes(mime) || /\.svg$/i.test(file.name || '')) { clearBadLogo('BLOCKED: Only PNG or JPEG logos are permitted (SVG is rejected).'); return; }
    if (file.size === 0 || file.size > FIELD_LIMITS.logoMaxBytes) { clearBadLogo(`BLOCKED: Logo exceeds 250 KB limit (${file.size} bytes).`); return; }
    const reader = new FileReader();
    reader.onerror = () => clearBadLogo('BLOCKED: Failed to read logo file.');
    reader.onload = () => {
      const dataUrl = String(reader.result || '');
      const check = validateBrandConfig({ ...currentBrand(), logoDataUrl: dataUrl });
      if (!check.ok) { clearBadLogo(check.errors.join(' ')); return; }
      state.logoDataUrl = dataUrl; logoName.textContent = `Loaded: ${file.name} (${Math.round(file.size / 1024)} KB)`;
      removeBtn.classList.remove('hidden'); validateBrandUi(); setStatus(`Logo ready locally: ${file.name}.`);
    };
    reader.readAsDataURL(file);
  });
  removeBtn.addEventListener('click', () => { state.logoDataUrl = ''; logoInput.value = ''; logoName.textContent = ''; removeBtn.classList.add('hidden'); validateBrandUi(); setStatus('Logo removed.'); });

  const importInput = document.getElementById('wbImportJson');
  importInput.addEventListener('change', () => {
    const f = importInput.files && importInput.files[0]; if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const check = validateFdicBatchInput(JSON.parse(String(reader.result || '')));
        if (!check.ok) { setStatus(check.errors.join(' '), true); return; }
        state.snapshot = normalizeFdicBatch({ ...check.normalized, auditProfile: state.auditProfile });
        rebuildAndRender(); setStatus(`Imported snapshot (${state.dossier.summary.totalPages} page(s), ${state.dossier.summary.totalFindings} finding(s)).`);
      } catch { setStatus('Invalid JSON file: failed to parse snapshot.', true); } finally { importInput.value = ''; }
    };
    reader.onerror = () => { setStatus('Failed to read JSON file locally.', true); importInput.value = ''; };
    reader.readAsText(f);
  });

  document.getElementById('wbDownloadPdf').addEventListener('click', async () => {
    const btn = document.getElementById('wbDownloadPdf'); btn.disabled = true;
    try {
      const check = validateBrandUi(); if (!check.ok) throw new Error(check.errors.join(' '));
      const caps = currentCaps();
      const res = await generateFdicDossierPdf(state.dossier, { brand: check.normalized, capabilities: caps, PDFLib: globalThis.PDFLib });
      const bytes = res.pdfBytes || res.bytes, sha = res.effectiveSha256 || res.fingerprintSha256 || res.sha256 || '';
      const suffix = caps.allowWhiteLabel ? 'agency-whitelabel' : caps.tier === 'solo' ? 'solo' : 'free-preview';
      downloadBlob(new Blob([bytes], { type: 'application/pdf' }), `fdicsigndossier-${state.auditProfile}-${suffix}.pdf`);
      setStatus(`Downloaded ${state.auditProfile} ${suffix} PDF (${bytes.length} bytes, SHA-256: ${sha.slice(0, 12)}...).`);
    } catch (err) { setStatus(String(err?.message || err), true); } finally { btn.disabled = false; }
  });
  const exportCsv = (kind, btnId) => {
    const btn = document.getElementById(btnId); btn.disabled = true;
    try {
      const caps = currentCaps(); if (!caps.allowCsvExport) throw new Error('Enable Agency White-Label Preview above to unlock CSV exports.');
      const csv = kind === 'pages' ? exportFdicPageMatrixCsv(state.dossier) : exportRemediationRegisterCsv(state.dossier);
      const name = kind === 'pages' ? `fdicsigndossier-${state.auditProfile}-page-matrix.csv` : `fdicsigndossier-${state.auditProfile}-remediation.csv`;
      downloadBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), name);
      setStatus(`Downloaded ${name} (${csv.length} chars, UTF-8 BOM).`);
    } catch (err) { setStatus(String(err?.message || err), true); } finally { btn.disabled = false; }
  };
  document.getElementById('wbDownloadPageCsv').addEventListener('click', () => exportCsv('pages', 'wbDownloadPageCsv'));
  document.getElementById('wbDownloadRemCsv').addEventListener('click', () => exportCsv('remediation', 'wbDownloadRemCsv'));
  window.__FDICSIGNDOSSIER_WORKBENCH_READY__ = true;
}
setupWorkbench();
