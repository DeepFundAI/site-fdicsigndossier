import { DEFAULT_BRAND_CONFIG, FIELD_LIMITS, buildFdicDossier, normalizeFdicBatch, validateBrandConfig, validateFdicBatchInput } from './core/fdic-dossier-model.js';
import { FDIC_RULES, PLATFORM_SIGNATURES, normalizeAuditProfile } from './core/fdic-rule-db.js';
import { exportFdicPageMatrixCsv, exportRemediationRegisterCsv } from './core/csv-exporter.js';
import { getTierCapabilities } from './core/license-guard.js';
import { generateFdicDossierPdf } from './core/pdf-dossier.js';
import { getSampleFdicBatchSnapshot } from './core/sample-dossier.js';

const state = { logoDataUrl: '', auditProfile: 'both', snapshot: getSampleFdicBatchSnapshot(), dossier: null };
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
const currentCaps = () => getTierCapabilities({ offlineAgencyPreview: document.getElementById('wbAgencyToggle').checked, checkoutEnabled: false });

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

function setupWorkbench() {
  document.getElementById('wbAuditProfile').value = state.auditProfile;
  rebuildAndRender();

  document.getElementById('wbAuditProfile').addEventListener('change', (e) => {
    state.auditProfile = normalizeAuditProfile(e.target.value);
    rebuildAndRender();
    setStatus(`Re-evaluated batch under "${state.auditProfile}" profile (${state.dossier.summary.totalFindings} active findings, score ${state.dossier.score}).`);
  });
  document.getElementById('wbAgencyToggle').addEventListener('change', () => renderTables());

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
      const suffix = caps.allowWhiteLabel ? 'agency-whitelabel' : 'free-preview';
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
