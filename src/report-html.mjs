// Self-contained interactive HTML report generator (zero external CDNs).

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, "\u003c")
    .replace(/>/g, "\u003e")
    .replace(/&/g, "\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(Math.abs(bytes)) / Math.log(1024)));
  return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

/**
 * Render an inline SVG treemap of bundle size categories.
 */
function renderTreemapSvg(categories, totalUncompressed) {
  const W = 800;
  const H = 220;
  const palette = ["#38bdf8", "#818cf8", "#34d399", "#fbbf24", "#fb7185", "#a78bfa", "#94a3b8"];
  if (!categories || categories.length === 0 || totalUncompressed <= 0) {
    return `<svg viewBox="0 0 ${W} ${H}" class="treemap-svg"><rect x="0" y="0" width="${W}" height="${H}" fill="#1e293b" rx="8"/><text x="400" y="115" fill="#94a3b8" text-anchor="middle" font-size="14">No files to display</text></svg>`;
  }

  // Simple slice-and-dice recursive treemap layout
  const rects = [];
  let x = 0;
  let y = 0;
  let w = W;
  let h = H;
  let remaining = categories.reduce((s, c) => s + Math.max(c.uncompressed, 1), 0);

  categories.forEach((cat, idx) => {
    const val = Math.max(cat.uncompressed, 1);
    const ratio = remaining > 0 ? val / remaining : 0;
    let rx = x;
    let ry = y;
    let rw = w;
    let rh = h;
    if (w >= h) {
      rw = Math.max(1, w * ratio);
      x += rw;
      w -= rw;
    } else {
      rh = Math.max(1, h * ratio);
      y += rh;
      h -= rh;
    }
    remaining -= val;
    const pct = ((cat.uncompressed / totalUncompressed) * 100).toFixed(1);
    const color = palette[idx % palette.length];
    const label = rw > 90 && rh > 38
      ? `<text x="${(rx + 10).toFixed(1)}" y="${(ry + 22).toFixed(1)}" fill="#0f172a" font-weight="700" font-size="12">${escapeHtml(cat.category)}</text><text x="${(rx + 10).toFixed(1)}" y="${(ry + 38).toFixed(1)}" fill="#0f172a" font-size="11" opacity="0.85">${escapeHtml(formatBytes(cat.uncompressed))} (${pct}%)</text>`
      : "";
    rects.push(
      `<g class="tm-cell"><rect x="${(rx + 1.5).toFixed(1)}" y="${(ry + 1.5).toFixed(1)}" width="${Math.max(0, rw - 3).toFixed(1)}" height="${Math.max(0, rh - 3).toFixed(1)}" rx="6" fill="${color}"><title>${escapeHtml(cat.category)}: ${escapeHtml(formatBytes(cat.uncompressed))} (${pct}%, ${cat.files} files)</title></rect>${label}</g>`
    );
  });

  return `<svg viewBox="0 0 ${W} ${H}" class="treemap-svg" role="img" aria-label="Bundle size treemap">${rects.join("")}</svg>`;
}

/**
 * Render an inline SVG circular security score gauge.
 */
function renderScoreGaugeSvg(score, grade) {
  const radius = 48;
  const circ = 2 * Math.PI * radius;
  const offset = circ * (1 - score / 100);
  const color = score >= 80 ? "#34d399" : score >= 60 ? "#fbbf24" : "#fb7185";
  return `<svg viewBox="0 0 120 120" class="gauge-svg" role="img" aria-label="Security score ${score} out of 100">
    <circle cx="60" cy="60" r="${radius}" fill="none" stroke="#1e293b" stroke-width="10"/>
    <circle cx="60" cy="60" r="${radius}" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round"
      stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 60 60)"/>
    <text x="60" y="57" text-anchor="middle" fill="#f8fafc" font-size="24" font-weight="800">${score}</text>
    <text x="60" y="76" text-anchor="middle" fill="${color}" font-size="13" font-weight="700">Grade ${escapeHtml(grade)}</text>
  </svg>`;
}

/**
 * Generate a complete, self-contained HTML report for an inspection result.
 * @param {any} report
 * @returns {string}
 */
export function generateHtmlReport(report) {
  const treemapSvg = renderTreemapSvg(report.size.categories, report.size.totalUncompressed);
  const gaugeSvg = renderScoreGaugeSvg(report.security.score, report.security.grade);
  const clientData = safeJsonForScript({
    findings: report.findings,
    sdks: report.sdks,
    endpoints: report.endpoints,
    largestFiles: report.size.largestFiles,
    platform: report.platform,
    android: report.android,
    ios: report.ios,
  });

  const privacySection =
    report.platform === "ios" && report.ios?.privacy
      ? `<div class="card">
          <h3>Apple PrivacyInfo.xcprivacy Audit</h3>
          <p class="muted">Manifest Present: <strong>${report.ios.privacy.present ? "Yes" : "No"}</strong> &middot;
             Compliant: <strong>${report.ios.privacy.compliant ? "Yes" : "Action Needed"}</strong> &middot;
             NSPrivacyTracking: <strong>${report.ios.privacy.tracking ? "true" : "false"}</strong></p>
          ${report.ios.privacy.accessedApiTypes.length > 0
            ? `<table><thead><tr><th>Required-Reason API</th><th>Declared Reasons</th><th>Status</th></tr></thead><tbody>${report.ios.privacy.accessedApiTypes
                .map(
                  (a) =>
                    `<tr><td><code>${escapeHtml(a.apiType)}</code><br/><span class="muted">${escapeHtml(a.label)}</span></td><td>${escapeHtml(a.reasons.join(", ") || "None")}</td><td><span class="badge ${a.valid ? "sev-info" : "sev-high"}">${a.valid ? "VALID" : "INVALID"}</span></td></tr>`
                )
                .join("")}</tbody></table>`
            : '<p class="muted">No Required-Reason API categories declared.</p>'}
        </div>`
      : report.platform === "android" && report.android
      ? `<div class="card">
          <h3>Android Permissions &amp; Manifest Flags</h3>
          <p class="muted">
            debuggable: <strong>${report.android.flags.debuggable}</strong> &middot;
            allowBackup: <strong>${report.android.flags.allowBackup}</strong> &middot;
            usesCleartextTraffic: <strong>${report.android.flags.usesCleartextTraffic}</strong>
          </p>
          <div class="pill-wrap">${report.android.permissions
            .map((p) => {
              const isDanger = report.android.dangerousPermissions.includes(p);
              return `<span class="badge ${isDanger ? "sev-high" : "sev-info"}">${escapeHtml(p)}</span>`;
            })
            .join("")}</div>
        </div>`
      : "";

  const machoSection =
    report.platform === "ios" && report.ios?.macho
      ? `<div class="card">
          <h3>Mach-O Binary Hardening</h3>
          <p class="muted">Architectures: <strong>${escapeHtml(report.ios.macho.architectures.join(", "))}</strong> &middot;
             Fat/Universal: <strong>${report.ios.macho.isFat ? "Yes" : "No"}</strong> &middot;
             Linked Dylibs: <strong>${report.ios.macho.dylibs.length}</strong></p>
          <table><thead><tr><th>Arch</th><th>Type</th><th>PIE / ASLR</th><th>Stack Exec</th><th>Code Sig</th><th>CryptID</th></tr></thead><tbody>${report.ios.macho.slices
            .map(
              (s) =>
                `<tr><td><code>${escapeHtml(s.arch)}</code></td><td>${escapeHtml(s.fileType)}</td><td>${s.flags.pie ? "Enabled" : "Disabled"}</td><td>${s.flags.allowStackExecution ? "Allowed" : "NX"}</td><td>${s.hasCodeSignature ? "Present" : "Missing"}</td><td>${s.encryption ? s.encryption.cryptid : "N/A"}</td></tr>`
            )
            .join("")}</tbody></table>
        </div>`
      : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>apk-ipa-xray Report — ${escapeHtml(report.fileName)}</title>
<style>
  :root { --bg:#0b1120; --surface:#111827; --border:#1f2937; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  .wrap { max-width:1160px; margin:0 auto; padding:24px; }
  header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:16px; border-bottom:1px solid var(--border); padding-bottom:20px; margin-bottom:24px; }
  h1 { margin:0; font-size:1.5rem; letter-spacing:-0.02em; }
  h2, h3 { margin:0 0 12px 0; }
  .muted { color:var(--muted); font-size:0.875rem; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:16px; margin-bottom:24px; }
  .card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:20px; }
  .kpi-val { font-size:1.4rem; font-weight:700; margin-top:4px; }
  .gauge-wrap { display:flex; align-items:center; gap:18px; }
  .gauge-svg { width:110px; height:110px; flex-shrink:0; }
  .treemap-svg { width:100%; height:auto; display:block; }
  .tabs { display:flex; gap:8px; margin-bottom:16px; flex-wrap:wrap; }
  .tab-btn { background:var(--surface); color:var(--muted); border:1px solid var(--border); padding:8px 14px; border-radius:8px; cursor:pointer; font-weight:600; font-size:0.875rem; }
  .tab-btn.active { background:var(--accent); color:#0b1120; border-color:var(--accent); }
  .panel { display:none; }
  .panel.active { display:block; }
  .controls { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; }
  input, select { background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 12px; font-size:0.875rem; }
  table { width:100%; border-collapse:collapse; font-size:0.875rem; }
  th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-weight:600; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:0.82em; background:#1e293b; padding:2px 6px; border-radius:4px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:700; text-transform:uppercase; }
  .sev-critical { background:#7f1d1d; color:#fecaca; }
  .sev-high { background:#7c2d12; color:#fed7aa; }
  .sev-medium { background:#713f12; color:#fef08a; }
  .sev-low { background:#1e3a8a; color:#bfdbfe; }
  .sev-info { background:#1e293b; color:#cbd5e1; }
  .pill-wrap { display:flex; flex-wrap:wrap; gap:8px; }
  .sdk-card { background:#0f172a; border:1px solid var(--border); border-radius:10px; padding:12px; }
  .sdk-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(240px,1fr)); gap:12px; }
  footer { margin-top:32px; text-align:center; color:var(--muted); font-size:0.8rem; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>apk-ipa-xray &middot; ${escapeHtml(report.fileName)}</h1>
      <div class="muted">${escapeHtml(report.platform.toUpperCase())} &middot; ${escapeHtml(report.app.id)} &middot; v${escapeHtml(report.app.version)} (${escapeHtml(report.app.build)}) &middot; SHA256: <code>${escapeHtml(report.sha256.slice(0, 16))}</code></div>
    </div>
    <div class="gauge-wrap">
      ${gaugeSvg}
      <div>
        <div class="muted">Security Score</div>
        <div style="font-size:0.85rem;margin-top:4px;">
          <span class="badge sev-critical">${report.security.counts.critical} Crit</span>
          <span class="badge sev-high">${report.security.counts.high} High</span>
          <span class="badge sev-medium">${report.security.counts.medium} Med</span>
        </div>
      </div>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="muted">Archive Size</div><div class="kpi-val">${escapeHtml(formatBytes(report.archiveSize))}</div><div class="muted">${escapeHtml(formatBytes(report.size.totalUncompressed))} uncompressed</div></div>
    <div class="card"><div class="muted">Detected SDKs</div><div class="kpi-val">${report.sdks.length}</div><div class="muted">68-signature mobile catalog</div></div>
    <div class="card"><div class="muted">Endpoints Found</div><div class="kpi-val">${report.endpoints.length}</div><div class="muted">HTTP/HTTPS/S3/GraphQL</div></div>
    <div class="card"><div class="muted">Target OS</div><div class="kpi-val">${escapeHtml(report.app.minOs)}</div><div class="muted">Target: ${escapeHtml(report.app.targetOs)}</div></div>
  </div>

  <div class="card">
    <h3>Bundle Size Treemap (${report.size.fileCount} files)</h3>
    ${treemapSvg}
  </div>

  <div class="tabs">
    <button class="tab-btn active" data-tab="findings">Findings (${report.findings.length})</button>
    <button class="tab-btn" data-tab="sdks">SDKs (${report.sdks.length})</button>
    <button class="tab-btn" data-tab="privacy">Privacy &amp; Binary</button>
    <button class="tab-btn" data-tab="endpoints">Endpoints (${report.endpoints.length})</button>
    <button class="tab-btn" data-tab="files">Largest Files</button>
  </div>

  <section id="tab-findings" class="panel active card">
    <div class="controls">
      <input id="search-input" type="search" placeholder="Search findings, rules, files..."/>
      <select id="sev-filter">
        <option value="all">All Severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Title &amp; Details</th><th>File</th></tr></thead>
      <tbody id="findings-body"></tbody>
    </table>
  </section>

  <section id="tab-sdks" class="panel card">
    <div id="sdk-grid" class="sdk-grid"></div>
  </section>

  <section id="tab-privacy" class="panel">
    ${privacySection}
    ${machoSection}
  </section>

  <section id="tab-endpoints" class="panel card">
    <table>
      <thead><tr><th>Kind</th><th>URL</th><th>File</th></tr></thead>
      <tbody id="endpoints-body"></tbody>
    </table>
  </section>

  <section id="tab-files" class="panel card">
    <table>
      <thead><tr><th>File</th><th>Category</th><th>Uncompressed</th><th>Compressed</th></tr></thead>
      <tbody id="files-body"></tbody>
    </table>
  </section>

  <footer>Generated by apk-ipa-xray v${escapeHtml(report.toolVersion)} &middot; Zero-dependency mobile bundle inspector</footer>
</div>
<script>
(function() {
  var DATA = ${clientData};
  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }
  function fmtBytes(b) {
    if (!b) return "0 B";
    var u = ["B", "KB", "MB", "GB"];
    var i = Math.min(u.length - 1, Math.floor(Math.log(Math.abs(b)) / Math.log(1024)));
    return (b / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1) + " " + u[i];
  }

  var tabBtns = document.querySelectorAll(".tab-btn");
  tabBtns.forEach(function(btn) {
    btn.addEventListener("click", function() {
      tabBtns.forEach(function(b) { b.classList.remove("active"); });
      document.querySelectorAll(".panel").forEach(function(p) { p.classList.remove("active"); });
      btn.classList.add("active");
      var target = document.getElementById("tab-" + btn.getAttribute("data-tab"));
      if (target) target.classList.add("active");
    });
  });

  var searchEl = document.getElementById("search-input");
  var sevEl = document.getElementById("sev-filter");
  var findingsBody = document.getElementById("findings-body");

  function renderFindings() {
    var q = (searchEl.value || "").toLowerCase();
    var sev = sevEl.value;
    var rows = DATA.findings.filter(function(f) {
      if (sev !== "all" && f.severity !== sev) return false;
      if (!q) return true;
      return (f.title + " " + f.ruleId + " " + f.description + " " + (f.file || "")).toLowerCase().indexOf(q) !== -1;
    });
    if (rows.length === 0) {
      findingsBody.innerHTML = '<tr><td colspan="4" class="muted">No matching findings.</td></tr>';
      return;
    }
    findingsBody.innerHTML = rows.map(function(f) {
      return "<tr><td><span class='badge sev-" + esc(f.severity) + "'>" + esc(f.severity) + "</span></td>" +
        "<td><code>" + esc(f.ruleId) + "</code></td>" +
        "<td><strong>" + esc(f.title) + "</strong><div class='muted'>" + esc(f.description) + "</div></td>" +
        "<td><code>" + esc(f.file || "-") + "</code></td></tr>";
    }).join("");
  }

  searchEl.addEventListener("input", renderFindings);
  sevEl.addEventListener("change", renderFindings);
  renderFindings();

  var sdkGrid = document.getElementById("sdk-grid");
  if (DATA.sdks.length === 0) {
    sdkGrid.innerHTML = '<div class="muted">No known third-party SDKs detected.</div>';
  } else {
    sdkGrid.innerHTML = DATA.sdks.map(function(s) {
      return '<div class="sdk-card"><div style="font-weight:700;">' + esc(s.name) + '</div>' +
        '<div class="muted" style="margin:4px 0;">' + esc(s.category) + '</div>' +
        '<div><code>' + esc((s.evidence || [])[0] || "") + '</code></div></div>';
    }).join("");
  }

  var epBody = document.getElementById("endpoints-body");
  epBody.innerHTML = DATA.endpoints.length === 0
    ? '<tr><td colspan="3" class="muted">No external endpoints extracted.</td></tr>'
    : DATA.endpoints.map(function(e) {
        return "<tr><td><span class='badge sev-info'>" + esc(e.kind) + "</span></td><td><code>" + esc(e.url) + "</code></td><td><code>" + esc(e.file) + "</code></td></tr>";
      }).join("");

  var filesBody = document.getElementById("files-body");
  filesBody.innerHTML = DATA.largestFiles.map(function(f) {
    return "<tr><td><code>" + esc(f.name) + "</code></td><td>" + esc(f.category) + "</td><td>" + esc(fmtBytes(f.uncompressed)) + "</td><td>" + esc(fmtBytes(f.compressed)) + "</td></tr>";
  }).join("");
})();
</script>
</body>
</html>`;
}
