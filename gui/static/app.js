"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

const SEV = {
  critical: { c: "#7f1d1d", l: "Critique" }, high: { c: "#dc2626", l: "Élevé" },
  medium: { c: "#d97706", l: "Moyen" }, low: { c: "#ca8a04", l: "Faible" },
  info: { c: "#2563eb", l: "Info" },
};
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

let currentJob = null;
let lastResult = null;
let activeFilter = "all";

/* ---------- sélection des modules ---------- */
$$("[data-all]").forEach(a => a.addEventListener("click", e => {
  e.preventDefault();
  $$("#modules input[type=checkbox]").forEach(c => c.checked = a.dataset.all === "1");
}));

/* ---------- onglets ---------- */
$$(".tab").forEach(t => t.addEventListener("click", () => {
  $$(".tab").forEach(x => x.classList.remove("active"));
  $$(".tab-pane").forEach(x => x.classList.remove("active"));
  t.classList.add("active");
  $("#tab-" + t.dataset.tab).classList.add("active");
}));

/* ---------- panneau rapports ---------- */
$("#toggle-reports").addEventListener("click", async e => {
  e.preventDefault();
  const p = $("#reports-panel");
  p.hidden = !p.hidden;
  if (!p.hidden) {
    const files = await (await fetch("/reports")).json();
    $("#reports-list").innerHTML = files.length
      ? files.map(f => `<li><a href="/reports/${f}" target="_blank">${f}</a></li>`).join("")
      : "<li>Aucun rapport pour l'instant.</li>";
  }
});

/* ---------- options ---------- */
function buildOptions() {
  const g = {};
  if ($("#opt-port").value) g.port = parseInt($("#opt-port").value);
  const opts = { global: g, injection_scanner: { time_based: $("#opt-time").checked } };
  const ps = {};
  if ($("#opt-ports").value.includes("-")) {
    const [a, b] = $("#opt-ports").value.split("-");
    ps.start_port = parseInt(a); ps.end_port = parseInt(b);
  }
  ps.udp = $("#opt-udp").checked;
  opts.port_scanner = ps;
  return opts;
}

/* ---------- lancement ---------- */
$("#run").addEventListener("click", startScan);
$("#cancel").addEventListener("click", () => {
  if (currentJob) fetch("/scan/cancel/" + currentJob, { method: "POST" });
});

async function startScan() {
  const target = $("#target").value.trim();
  const modules = $$("#modules input:checked").map(c => c.value);
  if (!target) return alert("Entrez une cible.");
  if (!modules.length) return alert("Sélectionnez au moins un module.");

  $("#results-panel").hidden = false;
  $("#report-actions").hidden = true;
  $("#findings").innerHTML = "";
  $("#console").innerHTML = "";
  $("#scoreboard").innerHTML = '<div class="score-meta"><h3>Analyse en cours…</h3></div>';
  $("#run").disabled = true;
  $("#cancel").hidden = false;
  setProgress(0, "Démarrage…");
  $("#results-panel").scrollIntoView({ behavior: "smooth" });

  let resp;
  try {
    resp = await (await fetch("/scan/start", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, modules, options: buildOptions() }),
    })).json();
  } catch (e) { return finish(); }
  if (resp.error) { log(resp.error, "error"); return finish(); }

  currentJob = resp.job_id;
  const es = new EventSource("/scan/stream/" + currentJob);
  const totalRef = { n: modules.length };
  es.onmessage = ev => {
    const d = JSON.parse(ev.data);
    handleEvent(d, totalRef);
    if (d.type === "done" || d.type === "error") { es.close(); finish(); }
  };
  es.onerror = () => { es.close(); finish(); };
}

function handleEvent(d, totalRef) {
  switch (d.type) {
    case "log": log(d.message, d.level); break;
    case "module_start":
      totalRef.n = d.total;
      setProgress(d.index / d.total * 100, `${d.module} (${d.index + 1}/${d.total})`);
      log("» " + d.module, "info");
      break;
    case "module_done":
      setProgress((d.index + 1) / d.total * 100, `${d.module} terminé`);
      break;
    case "done":
      lastResult = d.result;
      renderResult(d.result);
      setProgress(100, "Terminé");
      break;
    case "error":
      log(d.message, "error");
      $("#scoreboard").innerHTML = `<div class="score-meta"><h3 style="color:var(--high)">Erreur</h3><p>${esc(d.message)}</p></div>`;
      break;
  }
}

function finish() {
  $("#run").disabled = false;
  $("#cancel").hidden = true;
  currentJob = null;
}

/* ---------- console ---------- */
function log(msg, level = "info") {
  const c = $("#console");
  const t = new Date().toLocaleTimeString();
  c.insertAdjacentHTML("beforeend", `<div class="line ${level}">[${t}] ${esc(msg)}</div>`);
  c.scrollTop = c.scrollHeight;
}
function setProgress(pct, label) {
  $("#progress").style.width = pct + "%";
  $("#progress-label").textContent = label || "";
}

/* ---------- rendu du résultat ---------- */
function renderResult(data) {
  const r = data.risk || {};
  const counts = r.by_severity || {};
  const badges = Object.keys(SEV).filter(s => counts[s])
    .map(s => `<span class="badge" style="background:${SEV[s].c}">${SEV[s].l} <b>${counts[s]}</b></span>`).join("")
    || `<span class="badge" style="background:var(--ok)">Aucune vulnérabilité</span>`;

  $("#scoreboard").innerHTML = `
    <div class="gauge-wrap">
      ${gauge(r.score || 0, r.color || "#333")}
      <div class="score-grade" style="color:${r.color}">${esc(r.grade || "")} · ${esc(r.level || "")}</div>
    </div>
    <div class="score-meta">
      <h3>Score de risque global</h3>
      <div class="sev-badges">${badges}</div>
      <div class="kpi-row">
        <div class="kpi"><b>${r.vulnerabilities || 0}</b><span>vulnérabilités</span></div>
        <div class="kpi"><b>${r.owasp_covered || 0}/10</b><span>OWASP</span></div>
        <div class="kpi"><b>${(counts.critical || 0) + (counts.high || 0)}</b><span>crit.+élevées</span></div>
        <div class="kpi"><b>${data.duration}s</b><span>durée</span></div>
      </div>
    </div>`;

  // filtres
  const present = Object.keys(SEV).filter(s => counts[s]);
  $("#filters").innerHTML = [`<span class="filter active" data-f="all">Tout (${r.vulnerabilities || 0})</span>`]
    .concat(present.filter(s => s !== "info").map(s =>
      `<span class="filter" data-f="${s}" style="border-color:${SEV[s].c}">${SEV[s].l} (${counts[s]})</span>`)).join("");
  $$(".filter").forEach(f => f.addEventListener("click", () => {
    $$(".filter").forEach(x => x.classList.remove("active"));
    f.classList.add("active"); activeFilter = f.dataset.f; drawFindings(data);
  }));

  activeFilter = "all";
  drawFindings(data);

  if (data.report_html) {
    $("#report-actions").hidden = false;
    $("#open-html").href = "/reports/" + data.report_html;
    $("#open-json").href = "/reports/" + data.report_json;
    if (data.report_pdf) $("#open-pdf").href = "/reports/" + data.report_pdf;
  }
}

function drawFindings(data) {
  const wrap = $("#findings");
  wrap.innerHTML = "";
  (data.results || []).forEach(m => {
    let items = m.findings || [];
    if (activeFilter !== "all") items = items.filter(f => f.severity === activeFilter);
    else items = items.slice().sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
    if (!items.length) {
      // Un module qui a planté ne doit pas disparaître silencieusement.
      if (m.error && activeFilter === "all") {
        const g = document.createElement("div");
        g.className = "module-group";
        g.innerHTML = `<h3>${esc(m.module_name)}</h3>
          <div class="finding" style="border-left-color:var(--high)">
            <div class="finding-head"><span class="sev" style="background:var(--high)">ERREUR</span>
              <strong>Le module a échoué</strong></div>
            <pre>${esc(m.error)}</pre>
          </div>`;
        wrap.appendChild(g);
      }
      return;
    }
    const g = document.createElement("div");
    g.className = "module-group";
    g.innerHTML = `<h3>${esc(m.module_name)}</h3>` + items.map(card).join("");
    wrap.appendChild(g);
  });
  if (!wrap.innerHTML) wrap.innerHTML = "<p style='color:var(--muted)'>Aucune vulnérabilité pour ce filtre.</p>";
}

function sevRank(s) { return ["critical", "high", "medium", "low", "info"].indexOf(s); }

function card(f) {
  const s = SEV[f.severity] || SEV.info;
  let tags = "";
  if (f.owasp) tags += `<span class="tag tag-owasp">${esc(f.owasp)} ${esc(f.owasp_name || "")}</span>`;
  if (f.cwe) tags += `<span class="tag tag-cwe">${esc(f.cwe)}</span>`;
  if (f.cvss) tags += `<span class="tag tag-cvss">CVSS ${f.cvss}</span>`;
  const loc = f.url ? `<div class="loc">↳ ${esc(f.url)}${f.parameter ? " · param. " + esc(f.parameter) : ""}</div>` : "";
  return `<div class="finding" style="border-left-color:${s.c}">
    <div class="finding-head"><span class="sev" style="background:${s.c}">${s.l}</span>
      <strong>${esc(f.title)}</strong></div>
    ${tags ? `<div class="tags">${tags}</div>` : ""}
    ${loc}
    ${f.description ? `<p>${esc(f.description)}</p>` : ""}
    ${f.evidence ? `<pre>${esc(f.evidence)}</pre>` : ""}
    ${f.recommendation ? `<p class="reco"><b>Recommandation :</b> ${esc(f.recommendation)}</p>` : ""}
  </div>`;
}

function gauge(score, color) {
  const r = 52, c = 2 * Math.PI * r, off = c * (1 - score / 100);
  return `<svg viewBox="0 0 130 130" width="130" height="130">
    <circle cx="65" cy="65" r="${r}" fill="none" stroke="#e8eaef" stroke-width="12"/>
    <circle cx="65" cy="65" r="${r}" fill="none" stroke="${color}" stroke-width="12" stroke-linecap="round"
      stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" transform="rotate(-90 65 65)"/>
    <text x="65" y="72" text-anchor="middle" font-size="30" font-weight="800" fill="${color}">${(+score).toFixed(0)}</text>
  </svg>`;
}
