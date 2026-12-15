"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

const SEV = {
  critical: { l: "Critique", group: "Critiques", c: "#dd0735" },
  high:     { l: "Élevé",    group: "Élevées",   c: "#f0661a" },
  medium:   { l: "Moyen",    group: "Moyennes",  c: "#e8a20c" },
  low:      { l: "Faible",   group: "Faibles",   c: "#556575" },
  info:     { l: "Info",     group: "Informatifs", c: "#8a94a0" },
};
// Couleur de la note globale (recalculée ici pour que les anciens rapports
// s'affichent avec la palette actuelle) : c = aplat, ink = texte.
const GRADE = {
  A: { c: "#2b8a4f", ink: "#217a43" }, B: { c: "#556575", ink: "#3f4d5c" },
  C: { c: "#e8a20c", ink: "#946600" }, D: { c: "#f0661a", ink: "#c24d0c" },
  E: { c: "#dd0735", ink: "#c10630" },
};
const gradeOf = g => GRADE[g] || { c: "#020a19", ink: "#020a19" };
const MODULES = JSON.parse(document.getElementById("modules-data").textContent);
const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const SEV_RISK = ["critical", "high", "medium", "low"];
const URGENCY = { critical: "immédiate", high: "élevée", medium: "à planifier", low: "faible" };
const EFFORT = { rapide: { n: 1, l: "rapide" }, moderee: { n: 2, l: "modérée" }, lourde: { n: 3, l: "lourde" } };

const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const icon = (id, cls = "ico") => `<svg class="${cls}"><use href="#i-${id}"/></svg>`;
const fmtDate = iso => {
  const d = new Date(iso);
  if (isNaN(d)) return esc(iso || "");
  return d.toLocaleDateString("fr-FR") + " " + d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
};
const sevCount = (bs, keys = SEV_RISK) => keys.reduce((a, k) => a + (bs?.[k] || 0), 0);

let currentJob = null;
let activeFilter = "all";

/* =====================================================================
   Sélection des attaques
   ===================================================================== */
const PRESETS = {
  full: () => true,
  web: t => /OWASP|Reconnaissance|Authentification|Encha/i.test(t.dataset.cat),
  network: t => /seau/i.test(t.dataset.cat),
  fast: t => ["web_recon", "injection_scanner", "owasp_scanner", "csrf_audit"].includes(t.dataset.name),
  none: () => false,
};
const tiles = () => $$("#modules .mtile");

function updateSelection() {
  const on = tiles().filter(t => t.querySelector("input").checked);
  $("#sel-n").textContent = on.length;
  $("#recap-n").textContent = on.length;
  $("#recap-cats").textContent = new Set(on.map(t => t.dataset.cat)).size || "-";
  // le profil actif est celui qui correspond exactement à la sélection courante
  $$("[data-preset]").forEach(b => {
    const f = PRESETS[b.dataset.preset];
    b.classList.toggle("on", tiles().every(t => t.querySelector("input").checked === f(t)));
  });
}
$$("[data-preset]").forEach(b => b.addEventListener("click", () => {
  const f = PRESETS[b.dataset.preset];
  tiles().forEach(t => { t.querySelector("input").checked = f(t); });
  updateSelection();
}));
$("#modules").addEventListener("change", e => { updateSelection(); syncDrawer(); });
updateSelection();

/* =====================================================================
   Panneau de détail : un clic sur une tuile montre ce que fait l'attaque.
   La case à cocher, elle, ajoute ou retire l'attaque de l'analyse.
   ===================================================================== */
let openModule = null;
const tileOf = name => $(`#modules .mtile[data-name="${CSS.escape(name)}"]`);

function openDrawer(name) {
  const m = MODULES.find(x => x.name === name);
  if (!m) return;
  openModule = name;
  tiles().forEach(t => t.classList.toggle("open", t.dataset.name === name));
  $("#dr-icon").innerHTML = icon(m.icon);
  $("#dr-title").textContent = m.label;
  $("#dr-name").textContent = m.name;
  $("#dr-cat").textContent = m.category;
  $("#dr-impact").textContent = m.impact || "-";
  $("#dr-how").textContent = m.how;
  $("#dr-count").textContent = m.detects.length ? `(${m.detects.length})` : "";
  $("#dr-detects").innerHTML = m.detects.map(d => `
    <li class="sev-${esc(d.severity)}"><i></i><span>${esc(d.label)}</span>
      <span class="det-ow">${esc(d.owasp)}</span><span class="sv">${(SEV[d.severity] || SEV.info).l}</span></li>`).join("");
  syncDrawer();
  $("#scrim").hidden = false;
  $("#drawer").classList.add("open");
  $("#drawer").setAttribute("aria-hidden", "false");
  $("#dr-close").focus();
}
function closeDrawer() {
  if (!openModule) return;
  const t = tileOf(openModule);
  openModule = null;
  tiles().forEach(x => x.classList.remove("open"));
  $("#drawer").classList.remove("open");
  $("#drawer").setAttribute("aria-hidden", "true");
  $("#scrim").hidden = true;
  if (t) t.focus();
}
function syncDrawer() {
  if (!openModule) return;
  const on = tileOf(openModule).querySelector("input").checked;
  const b = $("#dr-toggle");
  b.textContent = on ? "Retirer de l'analyse" : "Ajouter à l'analyse";
  b.classList.toggle("is-on", on);
}
tiles().forEach(t => {
  t.addEventListener("click", e => { if (!e.target.closest(".mt-check")) openDrawer(t.dataset.name); });
  t.addEventListener("keydown", e => {
    if (e.target === t && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDrawer(t.dataset.name); }
  });
});
$("#dr-toggle").addEventListener("click", () => {
  const c = tileOf(openModule).querySelector("input");
  c.checked = !c.checked;
  updateSelection(); syncDrawer();
});
$("#dr-close").addEventListener("click", closeDrawer);
$("#scrim").addEventListener("click", closeDrawer);
document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

/* =====================================================================
   Navigation
   ===================================================================== */
const VIEWS = {
  analyse: ["Tableau de bord", "Simulation d'attaques, enchaînement et score de risque global"],
  rapports: ["Rapports", "Historique des analyses et téléchargement des rapports"],
};
function showView(v) {
  $$(".nav-item").forEach(x => x.classList.toggle("active", x.dataset.view === v));
  $("#view-analyse").hidden = v !== "analyse";
  $("#view-rapports").hidden = v !== "rapports";
  $("#view-title").textContent = VIEWS[v][0];
  $("#view-sub").textContent = VIEWS[v][1];
  window.scrollTo(0, 0);
  loadHistory();
}
$$("[data-view]").forEach(n => n.addEventListener("click", e => { e.preventDefault(); showView(n.dataset.view); }));
$$("[data-goto]").forEach(n => n.addEventListener("click", e => { e.preventDefault(); showView(n.dataset.goto); }));

$$(".tab").forEach(t => t.addEventListener("click", () => {
  $$(".tab").forEach(x => x.classList.toggle("active", x === t));
  $$(".tab-pane").forEach(x => x.classList.remove("active"));
  $("#tab-" + t.dataset.tab).classList.add("active");
  $("#filters").hidden = t.dataset.tab !== "findings";
}));

function setStatus(state, text) {
  const s = $("#status");
  s.dataset.state = state;
  s.querySelector("span").textContent = text;
}

/* =====================================================================
   Historique : vue d'ensemble, analyses récentes, table des rapports
   ===================================================================== */
async function loadHistory() {
  let scans = [];
  try { scans = await (await fetch("/api/history")).json(); } catch (e) { /* hors ligne */ }
  renderOverview(scans);
  renderRecent(scans.slice(0, 5));
  renderReportsTable(scans);
}

function sevBar(bs) {
  const total = sevCount(bs);
  if (!total) return `<div class="sevbar"></div>`;
  return `<div class="sevbar">${SEV_RISK.filter(k => bs[k]).map(k =>
    `<span style="width:${(bs[k] / total * 100).toFixed(2)}%;background:${SEV[k].c}" title="${SEV[k].group} : ${bs[k]}"></span>`).join("")}</div>`;
}

function renderOverview(scans) {
  const last = scans[0];
  if (!last) {
    $("#overview").innerHTML = `
      <div class="stat stat-hero"><div>
        <div class="stat-label">Dernière analyse</div>
        <div class="stat-value">-</div>
        <div class="stat-sub">Aucune analyse pour l'instant. Choisissez les attaques puis lancez.</div>
      </div></div>
      <div class="stat"><div class="stat-label">Vulnérabilités</div><div class="stat-value">-</div></div>
      <div class="stat"><div class="stat-label">Critiques + élevées</div><div class="stat-value">-</div></div>
      <div class="stat"><div class="stat-label">Analyses réalisées</div><div class="stat-value">0</div></div>`;
    return;
  }
  const bs = last.by_severity || {};
  const ch = (bs.critical || 0) + (bs.high || 0);
  const g = gradeOf(last.grade);
  $("#overview").innerHTML = `
    <div class="stat stat-hero">
      ${gauge(last.score, g.c, "#e4e8eb", "#020a19", 88)}
      <div>
        <div class="stat-label">Dernière analyse</div>
        <div class="stat-value">${(+last.score).toFixed(0)}<small> / 100</small></div>
        <div class="grade" style="color:${g.ink}">Note ${esc(last.grade)} · ${esc(last.level)}</div>
        <div class="stat-sub">${esc(last.target)} · ${fmtDate(last.date)}</div>
      </div>
    </div>
    <div class="stat">
      <div class="stat-label">Vulnérabilités détectées</div>
      <div class="stat-value">${last.vulns}</div>
      ${sevBar(bs)}
      <div class="sevlegend">${SEV_RISK.filter(k => bs[k]).map(k => `<span class="sev-${k}"><i></i>${bs[k]} ${SEV[k].group.toLowerCase()}</span>`).join("")}</div>
    </div>
    <div class="stat">
      <div class="stat-label">Critiques + élevées</div>
      <div class="stat-value">${ch}</div>
      <div class="stat-sub">${ch ? "À corriger en priorité" : "Rien d'urgent"}</div>
      <div class="stat-sub">OWASP couvert : <b>${last.owasp_covered}/10</b></div>
    </div>
    <div class="stat">
      <div class="stat-label">Analyses réalisées</div>
      <div class="stat-value">${scans.length}</div>
      <div class="stat-sub">Cibles distinctes : <b>${new Set(scans.map(s => s.target)).size}</b></div>
      <div class="stat-sub">Durée moyenne : <b>${(scans.reduce((a, s) => a + (+s.duration || 0), 0) / scans.length).toFixed(1)} s</b></div>
    </div>`;
}

function scoreSq(s) {
  return `<span class="score-sq" style="--sc:${gradeOf(s.grade).c}" title="Score de risque, note ${esc(s.grade)}">${(+s.score).toFixed(0)}</span>`;
}

function renderRecent(scans) {
  $("#recent-list").innerHTML = scans.length ? scans.map(s => `
    <li>
      ${scoreSq(s)}
      <div class="rc-main"><b>${esc(s.target)}</b><span>${fmtDate(s.date)} · ${s.vulns} vuln.</span></div>
      ${s.pdf ? `<a class="icon-link" href="/reports/${encodeURIComponent(s.pdf)}?dl=1" download title="Télécharger le PDF">${icon("down")}</a>` : ""}
    </li>`).join("") : `<li class="empty">Les analyses apparaîtront ici.</li>`;
}

function renderReportsTable(scans) {
  $("#reports-count").textContent = scans.length ? `${scans.length} analyse${scans.length > 1 ? "s" : ""}` : "";
  $("#reports-body").innerHTML = scans.length ? scans.map(s => {
    const bs = s.by_severity || {};
    const ch = (bs.critical || 0) + (bs.high || 0);
    return `<tr>
      <td>${fmtDate(s.date)}</td>
      <td class="mono">${esc(s.target)}</td>
      <td>${scoreSq(s)}</td>
      <td><b>${s.vulns}</b>${ch ? ` <span class="crit-n">dont ${ch} crit./élev.</span>` : ""}</td>
      <td>${sevBar(bs)}</td>
      <td>${s.duration ?? "-"} s</td>
      <td class="r"><div class="links">
        ${s.pdf ? `<a class="btn-primary btn-sm" href="/reports/${encodeURIComponent(s.pdf)}?dl=1" download>${icon("down")}PDF</a>` : ""}
        ${s.html ? `<a class="btn-ghost btn-sm" href="/reports/${encodeURIComponent(s.html)}" target="_blank" rel="noopener">Web</a>` : ""}
        <a class="btn-ghost btn-sm" href="/reports/${encodeURIComponent(s.json)}?dl=1" download>JSON</a>
      </div></td>
    </tr>`;
  }).join("") : `<tr><td colspan="7" class="empty">Aucun rapport pour l'instant.</td></tr>`;
}

/* =====================================================================
   Lancement et suivi en direct
   ===================================================================== */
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

$("#run").addEventListener("click", startScan);
$("#target").addEventListener("keydown", e => { if (e.key === "Enter") startScan(); });
$("#cancel").addEventListener("click", () => {
  if (currentJob) fetch("/scan/cancel/" + currentJob, { method: "POST" });
});

let liveVulns = 0;
async function startScan() {
  if (currentJob) return;
  const target = $("#target").value.trim();
  const chosen = tiles().filter(t => t.querySelector("input").checked);
  if (!target) { $("#target").focus(); return; }
  if (!chosen.length) return alert("Sélectionnez au moins une attaque.");

  liveVulns = 0;
  $("#results-panel").hidden = false;
  $("#report-actions").hidden = true;
  $("#charts").hidden = true;
  $("#summary").innerHTML = "";
  $("#filters").innerHTML = "";
  $("#findings").innerHTML = "<p class='empty'>Les vulnérabilités s'afficheront à la fin de l'analyse.</p>";
  $("#console").innerHTML = "";
  $("#run-title").textContent = "Analyse en cours";
  $("#run-meta").textContent = target;
  $("#pipeline").innerHTML = chosen.map(t => `
    <li data-m="${esc(t.dataset.name)}"><span class="st"></span>
      <span class="nm">${esc(t.querySelector(".mt-label").textContent)}</span><span class="ct">en attente</span></li>`).join("");
  $("#run").disabled = true;
  $("#cancel").hidden = false;
  setStatus("running", "Analyse en cours");
  setProgress(0);
  $("#results-panel").scrollIntoView({ behavior: "smooth", block: "start" });

  let resp;
  try {
    resp = await (await fetch("/scan/start", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, modules: chosen.map(t => t.dataset.name), options: buildOptions() }),
    })).json();
  } catch (e) { log(String(e), "error"); return finish("error"); }
  if (resp.error) { log(resp.error, "error"); return finish("error"); }

  currentJob = resp.job_id;
  const es = new EventSource("/scan/stream/" + currentJob);
  es.onmessage = ev => {
    const d = JSON.parse(ev.data);
    handleEvent(d, target);
    if (d.type === "done" || d.type === "error") { es.close(); finish(d.type === "done" ? "done" : "error"); }
  };
  es.onerror = () => { es.close(); finish("error"); };
}

function pipe(name) { return $(`#pipeline li[data-m="${CSS.escape(name)}"]`); }

function handleEvent(d, target) {
  switch (d.type) {
    case "log": log(d.message, d.level); break;
    case "module_start": {
      setProgress(d.index / d.total * 100);
      const li = pipe(d.module);
      if (li) { li.className = "running"; li.querySelector(".ct").textContent = "en cours"; }
      break;
    }
    case "module_done": {
      setProgress((d.index + 1) / d.total * 100);
      const res = d.result || {};
      const n = (res.findings || []).filter(f => f.severity !== "info").length;
      liveVulns += n;
      $("#run-meta").textContent = `${target} · ${liveVulns} vulnérabilité${liveVulns > 1 ? "s" : ""} trouvée${liveVulns > 1 ? "s" : ""}`;
      const li = pipe(d.module);
      if (li) {
        li.className = res.error ? "failed" : "done";
        li.querySelector(".st").innerHTML = res.error ? "" : icon("check");
        li.querySelector(".ct").textContent = res.error ? "échec" : `${n} vuln.`;
      }
      break;
    }
    case "done":
      setProgress(100);
      $("#run-title").textContent = "Analyse terminée";
      renderResult(d.result);
      loadHistory();
      break;
    case "error":
      log(d.message, "error");
      $("#run-title").textContent = "Analyse interrompue";
      $("#findings").innerHTML = `<div class="vuln sev-high"><div class="vuln-head"><span class="vuln-sev">Erreur</span>
        <h4 class="vuln-title">${esc(d.message)}</h4></div></div>`;
      break;
  }
}

function finish(state) {
  $("#run").disabled = false;
  $("#cancel").hidden = true;
  currentJob = null;
  if (state === "error") setStatus("error", "Erreur");
  else setStatus("idle", "Analyse terminée");
}

function log(msg, level = "info") {
  const c = $("#console");
  const t = new Date().toLocaleTimeString("fr-FR");
  c.insertAdjacentHTML("beforeend", `<div class="line ${level}">[${t}] ${esc(msg)}</div>`);
  c.scrollTop = c.scrollHeight;
}
function setProgress(pct) { $("#progress").style.width = pct + "%"; }

/* =====================================================================
   Résultats
   ===================================================================== */
function renderResult(data) {
  const r = data.risk || {};
  const counts = r.by_severity || {};
  const total = r.vulnerabilities || 0;
  const g = gradeOf(r.grade);
  const ch = (counts.critical || 0) + (counts.high || 0);

  $("#summary").innerHTML = `
    <div class="tile tile-score">
      ${gauge(r.score || 0, g.c, "#e4e8eb", "#020a19", 92)}
      <div class="score-txt">
        <div class="score-line">Score de risque global</div>
        <div class="score-num">${(+(r.score || 0)).toFixed(0)}<small> / 100</small></div>
        <div class="score-grade" style="color:${g.ink}">Note ${esc(r.grade || "")} · ${esc(r.level || "")}</div>
      </div>
    </div>
    <div class="tile"><b>${total}</b><span>Vulnérabilités</span></div>
    <div class="tile crit"><b>${ch}</b><span>Critiques + élevées</span></div>
    <div class="tile"><b>${r.owasp_covered || 0}<small style="font-size:1rem">/10</small></b><span>Catégories OWASP</span></div>
    <div class="tile"><b>${data.duration}<small style="font-size:1rem"> s</small></b><span>Durée de l'analyse</span></div>`;

  // répartition par gravité
  const max = Math.max(1, ...SEV_RISK.map(k => counts[k] || 0));
  $("#sev-chart").innerHTML = SEV_RISK.map(k => `
    <div class="hbar sev-${k}"><span class="hb-l">${SEV[k].group}</span>
      <span class="hb-t"><span style="width:${((counts[k] || 0) / max * 100).toFixed(1)}%"></span></span>
      <span class="hb-n">${counts[k] || 0}</span></div>`).join("");

  // couverture OWASP
  const ow = r.by_owasp || {};
  $("#owasp-meta").textContent = `${r.owasp_covered || 0} catégories touchées`;
  $("#owasp-grid").innerHTML = Object.keys(ow).sort().map(code => {
    const o = ow[code];
    const hit = o.count > 0 && SEV[o.max];
    return `<div class="ow${hit ? " hit sev-" + o.max : ""}" title="${esc(o.name)}">
      <span class="ow-code">${esc(code)}</span><span class="ow-name">${esc(o.name)}</span><span class="ow-n">${o.count}</span></div>`;
  }).join("");
  $("#charts").hidden = false;

  // filtres par gravité
  const fb = [`<button class="fbtn active" data-f="all">Toutes <b>${total}</b></button>`];
  SEV_RISK.forEach(s => {
    const n = counts[s] || 0;
    fb.push(`<button class="fbtn sev-${s}" data-f="${s}"${n ? "" : " disabled"}><i></i>${SEV[s].group} <b>${n}</b></button>`);
  });
  $("#filters").innerHTML = fb.join("");
  $$("#filters .fbtn").forEach(b => b.addEventListener("click", () => {
    activeFilter = b.dataset.f;
    $$("#filters .fbtn").forEach(x => x.classList.toggle("active", x === b));
    drawFindings(data);
  }));
  activeFilter = "all";
  drawFindings(data);

  if (data.report_html) {
    $("#report-actions").hidden = false;
    $("#open-html").href = "/reports/" + data.report_html;
    $("#open-json").href = "/reports/" + data.report_json + "?dl=1";
    if (data.report_pdf) $("#open-pdf").href = "/reports/" + data.report_pdf + "?dl=1";
  }
}

function drawFindings(data) {
  const wrap = $("#findings");
  wrap.innerHTML = "";
  const all = [], errors = [];
  (data.results || []).forEach(m => {
    if (m.error) errors.push(m);
    (m.findings || []).forEach(f => all.push({ ...f, _module: m.module_name }));
  });

  SEV_ORDER.forEach(sev => {
    if (activeFilter !== "all" && activeFilter !== sev) return;
    const items = all.filter(f => f.severity === sev).sort((a, b) => (b.cvss || 0) - (a.cvss || 0));
    if (!items.length) return;
    const g = document.createElement("div");
    g.className = "triage-group sev-" + sev;
    g.innerHTML = `<h3 class="triage-head"><span class="tick"></span>${SEV[sev].group} <span class="n">${items.length}</span></h3>`
      + items.map(card).join("");
    wrap.appendChild(g);
  });

  if (activeFilter === "all") errors.forEach(m => {
    const g = document.createElement("div");
    g.className = "triage-group sev-high";
    g.innerHTML = `<div class="vuln"><div class="vuln-head"><span class="vuln-sev">Erreur</span>
      <h4 class="vuln-title">${esc(m.module_name)} a échoué</h4></div><pre>${esc(m.error)}</pre></div>`;
    wrap.appendChild(g);
  });
  if (!wrap.innerHTML) wrap.innerHTML = "<p class='empty'>Aucune vulnérabilité pour ce filtre.</p>";
}

function card(f) {
  const sev = f.severity;
  const sig = [];
  if (URGENCY[sev]) sig.push(`<span class="sig sig-urgency">Urgence <b>${URGENCY[sev]}</b></span>`);
  const eff = EFFORT[f.effort];
  if (eff) sig.push(`<span class="sig">Correctif <span class="effort-meter e${eff.n}"><i></i><i></i><i></i></span> <b>${eff.l}</b></span>`);
  const refs = [];
  if (f.owasp) refs.push(esc(f.owasp + (f.owasp_name ? " " + f.owasp_name : "")));
  if (f.cwe) refs.push(esc(f.cwe));
  if (refs.length) sig.push(`<span class="sig sig-ref">${refs.join(" · ")}</span>`);
  if (f._module) sig.push(`<span class="sig sig-src">${esc(f._module)}</span>`);

  const loc = f.url ? `<div class="vuln-loc">${esc(f.url)}${f.parameter ? "  ·  paramètre : " + esc(f.parameter) : ""}</div>` : "";
  const proof = (f.evidence || loc)
    ? `<details class="vuln-proof"><summary>Preuve technique</summary>${loc}${f.evidence ? `<pre>${esc(f.evidence)}</pre>` : ""}</details>` : "";

  return `<article class="vuln sev-${sev}">
    <div class="vuln-head">
      <span class="vuln-sev">${(SEV[sev] || SEV.info).l}</span>
      <h4 class="vuln-title">${esc(f.title)}</h4>
      ${f.cvss ? `<span class="vuln-cvss">CVSS ${f.cvss}</span>` : ""}
    </div>
    ${sig.length ? `<div class="vuln-signals">${sig.join("")}</div>` : ""}
    ${f.description ? `<p class="vuln-desc">${esc(f.description)}</p>` : ""}
    ${f.recommendation ? `<div class="vuln-fix"><span class="fix-label">Remédiation</span><p>${esc(f.recommendation)}</p></div>` : ""}
    ${proof}
  </article>`;
}

function gauge(score, color, track, text, size) {
  const r = 46, c = 2 * Math.PI * r, off = c * (1 - Math.min(100, Math.max(0, score)) / 100);
  return `<svg viewBox="0 0 116 116" width="${size}" height="${size}" style="flex:none">
    <circle cx="58" cy="58" r="${r}" fill="none" stroke="${track}" stroke-width="10"/>
    <circle cx="58" cy="58" r="${r}" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="butt"
      stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" transform="rotate(-90 58 58)"/>
    <text x="58" y="67" text-anchor="middle" font-size="28" font-weight="600" fill="${text}" font-family="Hanken Grotesk,Segoe UI,Arial,sans-serif">${(+score).toFixed(0)}</text>
  </svg>`;
}

loadHistory();
