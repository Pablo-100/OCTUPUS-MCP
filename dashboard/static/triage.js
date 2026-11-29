/* ====================================================================
   OCTUPUS MCP — vue Triage (poste de l'analyste SOC)
   File d'alertes classee, detail expliquant le classement, gestes de
   l'analyste (prise en charge, verdict, approbation d'une reponse),
   note de ticket et releve de poste. Aucune bibliotheque externe.
   ==================================================================== */
(function () {
  "use strict";

  const $  = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const T  = (k, v) => window.I18N.t(k, v);
  const P  = () => window.OctupusPro;
  // Toute valeur venue du serveur est soit echappee (esc), soit forcee en nombre (num).
  const num = (x) => (Number(x) || 0);
  const esc = (s) => String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  const COULEUR = {
    escalate: "#ff4757", investigate: "#ff8c42", review: "#ffb800",
    likely_false_positive: "#00e5a0"
  };
  const BANDES = {
    benin: "#00e5a0", suspect_faible: "#00d4ff", suspect: "#ffb800",
    probablement_malveillant: "#ff8c42", malveillant_confirme: "#ff4757",
    indetermine: "#60738f"
  };

  const etat = { vue: "open", id: null, derniere: null, minuterie: null };

  // ------------------------------------------------------------------
  // Appels : jeton (deploiement distant) et nom d'analyste
  // ------------------------------------------------------------------
  function stocke(cle, valeur, session) {
    try {
      const s = session ? sessionStorage : localStorage;
      if (valeur === undefined) return s.getItem(cle) || "";
      s.setItem(cle, valeur);
    } catch (e) { /* stockage indisponible : on fonctionne sans */ }
    return "";
  }

  async function api(route, corps, methode, essai) {
    const entetes = { "Content-Type": "application/json" };
    const nom = stocke("octupus.analyste");
    if (nom) entetes["X-Analyst"] = nom;
    const jeton = stocke("octupus.jeton", undefined, true);
    if (jeton) entetes["Authorization"] = "Bearer " + jeton;
    const opt = { method: methode || (corps ? "POST" : "GET"), headers: entetes };
    if (corps) opt.body = JSON.stringify(corps);
    const r = await fetch(route, opt);
    if (r.status === 401 && !essai) {
      const saisi = window.prompt(T("tr.tokenAsk"));
      if (saisi) {
        stocke("octupus.jeton", saisi.trim(), true);
        return api(route, corps, methode, true);
      }
    }
    const type = r.headers.get("content-type") || "";
    const d = type.includes("json") ? await r.json().catch(() => ({}))
                                    : { text: await r.text() };
    return { ok: r.ok, status: r.status, data: d };
  }

  // ------------------------------------------------------------------
  // Aides d'affichage
  // ------------------------------------------------------------------
  function age(ts) {
    const s = Math.max(0, Date.now() / 1000 - Number(ts || 0));
    if (s < 90) return Math.round(s) + "s";
    if (s < 5400) return Math.round(s / 60) + "m";
    if (s < 129600) return Math.round(s / 3600) + "h";
    return Math.round(s / 86400) + "d";
  }

  const puceDecision = (d) =>
    `<span class="tr-decision" style="--c:${COULEUR[d] || "#60738f"}">${esc(T("tr.d." + d))}</span>`;

  const badgePriorite = (p, d) =>
    `<span class="tr-prio" style="--c:${COULEUR[d] || "#60738f"}">${Math.round(num(p))}</span>`;

  const raison = (r) => esc(r[window.I18N.lang] || r.en || "");

  // ------------------------------------------------------------------
  // File
  // ------------------------------------------------------------------
  function rendreStats(c) {
    $("#tr-stats").innerHTML = `
      <div class="vif"><b style="color:#ff8c42">${num(c.open)}</b><span>${esc(T("tr.stat.open"))}</span></div>
      <div class="vif"><b style="color:#00e5a0">${num(c.noise)}</b><span>${esc(T("tr.stat.noise"))}</span></div>
      <div class="vif"><b style="color:#a855f7">${num(c.pending_actions)}</b><span>${esc(T("tr.stat.actions"))}</span></div>`;
    $$("[data-tr-vue]").forEach(b => {
      b.classList.toggle("actif", b.dataset.trVue === etat.vue);
      const n = c[b.dataset.trVue];
      const badge = $(".tr-n", b);
      if (badge) badge.textContent = n == null ? "" : String(num(n));
    });
  }

  function rendreFile(items) {
    const zone = $("#tr-file");
    if (!items.length) {
      zone.innerHTML = `<p class="tr-vide">${esc(T("tr.empty." + etat.vue))}</p>`;
      return;
    }
    zone.innerHTML = items.map(a => {
      const pire = a.worst
        ? `<span class="tr-pire" style="color:${BANDES[a.worst.band] || "#60738f"}">${esc(a.worst.value)} · ${Math.round(num(a.worst.score))}</span>`
        : `<span class="tr-pire tr-sans">${esc(T("tr.noInd"))}</span>`;
      const actif = a.asset && (a.asset.name || a.asset.ip) ? esc(a.asset.name || a.asset.ip) : "";
      return `
      <button type="button" class="tr-item${a.id === etat.id ? " choisi" : ""}" data-tr-ouvrir="${esc(a.id)}">
        ${badgePriorite(a.priority, a.decision)}
        <span class="tr-corps">
          <span class="tr-titre">${esc(a.title)}</span>
          <span class="tr-meta">
            ${puceDecision(a.decision || "review")}
            ${pire}
            ${actif ? `<span>${actif}</span>` : ""}
            ${a.occurrences > 1 ? `<span title="${esc(T("tr.repeat"))}">×${num(a.occurrences)}</span>` : ""}
            ${a.rescored ? `<span class="tr-rescore">↑ ${esc(T("tr.rescored"))}</span>` : ""}
            ${a.pending_actions ? `<span class="tr-action">⚑ ${num(a.pending_actions)}</span>` : ""}
            ${a.owner ? `<span class="tr-prop">${esc(a.owner)}</span>` : ""}
          </span>
        </span>
        <span class="tr-age">${esc(age(a.received_at))}</span>
      </button>`;
    }).join("");
  }

  async function charger() {
    const { ok, data } = await api("/api/v1/queue?view=" + etat.vue);
    if (!ok) {
      $("#tr-file").innerHTML = `<p class="tr-vide">${esc(data.error || T("tr.error"))}</p>`;
      return;
    }
    etat.derniere = data.items;
    rendreStats(data.counts);
    rendreFile(data.items);
    // Le detail suit son alerte quand son etat change (nouvelle priorite,
    // verdict d'un collegue), sans ecraser une note en cours de frappe.
    const courant = data.items.find(a => a.id === etat.id);
    const actuelle = $("#tr-detail [data-tr-id]");
    if (courant && actuelle && (Number(actuelle.dataset.trPrio) !== Number(courant.priority)
        || actuelle.dataset.trStatut !== courant.status)
        && !($("#tr-note") && $("#tr-note").value)) {
      ouvrir(etat.id, true);
    }
  }

  // ------------------------------------------------------------------
  // Detail
  // ------------------------------------------------------------------
  function rendreIndicateurs(entrees) {
    if (!entrees.length) return `<p class="tr-vide">${esc(T("tr.noInd"))}</p>`;
    return entrees.map(e => {
      if (e.error) {
        return `<div class="tr-ioc"><code>${esc(e.value)}</code> <span class="tr-sans">${esc(e.error)}</span></div>`;
      }
      const couleur = BANDES[e.band] || "#60738f";
      const marques = [];
      if (e.allowlisted) marques.push(`<span class="tr-marque ok">${esc(T("tr.allowlisted"))}</span>`);
      if (e.watch) marques.push(`<span class="tr-marque ko">${esc(T("tr.watchlisted"))}</span>`);
      if (e.verdict) marques.push(`<span class="tr-marque">${esc(T("tr.prior", { v: T("tr.v." + e.verdict) }))}</span>`);
      if (e.other_alerts) marques.push(`<span class="tr-marque">${esc(T("tr.seen", { n: e.other_alerts }))}</span>`);
      if (e.reused) marques.push(`<span class="tr-marque">${esc(T("tr.reused"))}</span>`);
      return `
      <div class="tr-ioc">
        <div class="tr-ioc-tete">
          <code data-copier="${esc(e.value)}" title="${esc(T("tr.copyHint"))}">${esc(e.value)}</code>
          <span class="tr-type">${esc(e.type)}${e.role ? " · " + esc(e.role) : ""}</span>
          <span class="tr-score" style="--c:${couleur}">${Math.round(num(e.score))}</span>
          <span class="tr-bande" style="color:${couleur}">${esc(T("band." + (e.band || "indetermine")))}</span>
        </div>
        <div class="tr-ioc-corps">
          <span>${esc(T("tr.confidence"))} ${Math.round(num(e.confidence) * 100)}%</span>
          <span>${num(e.sources_responding)}/${num(e.sources_total)} ${esc(T("tr.sources"))}</span>
          <span class="tr-tlp">${esc(e.tlp)}</span>
          ${(e.mitre || []).map(t => `<span class="tr-mitre">${esc(t)}</span>`).join("")}
          ${(e.families || []).map(f => `<span class="tr-famille">${esc(f)}</span>`).join("")}
        </div>
        ${(e.evidence || []).map(p => `<p class="tr-preuve">${esc(p)}</p>`).join("")}
        ${marques.length ? `<div class="tr-marques">${marques.join("")}</div>` : ""}
      </div>`;
    }).join("");
  }

  function rendreActions(actions) {
    if (!actions.length) return "";
    const lignes = actions.map(a => {
      const boutons = a.status === "proposed"
        ? `<button type="button" class="bouton-secondaire" data-tr-act="approve" data-aid="${esc(a.id)}">${esc(T("tr.approve"))}</button>
           <button type="button" class="bouton-fantome" data-tr-act="reject" data-aid="${esc(a.id)}">${esc(T("tr.reject"))}</button>`
        : `<span class="tr-marque">${esc(T("tr.s." + a.status))}${a.decided_by ? " · " + esc(a.decided_by) : ""}</span>`;
      return `<div class="tr-ligne-action">
        <span><b>${esc(T("tr.a." + a.kind))}</b> <code>${esc(a.target)}</code> <span class="tr-sans">score ${Math.round(num(a.score))}</span></span>
        <span class="tr-boutons">${boutons}</span></div>`;
    }).join("");
    return `<section class="tr-bloc"><h3>${esc(T("tr.actions"))}</h3>
      <p class="tr-aide">${esc(T("tr.actionsHelp"))}</p>${lignes}</section>`;
  }

  function rendreDetail(a) {
    const ferme = a.status === "closed";
    const evenements = (a.events || []).slice().reverse().slice(0, 12).map(ev =>
      `<li><time>${esc((ev.at || "").replace("T", " ").slice(0, 16))}</time> <b>${esc(ev.actor)}</b> ${esc(ev.type)} ${esc(ev.text)}</li>`).join("");
    const notes = (a.notes || []).map(n =>
      `<li><time>${esc((n.at || "").replace("T", " ").slice(0, 16))}</time> <b>${esc(n.actor)}</b> ${esc(n.text)}</li>`).join("");
    const interne = (a.internal_context || []).map(i =>
      `<span class="tr-marque">${esc(i.value)} · ${esc(i.role)}</span>`).join("");
    const regle = a.rule || {};
    const actif = a.asset || {};

    $("#tr-detail").innerHTML = `
    <article data-tr-id="${esc(a.id)}" data-tr-prio="${num(a.priority)}" data-tr-statut="${esc(a.status)}">
      <header class="tr-d-tete">
        ${badgePriorite(a.priority, a.decision)}
        <div>
          <h2>${esc(a.title)}</h2>
          <p class="tr-meta">
            ${puceDecision(a.decision || "review")}
            <span class="tr-tlp">${esc(a.tlp)}</span>
            <span>${esc(a.source)}</span>
            ${actif.name || actif.ip ? `<span>${esc(actif.name || "")} ${esc(actif.ip || "")}</span>` : ""}
            ${regle.id ? `<span>${esc(T("tr.rule"))} ${esc(regle.id)} · ${num(regle.level)}/15</span>` : ""}
            ${a.occurrences > 1 ? `<span>×${num(a.occurrences)}</span>` : ""}
            ${a.owner ? `<span class="tr-prop">${esc(a.owner)}</span>` : ""}
          </p>
        </div>
      </header>

      <section class="tr-bloc"><h3>${esc(T("tr.why"))}</h3>
        <ul class="tr-raisons">${(a.reasons || []).map(r => `<li>${raison(r)}</li>`).join("")}</ul>
      </section>

      <section class="tr-bloc"><h3>${esc(T("tr.indicators"))}</h3>
        ${rendreIndicateurs(a.enrichment || [])}
        ${a.indicators_dropped ? `<p class="tr-aide">+${num(a.indicators_dropped)}</p>` : ""}
        ${interne ? `<p class="tr-aide">${esc(T("tr.internal"))}</p><div class="tr-marques">${interne}</div>` : ""}
      </section>

      ${rendreActions(a.actions || [])}

      <section class="tr-bloc"><h3>${esc(T("tr.verdict"))}${a.analyst_verdict ? " — " + esc(T("tr.v." + a.analyst_verdict)) : ""}</h3>
        ${ferme ? "" : `
        <div class="tr-verdicts">
          <button type="button" class="bouton-secondaire" data-tr-verdict="true_positive">${esc(T("tr.v.true_positive"))}</button>
          <button type="button" class="bouton-secondaire" data-tr-verdict="false_positive">${esc(T("tr.v.false_positive"))}</button>
          <button type="button" class="bouton-secondaire" data-tr-verdict="benign">${esc(T("tr.v.benign"))}</button>
          <button type="button" class="bouton-fantome" data-tr-verdict="needs_info">${esc(T("tr.v.needs_info"))}</button>
        </div>
        <label class="tr-liste"><span>${esc(T("tr.alsoList"))}</span>
          <select id="tr-liste">
            <option value="">${esc(T("tr.listNone"))}</option>
            <option value="allow">${esc(T("tr.listAllow"))}</option>
            <option value="watch">${esc(T("tr.listWatch"))}</option>
          </select></label>
        <textarea id="tr-note" rows="2" maxlength="2000" placeholder="${esc(T("tr.notePh"))}"></textarea>
        <div class="tr-boutons">
          ${a.owner ? "" : `<button type="button" class="bouton-fantome" data-tr-act="claim">${esc(T("tr.claim"))}</button>`}
          <button type="button" class="bouton-fantome" data-tr-act="addnote">${esc(T("tr.addNote"))}</button>
        </div>`}
        <div class="tr-boutons">
          <button type="button" class="bouton-primaire" data-tr-act="copynote">${esc(T("tr.copyNote"))}</button>
          <button type="button" class="bouton-fantome" data-tr-act="copynote-alt">${esc(T("tr.copyNoteAlt"))}</button>
        </div>
      </section>

      ${notes ? `<section class="tr-bloc"><h3>${esc(T("tr.notes"))}</h3><ul class="tr-journal">${notes}</ul></section>` : ""}
      <section class="tr-bloc"><h3>${esc(T("tr.timeline"))}</h3><ul class="tr-journal">${evenements}</ul></section>
    </article>`;
  }

  async function ouvrir(id, silencieux) {
    etat.id = id;
    const { ok, data } = await api("/api/v1/alerts/" + encodeURIComponent(id));
    if (!ok) { P().toast(data.error || T("tr.error"), "ko"); return; }
    rendreDetail(data);
    if (!silencieux) {
      $$(".tr-item").forEach(b => b.classList.toggle("choisi", b.dataset.trOuvrir === id));
      $("#tr-detail").scrollTop = 0;
    }
  }

  // ------------------------------------------------------------------
  // Gestes
  // ------------------------------------------------------------------
  async function geste(route, corps, succes) {
    const { ok, data } = await api(route, corps);
    if (!ok) {
      P().toast((data.detail || data.error || T("tr.error")), "ko");
      return null;
    }
    if (succes) P().toast(succes, "ok");
    return data;
  }

  async function verdict(valeur) {
    const note = ($("#tr-note") || {}).value || "";
    const liste = ($("#tr-liste") || {}).value || "";
    const d = await geste("/api/v1/alerts/" + encodeURIComponent(etat.id) + "/verdict",
      { verdict: valeur, note: note, list: liste });
    if (!d) return;
    P().toast(T("tr.verdictDone", { n: num(d.reprioritized) }), "ok");
    rendreDetail(d.alert);
    charger();
  }

  async function copierNote(autre) {
    const courante = window.I18N.lang;
    const lang = autre ? (courante === "fr" ? "en" : "fr") : courante;
    const { ok, data } = await api("/api/v1/alerts/" + encodeURIComponent(etat.id)
      + "/note?format=text&lang=" + lang);
    if (ok && data.text) { await P().copier(data.text); P().toast(T("tr.noteCopied"), "ok"); }
  }

  async function clic(ev) {
    const ouvrirBtn = ev.target.closest("[data-tr-ouvrir]");
    if (ouvrirBtn) { ouvrir(ouvrirBtn.dataset.trOuvrir); return; }

    const filtre = ev.target.closest("[data-tr-vue]");
    if (filtre) { etat.vue = filtre.dataset.trVue; etat.id = null;
      $("#tr-detail").innerHTML = `<p class="tr-vide">${esc(T("tr.select"))}</p>`;
      charger(); return; }

    const v = ev.target.closest("[data-tr-verdict]");
    if (v) { verdict(v.dataset.trVerdict); return; }

    const bouton = ev.target.closest("[data-tr-act]");
    if (!bouton) return;
    const act = bouton.dataset.trAct;
    const base = "/api/v1/alerts/" + encodeURIComponent(etat.id);
    if (act === "claim") {
      const d = await geste(base + "/claim", {}, T("tr.claimed"));
      if (d) { rendreDetail(d); charger(); }
    } else if (act === "addnote") {
      const champ = $("#tr-note");
      const d = await geste(base + "/notes", { text: champ.value });
      if (d) { rendreDetail(d); }
    } else if (act === "copynote") { copierNote(false); }
    else if (act === "copynote-alt") { copierNote(true); }
    else if (act === "approve" || act === "reject") {
      const d = await geste("/api/v1/actions/" + encodeURIComponent(bouton.dataset.aid)
        + "/" + act, {}, T(act === "approve" ? "tr.s.executed" : "tr.s.rejected"));
      if (d) { ouvrir(etat.id, true); charger(); }
    }
  }

  // ------------------------------------------------------------------
  // Fenetres : ajout d'alertes, releve de poste
  // ------------------------------------------------------------------
  async function ajouter(ev) {
    ev.preventDefault();
    const texte = $("#tr-texte").value.trim();
    if (!texte) return;
    const tlp = $("#tr-tlp").value;
    const charge = { text: texte, source: "manual",
                     title: T("tr.manualTitle") };
    if (tlp) charge.tlp = tlp;
    const { ok, data } = await api("/api/v1/alerts?wait=0", charge);
    if (!ok) { P().toast(data.detail || data.error || T("tr.error"), "ko"); return; }
    $("#tr-dialogue-ajout").close();
    $("#tr-texte").value = "";
    P().toast(T("tr.added"), "ok");
    etat.vue = "open";
    // Le triage est asynchrone : on laisse un instant avant de relire la file.
    setTimeout(charger, 1500);
    if (data.id) setTimeout(() => ouvrir(data.id), 2500);
  }

  async function ouvrirReleve() {
    const heures = $("#tr-heures").value;
    const { ok, data } = await api("/api/v1/handoff?format=markdown&lang="
      + window.I18N.lang + "&hours=" + encodeURIComponent(heures));
    $("#tr-releve-texte").textContent = ok ? data.text : (data.error || T("tr.error"));
    if (!$("#tr-dialogue-releve").open) $("#tr-dialogue-releve").showModal();
  }

  // ------------------------------------------------------------------
  function demarrer() {
    $("#tr-nom").value = stocke("octupus.analyste");
    $("#tr-nom").addEventListener("change", () =>
      stocke("octupus.analyste", $("#tr-nom").value.trim().slice(0, 40)));

    $("#vue-triage").addEventListener("click", clic);
    $("#tr-btn-ajout").addEventListener("click", () => $("#tr-dialogue-ajout").showModal());
    $("#tr-form-ajout").addEventListener("submit", ajouter);
    $$("[data-tr-fermer]").forEach(b => b.addEventListener("click",
      () => b.closest("dialog").close()));
    $("#tr-btn-releve").addEventListener("click", ouvrirReleve);
    $("#tr-heures").addEventListener("change", ouvrirReleve);
    $("#tr-btn-copier-releve").addEventListener("click",
      () => P().copier($("#tr-releve-texte").textContent));

    $("#tr-detail").innerHTML = `<p class="tr-vide">${esc(T("tr.select"))}</p>`;
    document.addEventListener("octupus:lang", () => {
      if ($("#vue-triage").classList.contains("active")) { charger(); if (etat.id) ouvrir(etat.id, true); }
    });
  }

  // Appelee par app.js a chaque entree dans la vue : charge, puis interroge
  // toutes les 10 s tant que la vue est visible.
  function activer(actif) {
    clearInterval(etat.minuterie);
    if (!actif) return;
    charger();
    etat.minuterie = setInterval(() => {
      if (!document.hidden) charger();
    }, 10000);
  }

  window.OctupusTriage = { demarrer, activer };
})();
