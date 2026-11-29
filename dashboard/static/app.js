/* ====================================================================
   OCTUPUS MCP — tableau de bord
   Zéro bibliothèque externe : DOM natif + Canvas 2D, comme Oktopus SOC.
   ==================================================================== */
(function () {
  "use strict";

  // ---- Palette de sévérité, alignée sur les bandes du correlator -----
  const TEINTES = {
    benin: "#00e5a0", suspect_faible: "#00d4ff", suspect: "#ffb800",
    probablement_malveillant: "#ff8c42", malveillant_confirme: "#ff4757",
    indetermine: "#60738f"
  };
  // Le libelle depend de la langue : il ne peut pas etre fige a la
  // construction de la table, il se relit a chaque rendu.
  const bande = (b) => {
    const cle = TEINTES[b] ? b : "indetermine";
    return { c: TEINTES[cle], t: T("band." + cle) };
  };

  const $  = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const esc = (s) => String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  // Traduction et confort d'usage : deux facades courtes, car elles
  // apparaissent des centaines de fois dans les gabarits ci-dessous.
  const T = (k, v) => window.I18N.t(k, v);
  const P = () => window.OctupusPro;

  let tlpActif = "CLEAR";

  function annonce(txt) { $("#annonce").textContent = txt; }

  // ------------------------------------------------------------------
  // Banniere TLP — la seule information qui reste visible quoi qu'il
  // arrive. Elle est hors de la zone defilante et hors du formulaire :
  // consulter une session ou exporter un bundle STIX sans avoir le
  // niveau de classification sous les yeux n'est pas acceptable.
  // ------------------------------------------------------------------
  function majBandeauTlp() {
    const bandeau = $("#bandeau-tlp");
    if (!bandeau) return;
    const restreint = tlpActif === "AMBER" || tlpActif === "RED";

    bandeau.dataset.niveau = tlpActif;
    $("#marque-tlp").textContent = "TLP:" + tlpActif;
    // La phrase de portee commence par « TLP:XXX — », qui fait doublon
    // avec la marque affichee juste a gauche. On ne duplique pas une cle
    // pour autant : c'est une question d'affichage, reglee a l'affichage.
    $("#portee-tlp").textContent =
      T("tlp." + tlpActif.toLowerCase()).replace(/^TLP:\w+\s*[—-]\s*/, "");
    $("#egress-tlp").textContent = T(restreint ? "tlp.egressOff" : "tlp.egressOn");
    bandeau.setAttribute("aria-label",
      T("tlp.scope") + " : TLP:" + tlpActif);
  }

  // ------------------------------------------------------------------
  // Fond : réseau de nœuds bioluminescent
  // ------------------------------------------------------------------
  function fond() {
    const cv = $("#abysse");
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const ctx = cv.getContext("2d");
    let n = [], w = 0, h = 0, raf;

    function dim() {
      w = cv.width = cv.offsetWidth * devicePixelRatio;
      h = cv.height = cv.offsetHeight * devicePixelRatio;
      const densite = Math.min(52, Math.round((w * h) / (46000 * devicePixelRatio)));
      n = Array.from({ length: densite }, () => ({
        x: Math.random() * w, y: Math.random() * h,
        vx: (Math.random() - .5) * .16 * devicePixelRatio,
        vy: (Math.random() - .5) * .16 * devicePixelRatio,
        r: (Math.random() * 1.5 + .7) * devicePixelRatio
      }));
    }

    function trame() {
      ctx.clearRect(0, 0, w, h);
      const lien = 132 * devicePixelRatio;
      for (let i = 0; i < n.length; i++) {
        const a = n[i];
        a.x += a.vx; a.y += a.vy;
        if (a.x < 0 || a.x > w) a.vx *= -1;
        if (a.y < 0 || a.y > h) a.vy *= -1;
        for (let j = i + 1; j < n.length; j++) {
          const b = n[j], dx = a.x - b.x, dy = a.y - b.y;
          const d = Math.hypot(dx, dy);
          if (d < lien) {
            ctx.strokeStyle = "rgba(0,212,255," + (0.1 * (1 - d / lien)).toFixed(3) + ")";
            ctx.lineWidth = devicePixelRatio * .55;
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
          }
        }
        ctx.fillStyle = "rgba(0,212,255,.36)";
        ctx.beginPath(); ctx.arc(a.x, a.y, a.r, 0, 6.2832); ctx.fill();
      }
      raf = requestAnimationFrame(trame);
    }

    dim(); trame();
    addEventListener("resize", () => { cancelAnimationFrame(raf); dim(); trame(); });
  }

  // ------------------------------------------------------------------
  // Jauge de score — arc Canvas
  // ------------------------------------------------------------------
  function jauge(cv, score, couleur) {
    const ctx = cv.getContext("2d");
    const T = 132, R = T * devicePixelRatio;
    cv.width = cv.height = R;
    const cx = R / 2, cy = R / 2, ray = R / 2 - 11 * devicePixelRatio;
    const reduit = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const debut = -Math.PI / 2;
    let courant = 0;

    function dessine(v) {
      ctx.clearRect(0, 0, R, R);
      ctx.lineWidth = 9 * devicePixelRatio;
      ctx.lineCap = "round";

      ctx.strokeStyle = "rgba(148,170,205,.12)";
      ctx.beginPath(); ctx.arc(cx, cy, ray, 0, 6.2832); ctx.stroke();

      if (v > 0) {
        ctx.strokeStyle = couleur;
        ctx.shadowColor = couleur;
        ctx.shadowBlur = 16 * devicePixelRatio;
        ctx.beginPath();
        ctx.arc(cx, cy, ray, debut, debut + (v / 100) * 6.2832);
        ctx.stroke();
        ctx.shadowBlur = 0;
      }
    }

    if (reduit) { dessine(score); return; }
    const t0 = performance.now(), duree = 700;
    (function anime(t) {
      const p = Math.min(1, (t - t0) / duree);
      courant = score * (1 - Math.pow(1 - p, 3));   // sortie cubique
      dessine(courant);
      if (p < 1) requestAnimationFrame(anime);
    })(t0);
  }

  // ------------------------------------------------------------------
  // Réseau
  // ------------------------------------------------------------------
  async function appel(route, corps) {
    const opt = corps
      ? { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify(corps) }
      : {};
    const r = await fetch(route, opt);
    const d = await r.json().catch(() => ({ error: T("c.unreadable") }));
    return { ok: r.ok, data: d };
  }

  const chargement = (txt, detail) => `
    <div class="chargement">
      <svg class="pieuvre" viewBox="0 0 48 48" aria-hidden="true">
        <circle cx="24" cy="17" r="9.5" fill="none" stroke="#00d4ff" stroke-width="2.2"/>
        <circle cx="20.5" cy="15.5" r="1.7" fill="#00d4ff"/><circle cx="27.5" cy="15.5" r="1.7" fill="#00d4ff"/>
        <path d="M16 25C13 31 15 37 11 42M20 27C18 33 20 39 17 44M28 27C30 33 28 39 31 44M32 25C35 31 33 37 37 42"
              fill="none" stroke="#a855f7" stroke-width="2" stroke-linecap="round"/>
      </svg>
      <span>${esc(txt)}<em class="etapes" data-base="${esc(detail || "")}">${esc(detail || "")}</em></span>
    </div>`;

  // Compteur de temps ecoule. Hacher une image ISO de 3 Go demande une
  // trentaine de secondes : sans retour visuel, l'utilisateur croit que
  // l'interface est bloquee et recharge la page.
  let chrono = null;
  function demarreChrono(cible, seuilAlerte) {
    arreteChrono();
    const t0 = Date.now();
    chrono = setInterval(() => {
      const s = Math.floor((Date.now() - t0) / 1000);
      const el = cible.querySelector(".etapes");
      if (!el) return;
      const mm = String(Math.floor(s / 60)).padStart(2, "0");
      const ss = String(s % 60).padStart(2, "0");
      el.textContent = el.dataset.base + "  ·  " + mm + ":" + ss
        + (s > seuilAlerte ? "  ·  gros fichier, le calcul se poursuit" : "");
    }, 1000);
  }
  function arreteChrono() { if (chrono) { clearInterval(chrono); chrono = null; } }

  const vide = (txt) => `
    <div class="vide">
      <svg viewBox="0 0 48 48" aria-hidden="true"><circle cx="24" cy="17" r="9.5" fill="none" stroke="currentColor" stroke-width="2"/>
      <path d="M16 25C13 31 15 37 11 42M32 25C35 31 33 37 37 42" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      <p>${esc(txt)}</p>
    </div>`;

  function alerte(type, txt) {
    const icones = {
      info: '<circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10 6.5v.5M10 9.5v4.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
      attention: '<path d="M10 2.5 18.5 17h-17z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M10 8v3.5M10 14v.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
      grave: '<circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M7 7l6 6M13 7l-6 6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>'
    };
    const teinte = { info: "#00d4ff", attention: "#ffb800", grave: "#ff4757" }[type];
    return `<div class="alerte ${type}" style="color:${teinte}">
      <svg viewBox="0 0 20 20" aria-hidden="true">${icones[type]}</svg>
      <p style="color:var(--encre)">${txt}</p></div>`;
  }

  // ------------------------------------------------------------------
  // Rendu d'une analyse
  // ------------------------------------------------------------------
  function rendVerdict(d) {
    const v = d.verdict, b = bande(v.band);
    const id = "j" + Math.random().toString(36).slice(2, 8);
    let html = `
      <div class="verdict" style="--teinte:${b.c}">
        <div class="jauge"><canvas id="${id}"></canvas>
          <div class="valeur"><b style="color:${b.c}">${v.score}</b><span>/ 100</span></div>
        </div>
        <div class="verdict-corps">
          <h2>${esc(b.t)}</h2>
          <p class="verdict-ioc">${esc(v.ioc)}</p>
          <div class="verdict-meta">
            <div class="meta"><em>${T("v.confidence")}</em><b>${Math.round(v.confidence * 100)} %</b></div>
            <div class="meta"><em>${T("v.sources")}</em><b>${v.sources_responding} / ${v.sources_total}</b></div>
            <div class="meta"><em>Type</em><b>${esc(v.type)}</b></div>
            <div class="meta"><em>TLP</em><b>${esc(v.tlp)}</b></div>
            <div class="meta"><em>${T("v.duration")}</em><b>${v.analyzed_in_seconds} s</b></div>
          </div>
          <p class="verdict-action">${esc(v.recommended_action)}</p>
        </div>
      </div>`;

    if (d.degraded_mode && d.degraded_mode.active) {
      html += alerte("attention",
        `<strong>${T("c.degraded")}</strong><br>` +
        esc(d.degraded_mode.notice).replace(/\n/g, "<br>"));
    }
    if (d.tlp_restriction && d.tlp_restriction.restriction_notice) {
      html += alerte("info", esc(d.tlp_restriction.restriction_notice));
    }
    if (d.collision_warning) html += alerte("grave", esc(d.collision_warning));

    html += '<div class="grille-blocs">';

    const D = window.OctupusDetail;

    // ---- Sources : toutes, avec leurs donnees brutes ----------------
    const srcs = d.contributing_sources || [];
    // Le denominateur du score : sans lui, la part de chaque source ne
    // peut pas etre exprimee sur 100.
    const denominateur = (d.audit && d.audit.denominator) || 0;
    const repondu = srcs.filter(s => s.status === "ok" || s.status === "not_found");
    const muettes = srcs.filter(s => s.status !== "ok" && s.status !== "not_found");

    html += `<div class="bloc pleine"><h3>${T("s.title", { r: repondu.length, t: srcs.length })}</h3>`;
    if (!repondu.length) {
      html += `<p class="rien">${T("s.none")}</p>`;
    } else {
      html += repondu.map(s => D.source(s, denominateur)).join("");
    }
    if (muettes.length) {
      html += D.repliable(T("s.silent", { n: muettes.length }),
        muettes.map(s => D.source(s, denominateur)).join(""));
    }
    html += "</div>";

    // ---- Contexte d'infrastructure ----------------------------------
    // Apres les sources, jamais avant : il situe, il ne conclut pas.
    html += D.contexte(srcs);

    // ---- Corrections appliquees -------------------------------------
    if (d.score_adjustments && d.score_adjustments.length) {
      html += `<div class="bloc"><h3>${T("b.corrections")}</h3>`;
      d.score_adjustments.forEach(a => {
        html += `<div class="correction">
          <div class="corr-tete">
            <span class="tech-id">${esc(a.rule)}</span>
            <span class="corr-delta">${a.before} → <b>${a.after}</b></span>
          </div>
          <p>${esc(a.reason)}</p>
          ${a.source ? `<p class="corr-src">${T("b.triggeredBy")} ${esc(a.source)}</p>` : ""}
        </div>`;
      });
      html += "</div>";
    }

    // ---- Vulnerabilites ----------------------------------------------
    if (d.exposed_vulnerabilities) {
      const x = d.exposed_vulnerabilities;
      html += `<div class="bloc"><h3>${T("b.vulns")}</h3>
        <div class="src-meta">
          <span><em>${T("b.cveFound")}</em><b>${x.cve_count}</b></span>
          <span><em>Catalogue CISA KEV</em><b style="color:${x.kev_count ? "#ff4757" : "inherit"}">${x.kev_count}</b></span>
          <span><em>${T("b.ransomware")}</em><b style="color:${x.ransomware_linked ? "#ff4757" : "inherit"}">${x.ransomware_linked}</b></span>
          <span><em>Exploits publics</em><b>${x.public_exploits}</b></span>
        </div>`;
      if (x.kev_cves && x.kev_cves.length) {
        html += `<p class="rien"><b style="color:#ff4757">${T("b.activelyExploited")}</b> ${esc(x.kev_cves.join(", "))}</p>`;
      }
      if (x.cves_exposed && x.cves_exposed.length) {
        html += D.repliable(T("b.allCves", { n: x.cves_exposed.length }),
          `<p class="mono liste-cve">${esc(x.cves_exposed.join("  ·  "))}</p>`);
      }
      if (d.vulnerability_summary) {
        html += D.repliable(T("b.summary"), `<pre class="formule">${esc(d.vulnerability_summary)}</pre>`);
      }
      html += "</div>";
    }

    // ---- MITRE : toutes les techniques --------------------------------
    const tech = d.mitre_attack || [];
    if (tech.length) {
      html += `<div class="bloc pleine"><h3>MITRE ATT&amp;CK — ${tech.length} technique(s), chacune avec sa source</h3>`;
      html += tech.map(D.technique).join("");
      if (d.mitre_explanation) {
        html += D.repliable("Restitution textuelle", `<pre class="formule">${esc(d.mitre_explanation)}</pre>`);
      }
      html += "</div>";
    }

    // ---- Cloisonnement TLP --------------------------------------------
    if (d.tlp_summary) {
      const t = d.tlp_summary;
      html += `<div class="bloc"><h3>Cloisonnement TLP</h3>
        <div class="src-meta">
          <span><em>${T("b.tlpLevel")}</em><b>${esc(t.tlp || "")}</b></span>
          <span><em>${T("b.tlpEgress")}</em><b>${t.external_allowed ? T("b.tlpAllowed") : T("b.tlpBlocked")}</b></span>
          <span><em>${T("b.tlpQueried")}</em><b>${t.sources_queried}</b></span>
          <span><em>${T("b.tlpBlockedN")}</em><b style="color:${t.sources_blocked ? "#ffb800" : "inherit"}">${t.sources_blocked}</b></span>
        </div>`;
      if (t.blocked_detail && t.blocked_detail.length) {
        html += D.repliable(T("b.tlpNotQueried", { n: t.blocked_detail.length }),
          `<table class="kv">` + t.blocked_detail.map(b =>
            `<tr><th>${esc(b.source)}</th><td>${esc(b.reason)} <span class="zone">${esc(b.level)}</span></td></tr>`
          ).join("") + `</table>`, true);
      }
      html += "</div>";
    }

    // ---- Audit complet -------------------------------------------------
    if (d.audit) {
      html += D.fraicheur(d);
      html += `<div class="bloc pleine audit"><h3>${T("b.audit")}</h3>`;
      html += D.audit(d.audit, d.explanation);
      html += `<p class="audit-note">${esc(d.audit.computed_by || "")}</p></div>`;
    }

    // ---- Charge transmise au modele + JSON brut ------------------------
    html += `<div class="bloc pleine"><h3>${T("b.payload")}</h3>`;
    if (d.safe_payload_for_narration) {
      html += D.repliable(T("b.payloadModel"),
        `<pre class="json">${esc(JSON.stringify(d.safe_payload_for_narration, null, 2))}</pre>`);
    }
    html += D.jsonBrut(d, T("b.rawJson"));
    html += "</div>";

    html += "</div>";

    if (d.narrative && d.narrative.text) {
      html += `<div class="bloc"><h3>${T("b.narration")}</h3>
        <p class="narration">${esc(d.narrative.text)}</p>
        <p class="rien">${esc(d.narrative.note)}</p></div>`;
    }

    // Exporter CETTE analyse : un analyste qui transmet un verdict a un
    // collegue ne doit pas avoir a envoyer les quarante autres, dont
    // certains ne regardent pas son destinataire.
    html += `<div class="bloc pleine export-analyse">
      <h3>${T("ex.thisAnalysis")}</h3>
      <div class="groupe-export">
        <button class="bouton-secondaire" type="button"
                data-export-ioc="pdf" data-ioc="${esc(v.ioc)}">${T("ex.asPdf")}</button>
        <button class="bouton-fantome" type="button"
                data-export-ioc="json" data-ioc="${esc(v.ioc)}">${T("ex.asJson")}</button>
        <button class="bouton-fantome" type="button"
                data-copier-lien="${esc(v.ioc)}">${T("ex.copyLink")}</button>
      </div>
    </div>`;

    return { html, id, score: v.score, couleur: b.c };
  }

  // ------------------------------------------------------------------
  // Reconstruction dans une autre langue
  // ------------------------------------------------------------------
  // On retient de quoi REFAIRE chaque rendu, jamais le HTML produit : ce
  // HTML porte la langue dans laquelle il a ete fabrique. Sans cela, un
  // changement de langue laissait a l'ecran un verdict, un rapport de
  // fichier ou un lot dans l'ancienne — alors que le branchement de la
  // langue promet en commentaire de tout reconstruire.
  const aRefaire = {};

  function rejouerRendus() {
    Object.keys(aRefaire).forEach(cle => {
      // Un rendu devenu impossible ne doit pas empecher les autres.
      try { aRefaire[cle](); } catch (e) { delete aRefaire[cle]; }
    });
  }

  function afficheAnalyse(cible, d) {
    if (d.error) {
      cible.innerHTML = alerte("grave",
        `<strong>${esc(d.error)}</strong>${d.detail
          ? "<br>" + esc(d.detail).split(String.fromCharCode(10)).join("<br>") : ""}`);
      annonce("Erreur : " + d.error);
      return;
    }
    const r = rendVerdict(d);
    cible.innerHTML = r.html;
    const cv = document.getElementById(r.id);
    if (cv) jauge(cv, r.score, r.couleur);
    annonce(T("an.done", { s: r.score }));
    cible.scrollIntoView({ behavior: "smooth", block: "nearest" });

    // Le rejeu ne reannonce pas et ne fait pas defiler la page : on
    // change de langue, on ne relance pas une analyse.
    aRefaire.analyse = () => {
      const n = rendVerdict(d);
      cible.innerHTML = n.html;
      const j = document.getElementById(n.id);
      if (j) jauge(j, n.score, n.couleur);
    };
  }

  // ------------------------------------------------------------------
  // Vue Analyse
  // ------------------------------------------------------------------
  function detecteType(v) {
    v = (v || "").trim();
    if (!v) return null;
    if (/^https?:\/\//i.test(v)) return "url";
    if (/^[a-f0-9]{64}$/i.test(v)) return "sha256";
    if (/^[a-f0-9]{40}$/i.test(v)) return "sha1";
    if (/^[a-f0-9]{32}$/i.test(v)) return "md5";
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return "ip";
    if (/^[0-9a-f:]+$/i.test(v) && v.includes(":")) return "ipv6";
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(v)) return "domaine";
    if (/[\\/]/.test(v)) return "fichier";
    return null;
  }

  function initAnalyse() {
    const saisie = $("#saisie-ioc"), badge = $("#type-detecte");

    saisie.addEventListener("input", () => {
      const t = detecteType(saisie.value);
      badge.hidden = !t;
      if (t) badge.textContent = t;
    });

    $$(".tlp").forEach(b => b.addEventListener("click", () => {
      $$(".tlp").forEach(x => x.classList.remove("actif"));
      b.classList.add("actif");
      tlpActif = b.dataset.tlp;
      const note = $("#note-tlp");
      const restreint = tlpActif === "AMBER" || tlpActif === "RED";
      note.classList.toggle("avertit", restreint);
      note.dataset.i18n = "tlp." + tlpActif.toLowerCase();
      note.textContent = T(note.dataset.i18n);
      majBandeauTlp();
    }));

    $$("#exemples button").forEach(b => b.addEventListener("click", () => {
      saisie.value = b.dataset.ex;
      saisie.dispatchEvent(new Event("input"));
      $("#form-analyse").requestSubmit();
    }));

    $("#form-analyse").addEventListener("submit", async (e) => {
      e.preventDefault();
      const valeur = saisie.value.trim();
      if (!valeur) { saisie.focus(); return; }

      const btn = $("#btn-analyser"), zone = $("#zone-resultat");
      btn.disabled = true;
      annonce(T("an.running"));

      const termine = (data) => {
        arreteChrono();
        afficheAnalyse(zone, data);
        btn.disabled = false;
        majStats();
      };

      // Chemin nominal : suivi en direct, source par source.
      const direct = suivreAnalyse(zone, valeur, tlpActif, async (data) => {
        if (data !== null) { termine(data); return; }
        // Flux coupe : on retombe sur la route classique plutot que de
        // laisser l'utilisateur devant un suivi fige.
        zone.innerHTML = chargement(T("an.loading"), T("an.loadingSteps"));
        termine((await appel("/api/analyze", { ioc: valeur, tlp: tlpActif })).data);
      });

      if (!direct) {
        zone.innerHTML = chargement(T("an.loading"), T("an.loadingSteps"));
        demarreChrono(zone, 25);
        termine((await appel("/api/analyze", { ioc: valeur, tlp: tlpActif })).data);
      }
    });
  }

  // ------------------------------------------------------------------
  // Suivi en direct : une ligne par source, mise a jour au fil du flux
  // ------------------------------------------------------------------
  // Un spinner generique pendant vingt-cinq secondes ne dit rien. Ici
  // l'analyste voit le plan d'interrogation, puis chaque source se
  // renseigner : ce qui repond, ce qui vient du cache, ce qui manque de
  // cle, et ce que ca coute en temps.
  const TEINTE_STATUT = {
    ok: "#ff8c42", not_found: "#00e5a0", unavailable: "#60738f",
    no_key: "#60738f", blocked: "#ffb800",
  };

  function suivreAnalyse(zone, valeur, tlp, surFin) {
    // EventSource n'existe pas partout, et un proxy peut couper le flux.
    // Le repli POST garde l'outil utilisable ; il perd le direct, pas
    // l'analyse.
    if (typeof EventSource === "undefined") return false;

    zone.innerHTML = `<div class="suivi" id="suivi">
      <div class="suivi-tete">
        <span class="fil"></span>
        <strong id="suivi-titre">${esc(T("an.loading"))}</strong>
        <span class="suivi-compte mono" id="suivi-compte"></span>
      </div>
      <div class="suivi-lignes" id="suivi-lignes"></div>
    </div>`;

    const lignes = $("#suivi-lignes", zone);
    const compte = $("#suivi-compte", zone);
    const titre = $("#suivi-titre", zone);
    let attendues = 0, repondues = 0;

    const url = "/api/analyze-stream?ioc=" + encodeURIComponent(valeur)
              + "&tlp=" + encodeURIComponent(tlp);
    const flux = new EventSource(url);
    let abouti = false;

    // Deux connecteurs peuvent porter le MEME nom a des niveaux
    // differents : urlhaus existe en feed local ET en API. Les indexer
    // par nom seul les superposait, et le verdict de l'un effacait
    // l'autre — une source disparaissait purement de l'ecran.
    const cle = (nom, niveau) => nom + "@" + (niveau || "");

    function ligne(nom, niveau) {
      const id = cle(nom, niveau);
      let el = $('[data-src="' + CSS.escape(id) + '"]', lignes);
      if (!el) {
        // Repli : un evenement « source » sans niveau doit retrouver la
        // ligne creee par le plan, sinon il en creerait une seconde.
        el = $('[data-src^="' + CSS.escape(nom + "@") + '"]:not(.fini)', lignes);
      }
      if (!el) {
        el = document.createElement("div");
        el.className = "suivi-ligne attente";
        el.dataset.src = id;
        el.innerHTML = `<span class="puce"></span>
          <span class="src-nom">${esc(nom)}</span>
          <span class="suivi-niveau mono"></span>
          <span class="suivi-etat"></span>
          <span class="suivi-ms mono"></span>`;
        lignes.appendChild(el);
      }
      return el;
    }

    flux.addEventListener("progress", (ev) => {
      let e;
      try { e = JSON.parse(ev.data); } catch (x) { return; }

      if (e.phase === "plan") {
        attendues = e.total;
        // Toutes les sources apparaissent d'emblee, en attente : on voit
        // le plan complet avant la premiere reponse.
        (e.sources || []).forEach(s => {
          const el = ligne(s.source, s.level);
          $(".suivi-niveau", el).textContent = (s.level || "").toLowerCase();
        });
        compte.textContent = "0 / " + attendues;

      } else if (e.phase === "level") {
        (e.sources || []).forEach(s => {
          ligne(s, e.level).classList.replace("attente", "encours");
        });

      } else if (e.phase === "source") {
        repondues++;
        const el = ligne(e.source, e.level);
        el.className = "suivi-ligne fini";
        const teinte = TEINTE_STATUT[e.status] || "#60738f";
        $(".puce", el).style.background = teinte;
        const etat = $(".suivi-etat", el);
        etat.textContent = T("st." + e.status) || e.status;
        etat.style.color = teinte;
        $(".suivi-ms", el).textContent =
          e.from_cache ? T("s.cache") : (e.ms != null ? e.ms + " ms" : "");
        compte.textContent = repondues + " / " + attendues;

      } else if (e.phase === "early_stop") {
        titre.textContent = T("an.earlyStop", { n: e.saved });
        // La collecte s'arrete la, mais l'enrichissement MITRE, le
        // croisement des vulnerabilites et la redaction continuent. Le
        // fil doit dire ce qui se passe vraiment, pas s'arreter net.
        const fil = $(".fil", zone);
        if (fil) fil.classList.add("fil-finition");
        // Les sources jamais interrogees ne restent pas en suspens : une
        // ligne qui tourne indefiniment ferait croire a un blocage.
        $$(".suivi-ligne.attente, .suivi-ligne.encours", lignes)
          .forEach(el => {
            el.className = "suivi-ligne evitee";
            $(".suivi-etat", el).textContent = T("an.notQueried");
          });
      }
    });

    flux.addEventListener("done", (ev) => {
      abouti = true;
      flux.close();
      let d;
      try { d = JSON.parse(ev.data); } catch (x) { d = { error: T("c.unreadable") }; }
      surFin(d);
    });

    flux.addEventListener("failed", (ev) => {
      abouti = true;
      flux.close();
      let d;
      try { d = JSON.parse(ev.data); } catch (x) { d = { error: T("c.unreadable") }; }
      surFin(d);
    });

    flux.onerror = () => {
      flux.close();
      // Coupure avant la fin : on ne laisse pas l'utilisateur devant un
      // suivi fige. On repasse par la route classique.
      if (!abouti) surFin(null);
    };

    return true;
  }

  // ------------------------------------------------------------------
  // Vue Fichiers
  // ------------------------------------------------------------------
  function initFichiers() {
    const zone = $("#zone-fichiers");

    function brancher(idForm, route, cleLibelle) {
      const form = $(idForm);
      P().brancherDepot(form);

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fichier = P().fichierDe(form);
        const chemin = form.querySelector("input[name=path]").value.trim();
        if (!fichier && !chemin) { P().toast(T("f.choose"), "ko"); return; }

        const btn = form.querySelector("button[type=submit]");
        btn.disabled = true;
        zone.innerHTML = chargement(T(cleLibelle), T("f.localOnly"));
        demarreChrono(zone, 10);

        // Deux chemins d'entree, un seul traitement : soit le fichier est
        // depose dans le navigateur et transite par 127.0.0.1 avant
        // effacement, soit il est deja sur le disque et lu sur place.
        const data = fichier
          ? (await P().envoyer(fichier, route, tlpActif)).data
          : (await appel(route, { path: chemin, tlp: tlpActif })).data;

        arreteChrono();
        rendFichier(zone, data, route);
        btn.disabled = false;
        majStats();
      });
    }

    brancher("#form-fichier", "/api/file", "f.hashing");
    brancher("#form-pcap", "/api/pcap", "f.extracting");
    brancher("#form-static", "/api/static", "f.staticRunning");
  }

  function rendFichier(cible, d, route) {
    // Le rendu detaille vit dans fichiers.js : empreintes, capture
    // reseau, analyse statique, avec blocs depliables. app.js ne fait
    // que fournir ses aides de mise en forme.
    const html = window.OctupusFichiers.rendu(d, { esc, alerte, vide, bande });
    cible.innerHTML = html || vide(T("f.noResult"));
    cible.scrollIntoView({ behavior: "smooth", block: "nearest" });
    aRefaire.fichier = () => {
      cible.innerHTML = window.OctupusFichiers.rendu(
        d, { esc, alerte, vide, bande }) || vide(T("f.noResult"));
    };
  }

  // ------------------------------------------------------------------
  // Vue En masse
  // ------------------------------------------------------------------
  function initMasse() {
    // --- Liste collée : c'est ainsi qu'un analyste reçoit ses indicateurs,
    // dans un courriel ou un ticket, pas sous forme de CSV sur disque.
    const zoneTexte = $("#liste-iocs"), compteur = $("#compteur-liste");

    function compter() {
      const n = zoneTexte.value.split(/[\s,;|]+/).filter(x => x.trim()).length;
      compteur.textContent = n;
      compteur.classList.toggle("plein", n > 0);
    }
    zoneTexte.addEventListener("input", compter);
    compter();

    $("#form-liste").addEventListener("submit", async (e) => {
      e.preventDefault();
      const texte = zoneTexte.value.trim();
      if (!texte) { zoneTexte.focus(); return; }
      const btn = e.target.querySelector("button[type=submit]");
      const zone = $("#zone-masse");
      btn.disabled = true;
      zone.innerHTML = chargement(T("bu.processing"), T("bu.processingSteps"));
      demarreChrono(zone, 40);
      const { data } = await appel("/api/analyze-list", { text: texte, tlp: tlpActif });
      arreteChrono();
      rendMasse(zone, data);
      btn.disabled = false;
      majStats();
    });

    // --- Fichier CSV : déposé ou désigné par son chemin
    P().brancherDepot($("#form-bulk"));

    $("#form-bulk").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.target;
      const fichier = P().fichierDe(form);
      const chemin = form.querySelector("input[name=path]").value.trim();
      if (!fichier && !chemin) { P().toast(T("f.choose"), "ko"); return; }
      const btn = form.querySelector("button[type=submit]");
      const zone = $("#zone-masse");
      btn.disabled = true;
      zone.innerHTML = chargement(T("bu.processing"), T("bu.processingSteps"));
      demarreChrono(zone, 40);

      const exporter = form.querySelector("input[name=export_csv]").checked;
      const data = fichier
        ? (await P().envoyer(fichier, "/api/bulk", tlpActif,
                             { export_csv: exporter })).data
        : (await appel("/api/bulk", { path: chemin, tlp: tlpActif,
                                      export_csv: exporter })).data;

      arreteChrono();
      rendMasse(zone, data);
      btn.disabled = false;
      majStats();
    });
  }

  /** Rendu commun a la liste collee et au fichier CSV. */
  function rendMasse(zone, data) {
      aRefaire.masse = () => rendMasse(zone, data);
      if (data.error) {
        zone.innerHTML = alerte("grave",
          `<strong>${esc(data.error)}</strong>${data.detail ? "<br>" + esc(data.detail) : ""}`);
      } else {
        let html = "";
        if (data.format_warning) html += alerte("attention", esc(data.format_warning));
        html += `<div class="repartition">
          <div class="part" style="--teinte:#00d4ff"><b>${data.analyzed}</b><span>${T("bu.analysed")}</span></div>
          <div class="part" style="--teinte:#60738f"><b>${data.rejected_count}</b><span>${T("bu.rejected")}</span></div>
          <div class="part" style="--teinte:#a855f7"><b>${data.duration_s}s</b><span>${T("bu.duration")}</span></div>
          <div class="part" style="--teinte:#00e5a0"><b>${data.rows_read}</b><span>${T("bu.rowsRead")}</span></div>
        </div>`;
        // Bandes reellement presentes dans ce lot : proposer un filtre
        // « malveillant confirme » sur un lot qui n'en contient aucun
        // serait un bouton qui ne fait rien.
        const presentes = [];
        (data.results || []).forEach(r => {
          if (presentes.indexOf(r.band) === -1) presentes.push(r.band);
        });
        presentes.sort((x, y) => Object.keys(TEINTES).indexOf(y)
                               - Object.keys(TEINTES).indexOf(x));

        html += `<div class="bloc"><h3>${T("bu.results")}</h3>
          <div class="outils-table">
            <input type="search" class="filtre-table" id="filtre-masse"
                   spellcheck="false" placeholder="${esc(T("bu.filter"))}"
                   aria-label="${esc(T("bu.filter"))}">
            <div class="filtres-bande" id="bandes-masse">
              <button type="button" class="f-bande actif" data-bande="">${T("bu.allBands")}</button>`;
        presentes.forEach(nom => {
          const b = bande(nom);
          html += `<button type="button" class="f-bande" data-bande="${esc(nom)}"
                     style="--teinte:${b.c}">${esc(b.t)}</button>`;
        });
        html += `</div>
            <span class="compte-table" id="compte-masse"></span>
          </div>
          <table class="table-session triable" id="table-masse">
            <thead><tr>
              <th data-tri="ioc">${T("bu.indicator")}</th>
              <th data-tri="type">${T("v.type")}</th>
              <th data-tri="score" data-num="1" class="trie-desc">${T("bu.score")}</th>
              <th data-tri="band">${T("bu.band")}</th>
              <th>${T("bu.evidence")}</th>
            </tr></thead><tbody>`;
        (data.results || []).forEach(r => {
          const b = bande(r.band);
          // Les valeurs de tri et de filtre voyagent avec la ligne : le
          // tri ne relit jamais le texte affiche, qui depend de la langue.
          html += `<tr data-ioc="${esc(r.ioc)}" data-type="${esc(r.type)}"
              data-score="${r.score}" data-band="${esc(r.band)}"
              data-cherche="${esc((r.ioc + " " + r.type + " " + b.t + " " + (r.top_evidence || "")).toLowerCase())}">
            <td class="mono">${esc(r.ioc)}</td><td>${esc(r.type)}</td>
            <td><span class="pastille-score" style="color:${b.c}"><i></i>${r.score}</span></td>
            <td style="color:${b.c}">${b.t}</td>
            <td style="font-size:12px;color:var(--encre-2)">${esc((r.top_evidence || "").slice(0, 80))}</td></tr>`;
        });
        html += "</tbody></table>";
        if (data.csv_export) {
          html += `<p style="margin:13px 0 0;font-size:12.5px;color:var(--encre-2)">${T("se.exportCsv")} : <span class="mono">${esc(data.csv_export)}</span></p>`;
        }
        html += "</div>";

        if (data.narrative && data.narrative.text) {
          html += `<div class="bloc"><h3>${T("b.narration")}</h3>
            <p class="narration">${esc(data.narrative.text)}</p>
            <p class="rien">${esc(data.narrative.note || "")}</p></div>`;
        }

        if (data.rejected && data.rejected.length) {
          html += `<div class="bloc"><h3>${T("bu.rejectedTitle")}</h3>`;
          data.rejected.slice(0, 10).forEach(r => {
            html += `<div class="ligne-source"><span class="puce" style="background:#60738f"></span>
              <span class="src-nom">${esc(r.value)}</span><span class="src-badge">${T("bu.line")} ${r.line || "?"}</span>
              <span class="src-score" style="font-size:11.5px;min-width:auto;text-align:left;color:var(--encre-3)">${esc(r.reason.slice(0, 70))}</span></div>`;
          });
          html += "</div>";
        }
        zone.innerHTML = html;
        brancherTableau(zone);
      }
  }

  // ------------------------------------------------------------------
  // Tri et filtre d'un tableau deja rendu
  // ------------------------------------------------------------------
  // Tout se passe sur le DOM en place : aucun rappel serveur, aucune
  // reanalyse, et aucun recalcul. Les scores restent ceux du moteur ;
  // on ne fait que decider de l'ordre et de ce qui est masque.
  function brancherTableau(zone) {
    const table = $("#table-masse", zone);
    if (!table) return;
    const corps = $("tbody", table);
    const compte = $("#compte-masse", zone);
    const saisie = $("#filtre-masse", zone);
    let bandeActive = "";

    function lignes() { return $$("tr", corps); }

    function appliquer() {
      const q = (saisie.value || "").trim().toLowerCase();
      let visibles = 0;
      lignes().forEach(tr => {
        const okTexte = !q || (tr.dataset.cherche || "").indexOf(q) !== -1;
        const okBande = !bandeActive || tr.dataset.band === bandeActive;
        const montre = okTexte && okBande;
        tr.hidden = !montre;
        if (montre) visibles++;
      });
      const total = lignes().length;
      compte.textContent = visibles === total
        ? T("bu.shownAll", { n: total })
        : T("bu.shownSome", { n: visibles, t: total });
      compte.classList.toggle("filtre-actif", visibles !== total);
    }

    function trier(cle, numerique, croissant) {
      const rangs = lignes().sort((a, b) => {
        const x = a.dataset[cle], y = b.dataset[cle];
        const d = numerique ? parseFloat(x) - parseFloat(y)
                            : String(x).localeCompare(String(y));
        return croissant ? d : -d;
      });
      // Reinsere dans le nouvel ordre : le navigateur deplace les noeuds
      // existants, il ne les reconstruit pas.
      rangs.forEach(tr => corps.appendChild(tr));
    }

    $$("th[data-tri]", table).forEach(th => {
      th.addEventListener("click", () => {
        const croissant = !th.classList.contains("trie-asc");
        $$("th[data-tri]", table).forEach(o =>
          o.classList.remove("trie-asc", "trie-desc"));
        th.classList.add(croissant ? "trie-asc" : "trie-desc");
        th.setAttribute("aria-sort", croissant ? "ascending" : "descending");
        trier(th.dataset.tri, th.dataset.num === "1", croissant);
      });
    });

    saisie.addEventListener("input", appliquer);
    $$(".f-bande", zone).forEach(b => b.addEventListener("click", () => {
      $$(".f-bande", zone).forEach(o => o.classList.remove("actif"));
      b.classList.add("actif");
      bandeActive = b.dataset.bande;
      appliquer();
    }));

    appliquer();
  }

  // ------------------------------------------------------------------
  // Vue Session
  // ------------------------------------------------------------------
  async function chargeSession() {
    const zone = $("#zone-session"), rep = $("#repartition");
    const { data } = await appel("/api/session");

    const d = data.distribution || {};
    // TEINTES donne l'ordre d'affichage, du plus benin au plus grave ;
    // bande() donne la couleur ET le libelle traduit.
    rep.innerHTML = Object.keys(TEINTES)
      .filter(k => d[k])
      .map(k => {
        const b = bande(k);
        return `<div class="part" style="--teinte:${b.c}">
          <b style="color:${b.c}">${d[k]}</b><span>${b.t}</span></div>`;
      })
      .join("") || `<div class="part"><b>0</b><span>${T("se.noAnalysis")}</span></div>`;

    if (!data.count) { zone.innerHTML = vide(T("se.empty")); return; }

    let html = `<div class="bloc"><h3>${T("se.count", { n: data.count })}</h3>
      <table class="table-session"><thead><tr><th>${T("bu.indicator")}</th><th>${T("v.type")}</th><th>${T("v.tlp")}</th>
      <th>${T("bu.score")}</th><th>${T("v.confidence")}</th><th>${T("v.sources")}</th><th>${T("se.time")}</th></tr></thead><tbody>`;
    data.items.forEach(i => {
      const b = bande(i.band);
      html += `<tr data-ioc="${esc(i.ioc)}"><td class="mono">${esc(i.ioc)}</td>
        <td>${esc(i.type)}</td><td class="mono" style="font-size:11px">${esc(i.tlp.replace("TLP:", ""))}</td>
        <td><span class="pastille-score" style="color:${b.c}"><i></i>${i.score}</span></td>
        <td class="mono">${Math.round(i.confidence * 100)} %</td>
        <td class="mono">${i.sources_responding}/${i.sources_total}</td>
        <td class="mono" style="font-size:11px;color:var(--encre-3)">${esc(i.at.slice(11, 19))}</td></tr>`;
    });
    html += "</tbody></table></div>";
    zone.innerHTML = html;

    $$("#zone-session tbody tr").forEach(tr => tr.addEventListener("click", () => {
      $("#saisie-ioc").value = tr.dataset.ioc;
      $("#saisie-ioc").dispatchEvent(new Event("input"));
      montre("analyse");
      $("#form-analyse").requestSubmit();
    }));
  }

  // ------------------------------------------------------------------
  // Export d'une analyse, et rapport journalier
  // ------------------------------------------------------------------
  async function telecharger(url, secours) {
    try {
      const r = await fetch(url);
      if (!r.ok) {
        const d = await r.json().catch(() => ({}));
        P().toast(d.error || T("e.exportFailed"), "ko");
        return;
      }
      const blob = await r.blob();
      const entete = r.headers.get("Content-Disposition") || "";
      const m = entete.match(/filename="([^"]+)"/);
      const nom = m ? m[1] : secours;

      const lien = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = lien;
      a.download = nom;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(lien), 4000);
      P().toast(nom + " \u00b7 " + P().taille(blob.size), "ok");
    } catch (e) {
      P().toast(T("e.exportFailed"), "ko");
    }
  }

  function initExports() {
    // Delegation : les boutons d'export naissent avec chaque resultat,
    // les brancher un par un les manquerait au prochain rendu.
    document.addEventListener("click", async (ev) => {
      const exp = ev.target.closest("[data-export-ioc]");
      if (exp) {
        const fmt = exp.dataset.exportIoc, ioc = exp.dataset.ioc;
        exp.disabled = true;
        await telecharger(
          "/api/export-analysis/" + fmt + "?ioc=" + encodeURIComponent(ioc),
          "octupus_analyse." + fmt);
        exp.disabled = false;
        return;
      }
      const lien = ev.target.closest("[data-copier-lien]");
      if (lien) {
        // Un lien vers l'analyse, pas vers le fichier : le destinataire
        // relance l'analyse et voit des donnees fraiches.
        const url = location.origin + "/?ioc="
                  + encodeURIComponent(lien.dataset.copierLien)
                  + "&tlp=" + tlpActif;
        await P().copier(url);
      }
    });
  }

  async function chargeJournal() {
    const choix = $("#jour-journal"), compte = $("#compte-journal");
    if (!choix) return;
    const jour = choix.value || "";
    // appel() sans corps fait un GET : c'est ce qu'on veut ici.
    const { data } = await appel("/api/journal" + (jour ? "?date=" + jour : ""));
    if (!data || data.error) { compte.textContent = ""; return; }

    if (!choix.options.length) {
      (data.available_days || []).forEach(j => {
        const o = document.createElement("option");
        o.value = j; o.textContent = j;
        choix.appendChild(o);
      });
      if (!choix.options.length) {
        const o = document.createElement("option");
        o.value = data.date; o.textContent = data.date;
        choix.appendChild(o);
      }
    }
    compte.textContent = data.count
      ? T("jr.count", { n: data.count })
      : T("jr.none");
    compte.classList.toggle("vide", !data.count);
  }

  function initJournal() {
    const choix = $("#jour-journal");
    if (!choix) return;
    choix.addEventListener("change", chargeJournal);
    $$("[data-journal]").forEach(b => b.addEventListener("click", async () => {
      const fmt = b.dataset.journal;
      const jour = choix.value || "";
      b.disabled = true;
      await telecharger(
        "/api/journal/" + fmt + (jour ? "?date=" + jour : ""),
        "octupus_journal." + fmt);
      b.disabled = false;
    }));
  }

  function initSession() {
    $("#btn-rapport").addEventListener("click", async (e) => {
      e.target.disabled = true;
      const { data } = await appel("/api/report", { analyst: "" });
      const zone = $("#zone-session");
      if (data.error) {
        zone.insertAdjacentHTML("afterbegin", alerte("attention", esc(data.error)));
      } else {
        const nom = String(data.report_path).split(/[\\/]/).pop();
        zone.insertAdjacentHTML("afterbegin", alerte("info",
          `<strong>${T("se.reportDone")}</strong> — ${T("se.included", { n: data.analyses_included, t: esc(data.tlp_marking) })}<br>
           <a href="/reports/${encodeURIComponent(nom)}" target="_blank" rel="noopener"
              style="color:var(--cyan)">${T("se.reportOpen")}</a>
           <span class="mono" style="font-size:11px;color:var(--encre-3)"> · ${esc(nom)}</span>`));
      }
      e.target.disabled = false;
    });

    $("#btn-vider").addEventListener("click", async () => {
      await appel("/api/session/clear", {});
      chargeSession(); majStats();
    });
  }


  // ------------------------------------------------------------------
  // Vue Diagnostic
  // ------------------------------------------------------------------
  const ICONE = {
    ok: '<path d="M4 10.5l4 4 8-9" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>',
    echec: '<path d="M5 5l10 10M15 5L5 15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/>',
    avertissement: '<path d="M10 3 18 16H2z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M10 8v3.5M10 13.5v.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>'
  };
  const TEINTE = { ok: "#00e5a0", echec: "#ff4757", avertissement: "#ffb800" };

  async function lanceDiagnostic() {
    const zone = $("#zone-diag"), btn = $("#btn-diag");
    btn.disabled = true;
    zone.innerHTML = chargement(T("di.running"), T("di.runningSteps"));
    demarreChrono(zone, 20);
    annonce(T("di.running"));

    const { data } = await appel("/api/selftest");
    arreteChrono();
    btn.disabled = false;

    if (data.error) {
      zone.innerHTML = alerte("grave", esc(data.error));
      return;
    }

    // Peindre est separe de lancer : le diagnostic doit pouvoir etre
    // refait dans une autre langue sans etre RELANCE — les controles
    // sortent du reseau, on ne les repasse pas pour un libelle.
    function peindre() {
      const tout = data.echecs === 0;
      let html = `
        <div class="bilan ${tout ? "bilan-ok" : "bilan-ko"}">
          <svg viewBox="0 0 20 20" aria-hidden="true">${tout ? ICONE.ok : ICONE.echec}</svg>
          <div>
            <strong>${tout ? T("di.allPass") : T("di.someFail", { n: data.echecs })}</strong>
            <span>${T("di.summary", { r: data.reussis, t: data.total, w: data.avertissements ? " · " + data.avertissements + " " + T("di.alerts") : "", d: data.duree_s })}</span>
          </div>
          <div class="bilan-chiffres">
            <div><b style="color:#00e5a0">${data.reussis}</b><span>${T("di.passed")}</span></div>
            <div><b style="color:${data.avertissements ? "#ffb800" : "var(--encre-3)"}">${data.avertissements}</b><span>${T("di.alerts")}</span></div>
            <div><b style="color:${data.echecs ? "#ff4757" : "var(--encre-3)"}">${data.echecs}</b><span>${T("di.failed")}</span></div>
            <div><b style="color:#00d4ff">${data.contexte.sources_pretes}/${data.contexte.sources}</b><span>${T("di.sources")}</span></div>
          </div>
        </div>`;

      if (!data.en_ligne) {
        html += alerte("attention",
          T("di.offline"));
      }

      data.groupes.forEach(g => {
        const ko = g.controles.filter(c => c.etat === "echec").length;
        html += `<div class="bloc diag-groupe">
          <h3>${esc(g.titre)}
            <span class="compte ${ko ? "ko" : "ok"}">${g.controles.length - ko}/${g.controles.length}</span>
          </h3>
          <p class="diag-sous">${esc(g.sous_titre)}</p>`;
        g.controles.forEach(c => {
          const t = TEINTE[c.etat];
          html += `<div class="diag-ligne">
            <svg class="diag-icone" viewBox="0 0 20 20" style="color:${t}" aria-hidden="true">${ICONE[c.etat]}</svg>
            <div class="diag-corps">
              <div class="diag-tete">
                <span class="diag-nom">${esc(c.nom)}</span>
                <span class="diag-exig">${esc(c.exigence)}</span>
              </div>
              <p class="diag-detail">${esc(c.detail)}</p>
            </div>
            ${c.mesure ? `<span class="diag-mesure" style="color:${t}">${esc(c.mesure)}</span>` : ""}
          </div>`;
        });
        html += "</div>";
      });

      zone.innerHTML = html;
    }

    peindre();
    aRefaire.diagnostic = peindre;
    const tout = data.echecs === 0;
    annonce(tout ? T("di.allPass") : T("di.someFail", { n: data.echecs }));
  }

  // ------------------------------------------------------------------
  // Vue Sources
  // ------------------------------------------------------------------
  async function chargeSources() {
    const zone = $("#zone-sources");
    zone.innerHTML = chargement(T("so.loading"), "");
    const { data } = await appel("/api/status");
    if (data.error) { zone.innerHTML = alerte("grave", esc(data.error)); return; }

    const NIVEAUX = {
      LOCAL_FEED: T("so.tier1"),
      SCRAPING: T("so.tier2"),
      FREE_API: T("so.tier3"),
      KEYED_API: T("so.tier4"),
      QUOTA_API: T("so.tier5")
    };

    let html = `<div class="repartition">
      <div class="part" style="--teinte:#00d4ff"><b>${data.sources.total}</b><span>${T("di.sources")}</span></div>
      <div class="part" style="--teinte:#00e5a0"><b>${data.sources.configured}</b><span>${T("so.configured")}</span></div>
      <div class="part" style="--teinte:#a855f7"><b>${data.mitre.techniques_indexed}</b><span>techniques MITRE</span></div>
      <div class="part" style="--teinte:#ffb800"><b>${data.server.tools}</b><span>outils MCP</span></div>
    </div><div class="grille-blocs">`;

    Object.keys(NIVEAUX).forEach(n => {
      const l = data.sources.by_level[n];
      if (!l) return;
      html += `<div class="bloc"><h3>${NIVEAUX[n]}</h3>`;
      l.forEach(s => {
        const pret = s.configured;
        html += `<div class="ligne-source">
          <span class="puce" style="background:${pret ? "#00e5a0" : "#ff8c42"}"></span>
          <span class="src-nom">${esc(s.name)}</span>
          <span class="src-badge">poids ${s.weight}</span>
          <span class="src-score" style="font-size:11px;color:${pret ? "#00e5a0" : "#ff8c42"}">${pret ? T("so.ready") : T("so.noKey")}</span>
        </div>`;
      });
      html += "</div>";
    });

    // feeds
    html += '<div class="bloc"><h3>Feeds locaux</h3>';
    Object.keys(data.feeds).forEach(k => {
      const f = data.feeds[k];
      const c = !f.available ? "#ff4757" : f.stale ? "#ffb800" : "#00e5a0";
      html += `<div class="ligne-source"><span class="puce" style="background:${c}"></span>
        <span class="src-nom">${esc(k)}</span>
        <span class="src-badge">${f.available ? (f.age_days != null ? f.age_days.toFixed(1) + " d" : T("so.present")) : T("so.absent")}</span>
        <span class="src-score" style="font-size:11px;color:${c}">${!f.available ? T("so.missing") : f.stale ? T("so.stale") : T("so.upToDate")}</span></div>`;
    });
    html += "</div>";

    // quotas
    const q = data.quotas || {};
    const estRobots = k => k.startsWith("robots:");
    const consommes = Object.keys(q)
      .filter(k => q[k].used_today && !estRobots(k))
      .sort((a, b) => q[b].used_today - q[a].used_today);
    const lecturesRobots = Object.keys(q)
      .filter(k => q[k].used_today && estRobots(k))
      .reduce((n, k) => n + q[k].used_today, 0);
    html += `<div class="bloc"><h3>${T("so.quotas")}</h3>`;
    if (!consommes.length) {
      html += `<p style="margin:0;font-size:13px;color:var(--encre-3)">${T("so.noQuota")}</p>`;
    } else {
      consommes.forEach(k => {
        const i = q[k], plafond = i.daily_limit;
        const ratio = plafond ? i.used_today / plafond : 0;
        const c = ratio > .8 ? "#ff4757" : ratio > .5 ? "#ffb800" : "#00d4ff";
        html += `<div class="ligne-source"><span class="puce" style="background:${c}"></span>
          <span class="src-nom">${esc(k)}</span>
          <span class="src-badge">${plafond ? T("so.cap") + " " + plafond : T("so.unlimited")}</span>
          <span class="src-score" style="color:${c}">${i.used_today}</span></div>`;
      });
    }
    if (lecturesRobots) {
      html += `<p class="note-bloc">${T("so.robots", { n: lecturesRobots })}</p>`;
    }
    html += "</div>";

    // narrateur
    const n = data.narrator;
    html += `<div class="bloc"><h3>${T("so.narrator")}</h3>
      <div class="ligne-source"><span class="puce" style="background:${n.enabled ? "#ffb800" : "#00e5a0"}"></span>
        <span class="src-nom">${n.enabled ? T("so.enabled") : T("so.disabled")}</span>
        <span class="src-badge">${esc(n.endpoint || T("so.notConfigured"))}</span>
        <span class="src-badge sain">${n.affects_score ? "" : T("so.noScoreEffect")}</span></div>
      <p class="note-bloc">${esc(n.note)}
      ${T("so.blockedOn", { l: esc((n.blocked_tlp || []).join(", ")) })}</p></div>`;

    html += "</div>";
    zone.innerHTML = html;
  }

  // ------------------------------------------------------------------
  // Navigation et état
  // ------------------------------------------------------------------
  const VUES = ["triage", "analyse", "fichiers", "masse", "session", "diagnostic", "sources"];

  function montre(vue, sansHistorique) {
    if (VUES.indexOf(vue) === -1) vue = "triage";
    $$(".vue").forEach(v => v.classList.toggle("active", v.id === "vue-" + vue));
    $$(".onglet").forEach(o => o.classList.toggle("actif", o.dataset.vue === vue));

    // L'adresse porte la vue : un lien vers le diagnostic reste un lien,
    // et le bouton Retour du navigateur fait ce qu'on attend de lui.
    if (!sansHistorique && location.hash.slice(1) !== vue) {
      history.pushState({ vue: vue }, "", "#" + vue);
    }

    window.OctupusTriage.activer(vue === "triage");
    if (vue === "session") { chargeSession(); chargeJournal(); }
    if (vue === "sources") chargeSources();
    if (vue === "diagnostic" && !$("#zone-diag").innerHTML.trim()) lanceDiagnostic();
  }

  async function majStats() {
    const { ok, data } = await appel("/api/status");
    const pastille = $("#etat-reseau"), texte = $("#etat-texte");
    if (!ok || data.error) {
      pastille.className = "pastille-etat hors-ligne";
      texte.textContent = T("status.offline");
      return;
    }
    pastille.className = "pastille-etat en-ligne";
    texte.textContent = T("status.sources", { n: data.sources.configured, t: data.sources.total });

    $("#stats-vives").innerHTML = `
      <div class="vif"><b style="color:#00d4ff">${data.sources.total}</b><span>${T("di.sources")}</span></div>
      <div class="vif"><b style="color:#a855f7">${data.mitre.techniques_indexed}</b><span>${T("so.mitre")}</span></div>
      <div class="vif"><b style="color:#00e5a0">${data.session_count}</b><span>${T("c.analyses")}</span></div>`;
  }

  // ------------------------------------------------------------------
  document.addEventListener("DOMContentLoaded", () => {
    // La langue s'applique avant tout rendu : sans cela, la premiere
    // peinture montrerait les libelles du gabarit, puis les remplacerait.
    P().brancherLangue(() => {
      // Ce qui est deja affiche est reconstruit dans la nouvelle langue.
      const vue = ($(".vue.active") || {}).id || "";
      if (vue === "vue-session") chargeSession();
      if (vue === "vue-sources") chargeSources();
      rejouerRendus();
      majBandeauTlp();
      majStats();
    });

    majBandeauTlp();
    fond();
    initAnalyse();
    initFichiers();
    initMasse();
    initSession();
    window.OctupusTriage.demarrer();

    P().brancherCopie();
    P().brancherExports();
    initExports();
    initJournal();
    P().brancherRaccourcis(montre);

    $$(".onglet").forEach(o => o.addEventListener("click", () => montre(o.dataset.vue)));
    $("#btn-rafraichir").addEventListener("click", chargeSources);
    $("#btn-diag").addEventListener("click", lanceDiagnostic);
    window.addEventListener("popstate", () => montre(location.hash.slice(1), true));
    if (location.hash.length > 1) montre(location.hash.slice(1), true);

    // ?ioc=<valeur>[&tlp=AMBER] charge l'indicateur dans le champ. Un analyste
    // colle ce lien dans un ticket : le destinataire arrive sur un champ deja
    // rempli, au bon niveau TLP.
    //
    // Le lien ne LANCE PLUS l'analyse. N'importe quelle page web peut
    // envoyer le navigateur vers cette adresse : lancer d'office revenait a
    // laisser un tiers faire interroger des sources publiques, avec les cles
    // de l'analyste, pour des indicateurs de son choix. Un clic de plus,
    // donne en connaissance de cause, referme ce passage.
    const params = new URLSearchParams(location.search);

    // ?list=a,b,c charge un lot — symetrique de ?ioc=. Un analyste partage
    // le lot qu'il vient de traiter, pas sa recette.
    const liste = (params.get("list") || "").trim();
    if (liste) {
      montre("masse", true);
      $("#liste-iocs").value = liste.replace(/[,;|]+/g, String.fromCharCode(10));
      $("#liste-iocs").dispatchEvent(new Event("input"));
      P().toast(T("link.review"), "info");
    }

    const demande = (params.get("ioc") || "").trim();
    if (demande) {
      const tlp = (params.get("tlp") || "CLEAR").toUpperCase();
      const bouton = $$(".tlp").find(b => b.dataset.tlp === tlp);
      if (bouton) bouton.click();
      montre("analyse", true);
      $("#saisie-ioc").value = demande;
      $("#saisie-ioc").dispatchEvent(new Event("input"));
      P().toast(T("link.review"), "info");
    }

    // La vue d'accueil est le triage : elle se charge d'office.
    if (($(".vue.active") || {}).id === "vue-triage") window.OctupusTriage.activer(true);

    majStats();
    setInterval(majStats, 30000);
    $("#saisie-ioc").focus();
  });
})();
