/* ====================================================================
   OCTUPUS MCP — rendu détaillé
   Tout ce qu'une analyse produit est affiché. Rien n'est tronqué en
   silence : ce qui est long va dans un bloc dépliable, jamais à la
   poubelle. Un analyste doit pouvoir descendre jusqu'à la donnée brute
   rendue par chaque source.
   ==================================================================== */
(function (global) {
  "use strict";

  const esc = (s) => String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  // ------------------------------------------------------------------
  // Aides de mise en forme
  // ------------------------------------------------------------------
  const t = (k, v) => global.I18N.t(k, v);

  // Les libelles des champs bruts vivent dans i18n.js : ils doivent
  // suivre la langue choisie, et un champ inconnu reste lisible tel quel.
  const libelle = (k) => {
    const rendu = t("fl." + k);
    return rendu === "fl." + k ? k.replace(/_/g, " ") : rendu;
  };

  function valeur(v) {
    if (v === null || v === undefined || v === "") return null;
    if (typeof v === "boolean") return v ? t("c.yes") : t("c.no");
    if (Array.isArray(v)) {
      if (!v.length) return null;
      if (typeof v[0] === "object") return t("c.entries", { n: v.length });
      return v.map(String).join(", ");
    }
    if (typeof v === "object") {
      const n = Object.keys(v).length;
      return n ? t("c.fields", { n: n }) : null;
    }
    return String(v);
  }

  /** Table clé/valeur des données brutes d'une source. */
  function tableDonnees(data) {
    const lignes = [];
    Object.keys(data || {}).forEach(k => {
      const v = valeur(data[k]);
      if (v === null) return;
      const long = v.length > 90;
      lignes.push(`<tr>
        <th>${esc(libelle(k))}</th>
        <td class="${long ? "long" : ""}">${esc(v)}</td>
      </tr>`);
    });
    if (!lignes.length) return "";
    return `<table class="kv">${lignes.join("")}</table>`;
  }

  /** Bloc dépliable. Le détail est disponible, pas imposé. */
  function repliable(titre, contenu, ouvert) {
    if (!contenu) return "";
    return `<details class="repli"${ouvert ? " open" : ""}>
      <summary>${esc(titre)}</summary>
      <div class="repli-corps">${contenu}</div>
    </details>`;
  }

  function jsonBrut(objet, titre) {
    return repliable(titre || t("b.rawJson"),
      `<pre class="json">${esc(JSON.stringify(objet, null, 2))}</pre>`);
  }

  // ------------------------------------------------------------------
  // Une source, en entier
  // ------------------------------------------------------------------
  // Seule la teinte est figee : le libelle suit la langue.
  const TEINTE_ETAT = {
    ok: "#ff8c42", not_found: "#00e5a0", unavailable: "#60738f",
    no_key: "#60738f", blocked: "#ffb800",
  };

  /**
   * @param s             la source et ses mesures
   * @param denominateur  somme des poids effectifs de l'analyse. Sans
   *                      lui, la contribution ne peut pas etre rapportee
   *                      au score final ; on l'omet alors plutot que
   *                      d'afficher un nombre qui ne veut rien dire.
   */
  /** Part de cette source dans le score final, sur 100. */
  function contribution(s, denominateur) {
    const actif = s.status === "ok" || s.status === "not_found";
    if (!actif) {
      return `<span><em>${t("s.contribution")}</em><b>\u2014</b></span>`;
    }
    const poids = s.effective_weight != null ? s.effective_weight : s.weight;
    const terme = 100 * poids * s.normalized_score
                * (s.freshness != null ? s.freshness : 1);

    // Sans denominateur, le terme brut n'est pas rapportable au score
    // final : on le nomme pour ce qu'il est plutot que de le maquiller.
    if (!denominateur) {
      return `<span><em>${t("s.numeratorTerm")}</em>`
           + `<b>${terme.toFixed(2)}</b></span>`;
    }
    const part = terme / denominateur;
    return `<span title="${terme.toFixed(2)} / ${denominateur}">`
         + `<em>${t("s.contribution")}</em>`
         + `<b>${part.toFixed(1)}<i class="sur">/100</i></b></span>`;
  }

  function source(s, denominateur) {
    let etatC = TEINTE_ETAT[s.status] || "#60738f";
    let etatTxt = TEINTE_ETAT[s.status] ? t("st." + s.status) : s.status;

    // Une panne passagere et un connecteur casse tombent tous deux en
    // « unavailable », mais n'appellent pas la meme action : la premiere
    // se resout seule, la seconde demande une reprise du code.
    const nature = (s.data || {}).failure_kind;
    if (nature === "layout_changed") {
      etatTxt = t("st.layout_changed");
      etatC = "#ffb800";           // ambre : anomalie a traiter
    } else if (nature === "unreachable") {
      etatTxt = t("st.unreachable");
    } else if (nature === "auth_required") {
      // Ni panne ni bogue : il manque une cle. L'ambre appelle une action,
      // le gris laisserait croire qu'il n'y a rien a faire.
      etatTxt = t("st.auth_required");
      etatC = "#ffb800";
    } else if (nature === "quota_exceeded") {
      // Le forfait est consomme : rien a reparer, rien a fournir. La
      // source revient d'elle-meme, donc pas d'ambre ici.
      etatTxt = t("st.quota_exceeded");
    }
    const c = s.normalized_score >= 0.5 ? "#ff4757"
            : s.normalized_score > 0 ? "#ffb800" : "#00e5a0";
    const actif = s.status === "ok" || s.status === "not_found";

    let corps = `<div class="src-meta">
      <span><em>${t("s.normalized")}</em><b style="color:${c}">${s.normalized_score.toFixed(3)}</b></span>
      <span><em>${t("s.weight")}</em><b>${s.weight}</b></span>
      ${s.effective_weight != null && s.effective_weight !== s.weight
        ? `<span><em>${t("s.effWeight")}</em><b style="color:#ffb800">${s.effective_weight}</b></span>` : ""}
      <span><em>${t("s.freshness")}</em><b>${s.freshness != null ? s.freshness.toFixed(3) : "1.000"}</b></span>
      ${contribution(s, denominateur)}
      <span><em>${t("s.level")}</em><b>${esc(s.level.toLowerCase())}</b></span>
      <span><em>${t("s.origin")}</em><b>${s.from_cache ? t("s.cache") : t("s.network")}</b></span>
      ${s.observed_at ? `<span><em>${t("s.observed")}</em><b>${esc(s.observed_at.slice(0, 16).replace("T", " "))}</b></span>` : ""}
    </div>`;

    if (s.evidence && s.evidence.length) {
      corps += `<ul class="preuves">` +
        s.evidence.map(e => `<li>${esc(e)}</li>`).join("") + `</ul>`;
    }
    if (s.error) {
      corps += `<p class="src-erreur">${esc(s.error)}</p>`;
    }
    if (s.mitre && s.mitre.length) {
      corps += `<p class="src-mitre">${t("s.declared")} ` +
        s.mitre.map(id => `<span class="tech-id">${esc(id)}</span>`).join(" ") + `</p>`;
    }

    const brut = tableDonnees(s.data);
    if (brut) corps += repliable(t("s.raw"), brut);

    // Cas particuliers qui méritent leur propre tableau
    if (s.data && Array.isArray(s.data.listings) && s.data.listings.length) {
      corps += repliable(t("fl.blacklists"),
        `<table class="kv">` + s.data.listings.map(l =>
          `<tr><th>${esc(l.liste)}</th><td class="mono">${esc((l.codes || []).join(", "))}
           <span class="zone">${esc(l.zone)}</span></td></tr>`).join("") + `</table>`, true);
    }
    if (s.data && Array.isArray(s.data.details) && s.data.details.length) {
      corps += repliable(t("fl.details") + " CVE",
        `<table class="kv">` + s.data.details.map(d =>
          `<tr><th class="mono">${esc(d.cve)}</th><td>
            <b style="color:${(d.cvss_score || 0) >= 9 ? "#ff4757" : (d.cvss_score || 0) >= 7 ? "#ff8c42" : "#ffb800"}">
            CVSS ${d.cvss_score != null ? d.cvss_score : "?"}</b>
            ${d.severity ? " · " + esc(d.severity) : ""}
            ${d.description ? "<br>" + esc(d.description) : ""}</td></tr>`).join("") + `</table>`, true);
    }

    return `<details class="src-bloc${actif ? "" : " muette"}"${actif ? " open" : ""}>
      <summary>
        <span class="puce" style="background:${actif ? c : "#60738f"}"></span>
        <span class="src-nom">${esc(s.source)}</span>
        <span class="src-etat" style="color:${etatC}">${esc(etatTxt)}</span>
        <span class="src-score" style="color:${actif ? c : "#60738f"}">${actif ? s.normalized_score.toFixed(2) : "—"}</span>
      </summary>
      <div class="src-detail">${corps}</div>
    </details>`;
  }

  // ------------------------------------------------------------------
  // Une technique MITRE, en entier
  // ------------------------------------------------------------------
  function technique(x) {
    let h = `<div class="technique">
      <div class="tech-tete">
        <a class="tech-id" href="${esc(x.url || "#")}" target="_blank" rel="noopener">${esc(x.id)}</a>
        <span class="tech-nom">${esc(x.name)}</span>
        ${x.tactic ? `<span class="tech-tactique">${esc(x.tactic)}</span>` : ""}
        <span class="tech-prio p${x.priority}">${t("m.priority", { n: x.priority })}</span>
      </div>
      <p class="tech-base">${esc(x.basis)} — ${t("au.source").toLowerCase()}: ${esc((x.sources || []).join(", ") || "n/a")}</p>`;
    if (x.description) h += `<p class="tech-desc">${esc(x.description)}</p>`;
    if (x.groups && x.groups.length) {
      h += `<p class="tech-groupes"><em>${t("m.groups")}</em> ${esc(x.groups.join(", "))}</p>`;
    }
    if (x.mitigations && x.mitigations.length) {
      h += `<p class="tech-groupes"><em>${t("m.mitigations")}</em> ${esc(x.mitigations.join(", "))}</p>`;
    }
    return h + `</div>`;
  }

  // ------------------------------------------------------------------
  // Contexte d'infrastructure : geo, ASN, ports, noms d'hote
  // ------------------------------------------------------------------
  // Information SECONDAIRE, volontairement discrete : etre heberge chez
  // un fournisseur cloud n'est pas un grief. Elle situe, elle n'accuse
  // pas. Chaque valeur cite sa source.

  // Ordre de preference par champ : la source la plus precise d'abord.
  // Shodan dit « United States » la ou AbuseIPDB dit « US » ; les deux
  // sont justes, l'une se lit mieux.
  const PREFERENCE = {
    country: ["shodan", "abuseipdb", "virustotal"],
    city: ["shodan"],
    asn: ["shodan", "virustotal"],
    org: ["shodan"],
    isp: ["abuseipdb"],
    usage_type: ["abuseipdb"],
    os: ["shodan"],
    network: ["abuseipdb", "shodan"],
  };

  // Champs cumulatifs : un port vu par une seule source est un port
  // ouvert. On additionne au lieu de choisir.
  const CUMULES = ["ports", "hostnames"];

  // Seules ces sources decrivent une INFRASTRUCTURE. Les etiquettes
  // d'OTX qualifient une publication de menace : meme nom de champ,
  // sens totalement different.
  const SOURCES_TAGS = ["shodan", "shodan_internetdb"];

  function contexte(sources) {
    const par = {};
    (sources || []).forEach(s => {
      if (s.status === "ok" || s.status === "not_found") par[s.source] = s.data || {};
    });

    const lignes = [];

    function retenir(champ, cle) {
      const ordre = PREFERENCE[champ] || [];
      let valeur = null, origine = null, divergent = null;
      ordre.forEach(src => {
        const v = par[src] && par[src][champ];
        if (v === undefined || v === null || v === "") return;
        if (valeur === null) { valeur = v; origine = src; }
        else if (!memeFait(valeur, v)) { divergent = divergent || src + " : " + v; }
      });
      if (valeur === null) return;
      lignes.push({ cle: cle, valeur: String(valeur), source: origine,
                    divergent: divergent });
    }

    Object.keys(PREFERENCE).forEach(champ => retenir(champ, "fl." + champ));

    CUMULES.forEach(champ => {
      const vus = new Set(); const origines = new Set();
      Object.keys(par).forEach(src => {
        (par[src][champ] || []).forEach(v => { vus.add(String(v)); origines.add(src); });
      });
      if (vus.size) {
        lignes.push({
          cle: "fl." + champ,
          valeur: Array.from(vus).join(", "),
          source: Array.from(origines).join(" + "),
          compte: vus.size,
        });
      }
    });

    const tags = new Set();
    SOURCES_TAGS.forEach(src => (par[src] && par[src].tags || [])
      .forEach(x => tags.add(String(x))));
    if (tags.size) {
      lignes.push({ cle: "fl.tags", valeur: Array.from(tags).join(", "),
                    source: SOURCES_TAGS.filter(s => par[s]).join(" + ") });
    }

    if (!lignes.length) return "";

    let h = `<div class="bloc contexte"><h3>${t("ctx.title")}</h3>`
          + `<p class="rien">${t("ctx.note")}</p><table class="kv">`;
    lignes.forEach(l => {
      h += `<tr><th>${esc(t(l.cle))}`
         + (l.compte ? ` <span class="zone">${l.compte}</span>` : "")
         + `</th><td>${esc(l.valeur)}`
         + `<span class="origine-champ">${esc(l.source)}</span>`
         + (l.divergent
            ? `<span class="divergence">${t("ctx.differs")} ${esc(l.divergent)}</span>`
            : "")
         + `</td></tr>`;
    });
    return h + "</table></div>";
  }

  /** Deux ecritures du meme fait ? « US » et « United States », oui. */
  function memeFait(a, b) {
    const n = x => String(x).toLowerCase().replace(/^as/, "").trim();
    const x = n(a), y = n(b);
    return x === y || x.startsWith(y) || y.startsWith(x);
  }

  // ------------------------------------------------------------------
  // Fraicheur des preuves : ce que l'age coute au score
  // ------------------------------------------------------------------
  // f = 0.5 ^ (age / demi-vie). L'audit affichait le resultat brut
  // (« 0.971 ») sans son sens. Ici on montre l'age, la part de poids
  // conservee, et ce que ca donne une fois applique.
  //
  // Rien n'est recalcule : la fraicheur et les poids viennent du moteur.
  // On convertit un facteur en barre, c'est tout.
  function fraicheur(d) {
    const a = d.audit || {};
    const contribs = a.contributions || [];
    if (!contribs.length) return "";

    const demiVie = a.half_life_days;
    const dates = {};
    (d.contributing_sources || []).forEach(s => {
      if (s.observed_at) dates[s.source] = s.observed_at;
    });

    const maintenant = Date.now();
    const datees = [], sansDate = [];
    contribs.forEach(c => {
      const iso = dates[c.source];
      const eff = c.effective_weight != null ? c.effective_weight : c.weight;
      const ligne = {
        source: c.source, f: c.freshness, poids: c.weight,
        retenu: eff * c.freshness,
      };
      if (iso) {
        ligne.jours = Math.max(0, (maintenant - Date.parse(iso)) / 86400000);
        datees.push(ligne);
      } else {
        sansDate.push(ligne);
      }
    });

    datees.sort((x, y) => x.jours - y.jours);

    let h = `<div class="bloc pleine fraicheur"><h3>${t("fr.title")}</h3>
      <p class="rien">${t(demiVie ? "fr.halfLife" : "fr.noDecay", {
        n: demiVie,
        k: t("fr.type." + ((d.verdict && d.verdict.type) || "unknown")) })}</p>`;

    if (datees.length) {
      h += `<div class="frise">`;
      datees.forEach(l => {
        const pct = Math.round(l.f * 100);
        // Au-dela de la demi-vie, la source a perdu plus qu'elle ne
        // garde : la barre vire, ce n'est plus un detail.
        const teinte = l.f >= 0.75 ? "#00e5a0" : l.f >= 0.5 ? "#ffb800" : "#ff8c42";
        h += `<div class="frise-ligne">
          <span class="src-nom">${esc(l.source)}</span>
          <span class="frise-age mono">${t("fr.ago", { n: _jours(l.jours) })}</span>
          <span class="frise-barre"><i style="width:${pct}%;background:${teinte}"></i></span>
          <span class="frise-f mono" style="color:${teinte}">${l.f.toFixed(3)}</span>
          <span class="frise-poids mono">${l.poids} \u2192 ${l.retenu.toFixed(1)}</span>
        </div>`;
      });
      h += `</div>`;
    }

    // Le facteur temporel est ce qui relie la couverture a la confiance
    // publiee : sans lui, la baisse serait inexplicable.
    if (a.temporal_factor != null) {
      h += `<p class="rien">${t("fr.temporalFactor", {
        p: Math.round((a.temporal_coverage || 0) * 100) + " %",
        f: a.temporal_factor.toFixed(3) })}</p>`;
    }

    if (sansDate.length) {
      // Point important : une source sans date est traitee comme
      // parfaitement fraiche. C'est une hypothese du moteur, pas un
      // fait observe, et elle doit etre lisible.
      h += `<p class="rien avertit-fraicheur">${t("fr.undated", {
        n: sansDate.length,
        s: sansDate.map(l => l.source).join(", ") })}</p>`;
    }
    return h + "</div>";
  }

  /** Age en jours, arrondi utilement selon l'echelle. */
  function _jours(n) {
    if (n < 1) return (n * 24).toFixed(1) + " h";
    if (n < 10) return n.toFixed(1) + " j";
    return Math.round(n) + " j";
  }

  // ------------------------------------------------------------------
  // Audit complet du calcul
  // ------------------------------------------------------------------
  function audit(a, explication) {
    if (!a || !a.contributions) return "";
    let h = `<div class="audit-chiffres">
      <span><em>${t("au.numerator")}</em><b>${a.numerator}</b></span>
      <span><em>${t("au.denominator")}</em><b>${a.denominator}</b></span>
      <span><em>${t("au.rawScore")}</em><b>${a.raw_score}</b></span>
      <span><em>${t("au.finalScore")}</em><b>${a.final_score}</b></span>
      <span><em>${t("au.halfLife")}</em><b>${a.half_life_days} d</b></span>
      <span><em>${t("au.coverage")}</em><b>${a.coverage}</b></span>
      <span><em>${t("au.concordance")}</em><b>${a.concordance}</b></span>
      <span><em>${t("au.breadth")}</em><b>${a.breadth != null ? a.breadth : "—"}</b></span>
    </div>
    <table class="audit-table"><thead><tr>
      <th>${t("au.source")}</th><th class="n">${t("au.weight")}</th><th class="n">${t("au.effective")}</th>
      <th class="n">${t("au.verdict")}</th><th class="n">${t("s.freshness")}</th><th class="n">${t("au.points")}</th>
    </tr></thead><tbody>`;
    a.contributions.slice().sort((x, y) => y.contribution_points - x.contribution_points)
      .forEach(c => {
        h += `<tr><td>${esc(c.source)}${c.narrow_miss_discount
            ? ` <span class="abattement">${t("au.narrowMiss")}</span>` : ""}</td>
          <td class="n">${c.weight}</td>
          <td class="n">${c.effective_weight != null ? c.effective_weight : c.weight}</td>
          <td class="n">${c.normalized_score.toFixed(3)}</td>
          <td class="n">${c.freshness.toFixed(3)}</td>
          <td class="n">${c.contribution_points.toFixed(2)}</td></tr>`;
      });
    h += `</tbody></table>`;
    h += `<p class="audit-note">${t("au.tiers")} ${esc((a.levels_queried || []).join(" → ") || t("c.none"))}`;
    if (a.stopped_early) h += ` · ${t("au.earlyStop", { n: a.quota_calls_saved })}`;
    h += `</p>`;
    if (explication) h += `<pre class="formule">${esc(explication)}</pre>`;
    return h;
  }

  global.OctupusDetail = {
    esc, libelle, valeur, tableDonnees, repliable, jsonBrut,
    source, technique, audit, contexte, fraicheur,
  };
})(window);
