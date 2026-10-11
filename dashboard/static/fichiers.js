/* ====================================================================
   OCTUPUS MCP — rendu détaillé des analyses de fichier
   Empreintes, capture réseau, analyse statique. Tout ce que le serveur
   produit est affiché ; le volumineux va dans un bloc dépliable.
   ==================================================================== */
(function (global) {
  "use strict";

  /**
   * @param d        réponse du serveur
   * @param outils   { esc, alerte, vide, bande } fournis par app.js
   */
  function rendu(d, outils) {
    const D = global.OctupusDetail;
    const t = (k, v) => global.I18N.t(k, v);
    const esc = outils.esc, alerte = outils.alerte, bande = outils.bande;

    if (d.error) {
      return alerte("grave",
        "<strong>" + esc(d.error) + "</strong>" +
        (d.detail ? "<br>" + esc(d.detail).split(String.fromCharCode(10)).join("<br>") : ""));
    }

    let html = "";
    let avant = "";

    // ---- Verdict global ---------------------------------------------
    if (d.final_verdict) {
      const b = bande(d.final_verdict.band);
      avant += `<div class="alerte info" style="color:${b.c}">
        <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>
        <p style="color:var(--encre)"><strong style="color:${b.c}">${b.t} — ${d.final_verdict.score}/100</strong><br>
        ${esc(d.final_verdict.basis)} · pivot: ${esc(d.final_verdict.pivot || "sha256")}</p></div>`;
    }
    if (d.collision_warning) avant += alerte("grave", esc(d.collision_warning));
    if (d.reliability_notice) avant += alerte("attention", esc(d.reliability_notice));
    if (d.static_analysis_skipped) avant += alerte("info", esc(d.static_analysis_skipped));

    html += '<div class="grille-blocs">';

    // ---- Empreintes ---------------------------------------------------
    if (d.fingerprint) {
      const f = d.fingerprint;
      (f.warnings || []).forEach(w => { avant = alerte("attention", esc(w)) + avant; });
      html += `<div class="bloc"><h3>${t("f.hashes")}</h3>
        <div class="src-meta">
          <span><em>${t("f.file")}</em><b>${esc(f.file)}</b></span>
          <span><em>${t("f.size")}</em><b>${esc(f.size_human)}</b></span>
          <span><em>${t("f.entropy")}</em><b>${f.entropy}</b></span>
          <span><em>${t("f.declaredExt")}</em><b>${esc(f.declared_extension)}</b></span>
        </div>
        <table class="kv">
          <tr><th>${t("f.realType")}</th><td>${esc(f.detected_type)} <span class="zone">${esc(f.detected_mime)}</span></td></tr>
          <tr><th>SHA-256 <span class="zone">pivot</span></th><td>${esc(f.sha256)}</td></tr>
          <tr><th>SHA-1 <span class="zone">legacy</span></th><td>${esc(f.sha1)}</td></tr>
          <tr><th>MD5 <span class="zone">legacy</span></th><td>${esc(f.md5)}</td></tr>
          <tr><th>${t("f.misleading")}</th><td>${f.extension_mismatch ? t("c.yes").toUpperCase() : t("c.no")}</td></tr>
          <tr><th>${t("f.path")}</th><td class="long">${esc(f.path)}</td></tr>
        </table>
        <p class="garantie">${esc(f.privacy_note)}</p></div>`;
    }

    // ---- Verdict par empreinte -----------------------------------------
    if (d.hash_lookups && Object.keys(d.hash_lookups).length) {
      html += `<div class="bloc"><h3>${t("f.perHash")}</h3><table class="kv">`;
      Object.keys(d.hash_lookups).forEach(k => {
        const v = d.hash_lookups[k], b = bande(v.band);
        html += `<tr><th>${esc(k.toUpperCase())}</th><td>
          <b style="color:${b.c}">${v.score}/100 — ${b.t}</b>
          <span class="zone">${v.sources_responding}/${v.sources_total} ${t("di.sources")}</span></td></tr>`;
      });
      html += "</table></div>";
    }

    // ---- Capture réseau -------------------------------------------------
    if (d.extraction) {
      const x = d.extraction, g = d.global_verdict || {};
      html += `<div class="bloc pleine"><h3>${t("f.capture")}</h3>
        <div class="src-meta">
          <span><em>${t("f.parser")}</em><b>${esc(x.parser)}</b></span>
          <span><em>${t("f.packets")}</em><b>${x.packets}</b></span>
          <span><em>${t("f.captureDuration")}</em><b>${x.capture_duration_s} s</b></span>
          <span><em>${t("f.addresses")}</em><b>${(x.destination_ips || []).length}</b></span>
          <span><em>${t("f.dnsQueries")}</em><b>${(x.dns_queries || []).length}</b></span>
          <span><em>${t("f.httpHosts")}</em><b>${(x.http_hosts || []).length}</b></span>
          <span><em>${t("f.tlsNames")}</em><b>${(x.tls_sni || []).length}</b></span>
          <span><em>${t("f.maxVerdict")}</em><b style="color:${bande(g.band).c}">${g.max_score != null ? g.max_score : "—"}</b></span>
        </div>`;

      if ((x.notable_ports || []).length) {
        html += D.repliable(t("f.unusualPorts", { n: x.notable_ports.length }),
          "<table class=\"kv\">" + x.notable_ports.map(p =>
            `<tr><th>port ${p.port}</th><td>${esc(p.note)} <span class="zone">${p.packets} ${t("f.packets").toLowerCase()}</span></td></tr>`
          ).join("") + "</table>", true);
      }

      [["destination_ips", "f.contacted"],
       ["source_ips", "f.sourcesPub"],
       ["dns_queries", "f.dnsQueries"],
       ["http_hosts", "f.httpHosts"],
       ["tls_sni", "f.tlsNames"],
       ["http_urls", "f.httpUrls"]].forEach(pair => {
        const liste = x[pair[0]] || [];
        if (liste.length) {
          html += D.repliable(t(pair[1]) + " (" + liste.length + ")",
            '<p class="liste-cve mono">' + esc(liste.join("  ·  ")) + "</p>");
        }
      });

      if ((x.top_talkers || []).length) {
        html += D.repliable(t("f.topFlows"),
          "<table class=\"kv\">" + x.top_talkers.map(flux =>
            `<tr><th class="mono">${esc(flux.src)}</th><td class="mono">→ ${esc(flux.dst)}
             <span class="zone">${flux.packets} ${t("f.packets").toLowerCase()}</span></td></tr>`
          ).join("") + "</table>");
      }
      (x.warnings || []).forEach(w => { html += '<p class="rien">' + esc(w) + "</p>"; });
      html += '<p class="garantie">' + esc(x.privacy_note) + "</p></div>";

      if ((d.findings || []).length) {
        html += `<div class="bloc pleine"><h3>${t("f.iocsAnalysed", { a: d.iocs_analyzed, t: d.iocs_available })}</h3>
          <table class="audit-table"><thead><tr><th>${t("bu.indicator")}</th><th>${t("v.type")}</th>
          <th class="n">${t("bu.score")}</th><th>${t("bu.band")}</th><th>${t("bu.evidence")}</th></tr></thead><tbody>`;
        d.findings.forEach(f2 => {
          const b = bande(f2.band);
          html += `<tr><td>${esc(f2.ioc)}</td><td>${esc(f2.type)}</td>
            <td class="n" style="color:${b.c}">${f2.score}</td>
            <td style="color:${b.c}">${b.t}</td>
            <td style="font-family:var(--ui)">${esc((f2.evidence || "").slice(0, 90))}</td></tr>`;
        });
        html += "</tbody></table></div>";
      }
      if ((d.mitre_observed || []).length) {
        html += `<div class="bloc pleine"><h3>${t("f.mitreObserved")}</h3>`
              + d.mitre_observed.map(D.technique).join("") + "</div>";
      }
    }

    // ---- Analyse statique -------------------------------------------------
    if (d.static_analysis) {
      const s = d.static_analysis;
      html += `<div class="bloc pleine"><h3>${t("f.staticTitle")}</h3>`;

      // Contrainte absolue n.3. Elle etait dans un paragraphe en bas de
      // bloc ; c'est la premiere chose qu'un lecteur doit voir, et le
      // serveur la publie comme un champ — on l'affiche comme tel.
      if (s.executed === false) {
        html += `<p class="garantie-forte">
          <span class="puce" style="background:#00e5a0"></span>
          ${esc(t("f.neverExecuted"))}</p>`;
      }

      // Couverture : sur un gros fichier, la dissection ne porte que sur
      // une fenetre. Le rapport le disait en avertissement ; le chiffre
      // merite d'etre lu d'un coup d'oeil.
      if (s.coverage_percent != null && s.coverage_percent < 100) {
        const pct = s.coverage_percent;
        html += `<div class="couverture">
          <div class="couverture-tete">
            <span>${esc(t("f.coverage"))}</span>
            <span class="mono">${pct} %</span>
          </div>
          <span class="couverture-barre"><i style="width:${pct}%"></i></span>
          <p class="rien">${esc(t("f.coverageNote", {
            lu: global.OctupusPro.taille(s.scanned_bytes || 0),
            tout: global.OctupusPro.taille(s.total_bytes || 0) }))}</p>
        </div>`;
      }

      html += `<div class="src-meta">
          <span><em>${t("f.realType")}</em><b>${esc(s.file_type || "?")}</b></span>
          <span><em>${t("f.pe")}</em><b>${s.is_pe ? t("c.yes") : t("c.no")}</b></span>
          <span><em>${t("f.packed")}</em><b style="color:${s.packed ? "#ff8c42" : "inherit"}">${s.packed ? t("c.yes") : t("c.no")}</b></span>
          <span><em>${t("f.imports")}</em><b>${(s.suspect_imports || []).length}</b></span>
          <span><em>${t("f.registry")}</em><b>${(s.registry_keys || []).length}</b></span>
          <span><em>${t("f.persistence")}</em><b style="color:${(s.persistence_hints || []).length ? "#ff8c42" : "inherit"}">${(s.persistence_hints || []).length}</b></span>
          <span><em>${t("f.sections")}</em><b>${(s.sections || []).length}</b></span>
        </div>`;

      if ((s.suspect_imports || []).length) {
        html += D.repliable(t("f.importsTitle", { n: s.suspect_imports.length }),
          "<table class=\"kv\">" + s.suspect_imports.map(i =>
            `<tr><th class="mono">${esc(i.function)}</th><td>${esc(i.why)}
             <span class="zone">${esc(i.dll)}</span></td></tr>`
          ).join("") + "</table>", true);
      }
      if ((s.persistence_hints || []).length) {
        html += D.repliable(t("f.persistTitle", { n: s.persistence_hints.length }),
          '<p class="liste-cve mono">' + esc(s.persistence_hints.join(" · ")) + "</p>", true);
      }
      if ((s.sections || []).length) {
        html += D.repliable(t("f.sectionsTitle", { n: s.sections.length }),
          `<table class="audit-table"><thead><tr><th>${t("f.sections")}</th><th class="n">${t("f.rawSize")}</th>
           <th class="n">${t("f.virtualSize")}</th><th class="n">${t("f.entropy")}</th><th>${t("f.attributes")}</th></tr></thead><tbody>`
          + s.sections.map(x2 => `<tr>
              <td>${esc(x2.name)}</td><td class="n">${x2.raw_size}</td>
              <td class="n">${x2.virtual_size}</td>
              <td class="n" style="color:${x2.packed ? "#ff8c42" : "inherit"}">${x2.entropy}</td>
              <td>${x2.executable ? t("f.executable") + " " : ""}${x2.writable ? t("f.writable") : ""}${
                  (x2.executable && x2.writable) ? " — " + t("f.selfModifying") : ""}</td></tr>`).join("")
          + "</tbody></table>");
      }
      if ((s.registry_keys || []).length) {
        html += D.repliable(t("f.registryTitle", { n: s.registry_keys.length }),
          '<p class="liste-cve mono">' + esc(s.registry_keys.join(" · ")) + "</p>");
      }

      const io = s.extracted_iocs || {};
      [["ips", "f.hardIps"], ["domains", "f.hardDomains"],
       ["urls", "f.hardUrls"], ["hashes", "f.hardHashes"]].forEach(pair => {
        const liste = io[pair[0]] || [];
        if (liste.length) {
          html += D.repliable(t(pair[1]) + " (" + liste.length + ")",
            '<p class="liste-cve mono">' + esc(liste.join("  ·  ")) + "</p>", true);
        }
      });
      if (s.pe_metadata && Object.keys(s.pe_metadata).length) {
        html += D.repliable(t("f.peMeta"), D.tableDonnees(s.pe_metadata));
      }
      if ((s.mitre_hypotheses || []).length) {
        html += '<p class="src-mitre">' + t("f.hypotheses") + " "
              + s.mitre_hypotheses.map(id => '<span class="tech-id">' + esc(id) + "</span>").join(" ")
              + "</p>";
      }
      // Deux faits sont desormais affiches en tete, comme des donnees :
      // la non-execution et la couverture. Le serveur les redit en texte
      // libre — il le doit, ses clients MCP n'ont que du texte. Les
      // reafficher ici donnerait la meme phrase deux fois, et deux
      // arrondis differents pour une meme taille. Une seule occurrence.
      (s.warnings || []).forEach(w => {
        if (s.coverage_percent != null && s.coverage_percent < 100
            && String(w).indexOf("DEEP_SCAN_WINDOW_MB") !== -1) return;
        html += '<p class="rien">' + esc(w) + "</p>";
      });
      if (s.executed !== false) {
        html += '<p class="garantie">' + esc(s.analysis_note) + "</p>";
      }
      html += "</div>";

      if ((d.hardcoded_ioc_verdicts || []).length) {
        html += `<div class="bloc"><h3>${t("f.hardVerdicts")}</h3><table class="kv">`
          + d.hardcoded_ioc_verdicts.map(v => {
              const b = bande(v.band);
              return `<tr><th class="mono">${esc(v.ioc)}</th><td style="color:${b.c}">${v.score}/100 — ${b.t}</td></tr>`;
            }).join("") + "</table></div>";
      }
      if ((d.mitre_hypotheses || []).length) {
        html += `<div class="bloc pleine"><h3>${t("f.mitreDeduced")}</h3>`
              + d.mitre_hypotheses.map(D.technique).join("") + "</div>";
      }
      if (d.static_summary) {
        html += `<div class="bloc pleine"><h3>${t("b.summary")}</h3><pre class="formule">`
              + esc(d.static_summary) + "</pre></div>";
      }
    }

    // La narration est une restitution, pas une source : elle se place
    // avant la reponse brute, et porte sa mention d'origine.
    if (d.narrative && d.narrative.text) {
      html += '<div class="bloc pleine"><h3>' + t("b.narration") + "</h3>"
            + '<p class="narration">' + esc(d.narrative.text) + "</p>"
            + '<p class="rien">' + esc(d.narrative.note || "") + "</p></div>";
    }

    html += '<div class="bloc pleine"><h3>' + t("f.rawResponse") + "</h3>"
          + D.jsonBrut(d, t("b.rawJson")) + "</div>";
    html += "</div>";

    return avant + html;
  }

  global.OctupusFichiers = { rendu };
})(window);
