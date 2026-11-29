/* ====================================================================
   OCTUPUS MCP — confort d'usage professionnel
   Sélecteur de langue, dépôt de fichier, liste collée, exports,
   copie au presse-papiers et raccourcis clavier.
   ==================================================================== */
(function (global) {
  "use strict";

  const $  = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const t  = (k, v) => global.I18N.t(k, v);

  // ------------------------------------------------------------------
  // Notification brève
  // ------------------------------------------------------------------
  let minuterie = null;
  function toast(texte, type) {
    const el = $("#toast");
    if (!el) return;
    el.textContent = texte;
    el.className = "toast " + (type || "info");
    el.hidden = false;
    clearTimeout(minuterie);
    minuterie = setTimeout(() => { el.hidden = true; }, 2600);
  }

  // ------------------------------------------------------------------
  // Copie au presse-papiers
  // ------------------------------------------------------------------
  async function copier(texte) {
    try {
      await navigator.clipboard.writeText(texte);
      toast(t("c.copied") + " · " + texte.slice(0, 40), "ok");
      return true;
    } catch (e) {
      // Repli pour les contextes où l'API n'est pas disponible
      const z = document.createElement("textarea");
      z.value = texte;
      z.style.position = "fixed";
      z.style.opacity = "0";
      document.body.appendChild(z);
      z.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (e2) { ok = false; }
      document.body.removeChild(z);
      toast(ok ? t("c.copied") : t("e.clipboard"), ok ? "ok" : "ko");
      return ok;
    }
  }

  /** Rend copiable tout élément portant data-copier. */
  function brancherCopie() {
    document.addEventListener("click", ev => {
      const cible = ev.target.closest("[data-copier]");
      if (!cible) return;
      ev.preventDefault();
      copier(cible.dataset.copier || cible.textContent.trim());
    });
  }

  // ------------------------------------------------------------------
  // Sélecteur de langue
  // ------------------------------------------------------------------
  function brancherLangue(recharger) {
    function refleter() {
      $$(".lang").forEach(b =>
        b.classList.toggle("actif", b.dataset.lang === global.I18N.lang));
    }
    $$(".lang").forEach(b => b.addEventListener("click", () => {
      global.I18N.definir(b.dataset.lang);
      refleter();
      if (recharger) recharger();
    }));
    global.I18N.appliquer();
    refleter();
  }

  // ------------------------------------------------------------------
  // Dépôt de fichier : sélecteur natif + glisser-déposer
  // ------------------------------------------------------------------
  /**
   * @param form        le <form> concerné
   * @param surFichier  (File) => void, facultatif : la plupart des
   *                    formulaires relisent le fichier à l'envoi.
   */
  function brancherDepot(form, surFichier) {
    const prevenir = surFichier || function () {};
    const natif = $(".fichier-natif", form);
    const chemin = $("input[name=path]", form);

    if (natif) {
      natif.addEventListener("change", () => {
        if (natif.files && natif.files[0]) {
          const f = natif.files[0];
          montrerChoix(form, f);
          if (chemin) chemin.value = "";
          prevenir(f);
        }
      });
    }

    ["dragenter", "dragover"].forEach(e =>
      form.addEventListener(e, ev => {
        ev.preventDefault();
        form.classList.add("survol");
      }));
    ["dragleave", "drop"].forEach(e =>
      form.addEventListener(e, ev => {
        ev.preventDefault();
        if (e === "dragleave" && form.contains(ev.relatedTarget)) return;
        form.classList.remove("survol");
      }));

    form.addEventListener("drop", ev => {
      const f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
      if (!f) return;
      montrerChoix(form, f);
      if (chemin) chemin.value = "";
      if (natif) {
        // Refléter le fichier dans le champ natif quand le navigateur le permet
        try {
          const dt = new DataTransfer();
          dt.items.add(f);
          natif.files = dt.files;
        } catch (e) { /* non supporté : on garde la référence ci-dessous */ }
      }
      form._fichierDepose = f;
      prevenir(f);
    });
  }

  function montrerChoix(form, fichier) {
    let note = $(".choix-fait", form);
    if (!note) {
      note = document.createElement("p");
      note.className = "choix-fait";
      // La confirmation se place sous la zone de depot, pas dedans :
      // elle rend compte d'un choix fait, elle n'invite plus a en faire un.
      const apres = $(".depot", form);
      if (apres) apres.after(note); else form.appendChild(note);
    }
    note.innerHTML = '<span class="puce" style="background:#00e5a0"></span> '
      + escapeHtml(fichier.name) + ' <span class="zone">' + taille(fichier.size) + "</span>";
  }

  function fichierDe(form) {
    const natif = $(".fichier-natif", form);
    if (natif && natif.files && natif.files[0]) return natif.files[0];
    return form._fichierDepose || null;
  }

  function taille(n) {
    const u = ["B", "KB", "MB", "GB"];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n : n.toFixed(1)) + " " + u[i];
  }

  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  const PLAFOND_DEPOT = 512 * 1024 * 1024;

  /** Envoie un fichier au serveur local pour analyse. */
  async function envoyer(fichier, route, tlp, extras) {
    // Refuser ici plutôt qu'après le transfert : au-dessus du plafond, le
    // champ « chemin » lit le fichier sur place, sans aucune copie.
    if (fichier.size > PLAFOND_DEPOT) {
      toast(t("f.tooLarge"), "ko");
      return { ok: false, data: { error: t("f.tooLarge") } };
    }

    const fd = new FormData();
    fd.append("file", fichier, fichier.name);
    fd.append("route", route);
    fd.append("tlp", tlp || "CLEAR");
    Object.keys(extras || {}).forEach(k => fd.append(k, String(extras[k])));

    const r = await fetch("/api/upload", { method: "POST", body: fd });
    const d = await r.json().catch(() => ({ error: t("c.unreadable") }));
    return { ok: r.ok, data: d };
  }

  // ------------------------------------------------------------------
  // Exports
  // ------------------------------------------------------------------
  function brancherExports() {
    $$("[data-export]").forEach(b => b.addEventListener("click", async () => {
      const fmt = b.dataset.export;
      b.disabled = true;
      try {
        const r = await fetch("/api/export/" + fmt);
        if (!r.ok) {
          const d = await r.json().catch(() => ({}));
          toast(d.error || t("e.exportFailed"), "ko");
          return;
        }
        const blob = await r.blob();
        const entete = r.headers.get("Content-Disposition") || "";
        const m = entete.match(/filename="([^"]+)"/);
        const nom = m ? m[1] : "octupus_session." + fmt;

        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = nom;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(url), 4000);
        toast(nom + " · " + taille(blob.size), "ok");
      } catch (e) {
        toast(t("e.exportFailed"), "ko");
      } finally {
        b.disabled = false;
      }
    }));
  }

  // ------------------------------------------------------------------
  // Raccourcis clavier
  // ------------------------------------------------------------------
  function brancherRaccourcis(montrer) {
    document.addEventListener("keydown", ev => {
      const dansChamp = /^(INPUT|TEXTAREA|SELECT)$/.test(
        (ev.target.tagName || "").toUpperCase());

      // Échap : quitter le champ courant
      if (ev.key === "Escape" && dansChamp) { ev.target.blur(); return; }

      // Ctrl/Cmd + Entrée : soumettre depuis une zone de texte
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter" && dansChamp) {
        const f = ev.target.closest("form");
        if (f) { ev.preventDefault(); f.requestSubmit(); }
        return;
      }

      if (dansChamp || ev.ctrlKey || ev.metaKey || ev.altKey) return;

      // / : aller au champ de recherche
      if (ev.key === "/") {
        ev.preventDefault();
        montrer("analyse");
        const c = $("#saisie-ioc");
        if (c) { c.focus(); c.select(); }
        return;
      }
      // 1-7 : changer de vue
      const vues = ["triage", "analyse", "fichiers", "masse", "session", "diagnostic", "sources"];
      const n = parseInt(ev.key, 10);
      if (n >= 1 && n <= vues.length) {
        ev.preventDefault();
        montrer(vues[n - 1]);
      }
    });
  }

  global.OctupusPro = {
    toast, copier, brancherCopie, brancherLangue, brancherDepot,
    fichierDe, envoyer, brancherExports, brancherRaccourcis, taille,
  };
})(window);
