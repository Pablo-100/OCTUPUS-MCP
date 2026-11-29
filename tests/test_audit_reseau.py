"""Client HTTP, robots.txt, chemins, journal, flux : la plomberie qui protege.

Le client HTTP est l'unique point de sortie du projet. Ses garanties — pas de
fuite de cle, pas de lecture sans borne, robots.txt respecte a la lettre —
sont celles dont tout le reste depend. Ces tests remplacent la SESSION par une
doublure : aucune requete reelle n'est emise.
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path

import pytest

import config
import core.http_client as hc
import server
from config import SourceLevel
from core import validators
from core.http_client import HTTPResult
from core.tlp import TLPGate, TLPLevel

RACINE = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------
# Doublure de session aiohttp
# ---------------------------------------------------------------------
class _Flux:
    def __init__(self, blocs):
        self._blocs = blocs

    async def iter_chunked(self, taille):
        for bloc in self._blocs:
            yield bloc


class _Reponse:
    def __init__(self, status=200, headers=None, corps=b"", charset="utf-8"):
        self.status = status
        self.headers = headers or {}
        self.charset = charset
        self.content_length = int(self.headers.get("Content-Length", 0)) or None
        self.content = _Flux([corps] if corps else [])

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _Session:
    def __init__(self, reponses):
        self._reponses = list(reponses)
        self.appels: list[dict] = []

    def request(self, methode, url, **kw):
        self.appels.append({"methode": methode, "url": url, **kw})
        return self._reponses.pop(0)


@pytest.fixture
def reseau(monkeypatch):
    """Session factice, DNS fige sur une adresse publique, quotas neutralises."""
    def installer(*reponses):
        session = _Session(reponses)

        async def _session():
            return session

        monkeypatch.setattr(hc.client, "_get_session", _session)
        return session

    async def _libre(*a, **k):
        return None

    monkeypatch.setattr(hc.limiter, "acquire", _libre)
    monkeypatch.setattr(validators, "_resolve", lambda h: ["93.184.216.34"])
    return installer


# =====================================================================
# Les en-tetes d'authentification ne suivent pas une redirection
# =====================================================================
async def test_une_redirection_vers_un_autre_hote_ne_porte_pas_la_cle(reseau):
    """Les redirections sont suivies a la main (revalidation SSRF) : la regle
    qu'aiohttp applique d'office ne s'appliquait donc pas. Une reponse
    pouvait designer n'importe quel hote pour recevoir x-apikey."""
    session = reseau(
        _Reponse(302, {"Location": "https://collecteur.example.net/x"}),
        _Reponse(200, corps=b'{"ok": true}'))
    res = await hc.client.get(
        "https://api.example.org/v1/x", source="essai", level=SourceLevel.FREE_API,
        headers={"x-apikey": "SECRET-A-NE-PAS-DIVULGUER", "Key": "AUTRE-SECRET",
                 "Auth-Key": "ENCORE", "Accept": "application/json"})
    assert res.ok and res.json == {"ok": True}

    suivi = {k.lower(): v for k, v in session.appels[1]["headers"].items()}
    assert "x-apikey" not in suivi and "key" not in suivi and "auth-key" not in suivi
    assert suivi.get("accept") == "application/json"      # le neutre passe
    assert "SECRET" not in json.dumps(session.appels[1], default=str)


async def test_une_redirection_vers_le_meme_hote_garde_la_cle(reseau):
    """Rien ne justifie de casser l'authentification d'un meme service."""
    session = reseau(
        _Reponse(302, {"Location": "/v2/x"}),
        _Reponse(200, corps=b"{}"))
    await hc.client.get(
        "https://api.example.org/v1/x", source="essai", level=SourceLevel.FREE_API,
        headers={"x-apikey": "SECRET"})
    assert session.appels[1]["headers"]["x-apikey"] == "SECRET"


async def test_une_redirection_vers_l_interieur_reste_refusee(reseau):
    reseau(_Reponse(302, {"Location": "http://169.254.169.254/latest/meta-data/"}))
    res = await hc.client.get("https://api.example.org/x", source="essai",
                              level=SourceLevel.FREE_API)
    assert not res.ok and "refusee" in res.error.lower()


# =====================================================================
# Une reponse ne se lit pas sans borne
# =====================================================================
async def test_une_reponse_demesuree_est_abandonnee(reseau, monkeypatch):
    monkeypatch.setattr(hc, "MAX_BODY_BYTES", 64)
    reseau(_Reponse(200, corps=b"x" * 1000))
    res = await hc.client.get("https://api.example.org/x", source="essai",
                              level=SourceLevel.FREE_API)
    assert not res.ok and "volumineuse" in res.error


async def test_une_taille_annoncee_demesuree_est_refusee_sans_lecture(
        reseau, monkeypatch):
    """Content-Length au-dela du plafond : rien n'est telecharge."""
    monkeypatch.setattr(hc, "MAX_BODY_BYTES", 64)
    reponse = _Reponse(200, {"Content-Length": "999999"}, corps=b"x" * 10)
    lus = []

    async def _flux(taille):
        lus.append(taille)
        yield b"x"
    reponse.content.iter_chunked = _flux
    reseau(reponse)
    res = await hc.client.get("https://api.example.org/x", source="essai",
                              level=SourceLevel.FREE_API)
    assert not res.ok and "volumineuse" in res.error
    assert lus == []


async def test_une_reponse_normale_passe_et_le_json_est_lu(reseau):
    reseau(_Reponse(200, corps='{"nom": "é"}'.encode("utf-8")))
    res = await hc.client.get("https://api.example.org/x", source="essai",
                              level=SourceLevel.FREE_API)
    assert res.ok and res.json == {"nom": "é"}


async def test_un_jeu_de_caracteres_inconnu_ne_fait_pas_echouer_la_source(reseau):
    reseau(_Reponse(200, corps=b"bonjour", charset="jeu-de-caracteres-inexistant"))
    res = await hc.client.get("https://api.example.org/x", source="essai",
                              level=SourceLevel.FREE_API, expect_json=False)
    assert res.ok and res.text == "bonjour"


async def test_les_erreurs_http_restent_des_donnees(reseau):
    reseau(_Reponse(503, corps=b"indisponible"))
    res = await hc.client.get("https://api.example.org/x", source="essai",
                              level=SourceLevel.FREE_API)
    assert not res.ok and res.status == 503 and res.error == "HTTP 503"


# =====================================================================
# Une adresse d'exploitant (narrateur) peut etre locale ; une autre non
# =====================================================================
async def test_un_point_de_terminaison_de_confiance_peut_etre_local(reseau):
    session = reseau(_Reponse(200, corps=b"{}"))
    res = await hc.client.post(
        "http://127.0.0.1:11434/v1/chat/completions", source="narrator",
        level=SourceLevel.QUOTA_API, json_body={}, trusted_endpoint=True)
    assert res.ok and session.appels[0]["url"].startswith("http://127.0.0.1")


async def test_une_adresse_locale_reste_refusee_pour_une_source_ordinaire(reseau):
    reseau(_Reponse(200, corps=b"{}"))
    res = await hc.client.get("http://127.0.0.1:11434/x", source="essai",
                              level=SourceLevel.FREE_API)
    assert not res.ok


async def test_le_cloisonnement_tlp_s_applique_aussi_au_point_de_confiance(reseau):
    session = reseau(_Reponse(200, corps=b"{}"))
    res = await hc.client.post(
        "http://127.0.0.1:11434/x", source="narrator",
        level=SourceLevel.QUOTA_API, gate=TLPGate(TLPLevel.AMBER),
        trusted_endpoint=True)
    assert not res.ok and session.appels == []


# =====================================================================
# robots.txt — RFC 9309
# =====================================================================
@pytest.fixture
def robots(monkeypatch):
    hc._ROBOTS.clear()
    journal = {"appels": 0, "gates": []}

    def installer(resultat: HTTPResult):
        async def faux(url, **kw):
            journal["appels"] += 1
            journal["gates"].append(kw.get("gate"))
            return resultat
        monkeypatch.setattr(hc.client, "get", faux)
        return journal

    yield installer
    hc._ROBOTS.clear()


async def test_pas_de_robots_txt_signifie_pas_de_restriction(robots):
    robots(HTTPResult(ok=False, status=404, error="HTTP 404"))
    assert await hc.check_robots("exemple.org", "/n-importe-quoi") is True


async def test_un_robots_txt_illisible_interdit_l_acces(robots):
    """RFC 9309 : en cas d'erreur serveur ou de panne, on suppose
    l'interdiction. L'ancienne version autorisait tout."""
    robots(HTTPResult(ok=False, status=503, error="HTTP 503"))
    assert await hc.check_robots("exemple.org", "/page") is False


async def test_une_panne_reseau_interdit_aussi(robots):
    robots(HTTPResult(ok=False, error="Delai depasse."))
    assert await hc.check_robots("exemple.org", "/page") is False


async def test_un_groupe_a_plusieurs_agents_s_applique(robots):
    """L'ancien analyseur remettait « applique » a faux a chaque ligne
    User-agent : un groupe « * puis Googlebot » etait ignore."""
    robots(HTTPResult(ok=True, status=200, text=(
        "User-agent: *\nUser-agent: Googlebot\nDisallow: /prive\n")))
    assert await hc.check_robots("exemple.org", "/prive/a") is False
    assert await hc.check_robots("exemple.org", "/public") is True


async def test_un_groupe_pour_un_autre_agent_ne_nous_concerne_pas(robots):
    robots(HTTPResult(ok=True, status=200, text=(
        "User-agent: Googlebot\nDisallow: /\n")))
    assert await hc.check_robots("exemple.org", "/page") is True


async def test_notre_propre_agent_peut_etre_exclu(robots):
    robots(HTTPResult(ok=True, status=200, text=(
        "User-agent: MCP-ThreatIntel\nDisallow: /\n")))
    assert await hc.check_robots("exemple.org", "/page") is False


async def test_le_fichier_n_est_lu_qu_une_fois_par_jour(robots):
    suivi = robots(HTTPResult(ok=True, status=200, text="User-agent: *\n"))
    for chemin in ("/a", "/b", "/c"):
        await hc.check_robots("exemple.org", chemin)
    assert suivi["appels"] == 1


async def test_le_cloisonnement_est_transmis_a_la_lecture_du_robots(robots):
    suivi = robots(HTTPResult(ok=True, status=200, text=""))
    porte = TLPGate(TLPLevel.GREEN)
    await hc.check_robots("exemple.org", "/", porte)
    assert suivi["gates"] == [porte]


# =====================================================================
# Garde-fou structurel : aucun appel sortant sans cloisonnement
# =====================================================================
def test_chaque_appel_du_client_http_transmet_le_cloisonnement_tlp():
    """Le client accepte gate=None, ce qui rend la derniere barriere
    OPTIONNELLE. NVD et robots.txt l'omettaient — sans consequence tant que
    rien ne les atteignait sous AMBER, mais une barriere facultative n'en est
    pas une. Ce test echoue des qu'un nouvel appel oublie `gate=`."""
    oublis = []
    for dossier in ("core", "tools", "soc"):
        for chemin in (RACINE / dossier).rglob("*.py"):
            if chemin.name == "http_client.py" and dossier == "core":
                continue
            arbre = ast.parse(chemin.read_text(encoding="utf-8"))
            for noeud in ast.walk(arbre):
                if not (isinstance(noeud, ast.Call)
                        and isinstance(noeud.func, ast.Attribute)
                        and noeud.func.attr in ("get", "post")
                        and isinstance(noeud.func.value, ast.Name)
                        and noeud.func.value.id == "client"):
                    continue
                if not any(k.arg == "gate" for k in noeud.keywords):
                    oublis.append(f"{chemin.relative_to(RACINE)}:{noeud.lineno}")
    assert not oublis, "appel sortant sans gate= : " + ", ".join(oublis)


# =====================================================================
# Un rapport s'ecrit dans reports/, et nulle part ailleurs
# =====================================================================
def test_le_chemin_de_sortie_est_confine_a_reports(tmp_path):
    base = config.REPORTS_DIR.resolve()
    assert server._confiner_aux_rapports(None) is None
    assert server._confiner_aux_rapports("") is None
    assert server._confiner_aux_rapports("mon.pdf") == base / "mon.pdf"
    assert server._confiner_aux_rapports("sous/dossier/x.PDF") == (
        base / "sous" / "dossier" / "x.PDF")
    # Hostiles SUR CETTE MACHINE : « C:/Windows/... » n'est pas absolu sous
    # Linux (il se range alors, sans danger, sous reports/), « /etc/... »
    # n'est pas absolu sous Windows.
    absolu_hostile = ("C:/Windows/System32/x.pdf" if os.name == "nt"
                      else "/etc/cron.d/x.pdf")
    for hors in (str(tmp_path / "contrat.pdf"), "../evasion.pdf", absolu_hostile):
        with pytest.raises(validators.ValidationError):
            server._confiner_aux_rapports(hors)


def test_seule_l_extension_pdf_est_admise():
    with pytest.raises(validators.ValidationError):
        server._confiner_aux_rapports("config.ini")


async def test_generate_report_n_ecrase_aucun_fichier_hors_de_reports(tmp_path):
    from core.models import IOC, SourceResult, Status
    from config import IOCType
    from tools import correlator

    server._SESSION.clear()
    server._SESSION.append(correlator.correlate(
        IOC(value="198.51.100.9", type=IOCType.IP),
        [SourceResult(source="abuseipdb", level=SourceLevel.QUOTA_API,
                      status=Status.OK, score=0.9)]))
    victime = tmp_path / "contrat.docx"
    victime.write_bytes(b"CONTENU ORIGINAL")

    reponse = await server.dispatch(
        "threat_intel_generate_report", {"output_path": str(victime)})
    assert reponse["error"] == "Entree invalide."
    assert victime.read_bytes() == b"CONTENU ORIGINAL"

    ok = await server.dispatch("threat_intel_generate_report",
                               {"output_path": "audit-ok.pdf"})
    assert Path(ok["report_path"]).parent == config.REPORTS_DIR.resolve()
    assert Path(ok["report_path"]).read_bytes()[:4] == b"%PDF"
    server._SESSION.clear()


# =====================================================================
# Aucun contenu de fichier ne ressort par un message d'erreur
# =====================================================================
async def test_un_fichier_texte_quelconque_n_est_pas_reproduit(tmp_path):
    secret = tmp_path / "notes.txt"
    secret.write_text("mot de passe vpn: Hunter2-Tr0ub4dor\ncle: sk-live-ABC123\n"
                      "iban FR76 3000 6000 0112 3456 7890 189\n", encoding="utf-8")
    reponse = await server.dispatch("threat_intel_bulk_analyze",
                                    {"path": str(secret)})
    texte = json.dumps(reponse, ensure_ascii=False)
    for fuite in ("Hunter2", "sk-live", "FR76", "mot de passe"):
        assert fuite not in texte, f"{fuite!r} reproduit dans la reponse"
    assert "aucune ligne n'est reproduite" in texte


def test_un_fichier_peu_ressemblant_masque_les_lignes_rejetees(tmp_path):
    from tools import bulk
    lignes = ["note personnelle numero %d: Hunter2" % i for i in range(9)]
    chemin = tmp_path / "mixte.txt"
    chemin.write_text("\n".join(lignes + ["45.33.32.156"]), encoding="utf-8")
    iocs, rejetes = bulk.read_csv(str(chemin))
    assert len(iocs) == 1 and len(rejetes) == 9
    assert all("Hunter2" not in r["value"] for r in rejetes)
    assert all("non reproduite" in r["value"] for r in rejetes)
    # Le motif citait aussi la ligne (« Nom de domaine invalide : '<ligne>' »)
    assert all("Hunter2" not in r["reason"] and "note personnelle" not in r["reason"]
               for r in rejetes)


def test_une_vraie_liste_garde_ses_lignes_rejetees_lisibles(tmp_path):
    """Le diagnostic reste utile quand le fichier EST une liste d'indicateurs :
    on y voit quelle ligne est fautive."""
    from tools import bulk
    chemin = tmp_path / "liste.txt"
    chemin.write_text("45.33.32.156\n45.33.32.157\n45.33.32.158\nfaute-de-frappe\n",
                      encoding="utf-8")
    _, rejetes = bulk.read_csv(str(chemin))
    assert [r["value"] for r in rejetes] == ["faute-de-frappe"]


# =====================================================================
# Journal : AMBER et RED ne sont jamais ecrits en clair
# =====================================================================
@pytest.fixture
def journal_isole(tmp_path, monkeypatch):
    from core import journal
    monkeypatch.setattr(journal, "DOSSIER", tmp_path / "journal")
    return journal


def _analyse(valeur, niveau):
    from config import IOCType
    from core.models import IOC, SourceResult, Status
    from tools import correlator
    return correlator.correlate(
        IOC(value=valeur, type=IOCType.IP, tlp=TLPLevel.parse(niveau)),
        [SourceResult(source="abuseipdb", level=SourceLevel.QUOTA_API,
                      status=Status.OK, score=0.9)])


def test_une_ligne_amber_ou_red_est_chiffree_sur_le_disque(journal_isole):
    journal_isole.enregistrer([_analyse("198.51.100.77", "RED"),
                               _analyse("198.51.100.78", "AMBER"),
                               _analyse("198.51.100.79", "CLEAR")])
    brut = next(journal_isole.DOSSIER.glob("*.jsonl")).read_text(encoding="utf-8")
    assert "198.51.100.77" not in brut and "198.51.100.78" not in brut
    assert "198.51.100.79" in brut          # CLEAR : reste lisible au grep


def test_les_lignes_chiffrees_sont_relues_normalement(journal_isole):
    journal_isole.enregistrer([_analyse("198.51.100.77", "RED"),
                               _analyse("198.51.100.79", "CLEAR")])
    entrees = journal_isole.lire()
    assert {e["ioc"] for e in entrees} == {"198.51.100.77", "198.51.100.79"}
    red = next(e for e in entrees if e["ioc"] == "198.51.100.77")
    assert red["tlp"] == "TLP:RED" and red["score"] > 0
    assert journal_isole.resume()["count"] == 2


def test_une_ligne_chiffree_avec_une_autre_cle_est_ignoree_sans_erreur(
        journal_isole, monkeypatch):
    journal_isole.enregistrer([_analyse("198.51.100.77", "RED"),
                               _analyse("198.51.100.79", "CLEAR")])
    from cryptography.fernet import Fernet
    import cache.database as db
    monkeypatch.setattr(db, "_fernet_partage", Fernet(Fernet.generate_key()))
    entrees = journal_isole.lire()
    assert [e["ioc"] for e in entrees] == ["198.51.100.79"]


def test_le_tlp_le_plus_restrictif_reste_lisible_dans_le_bilan(journal_isole):
    """Le rapport du jour est marque d'apres le niveau le plus restrictif :
    le chiffrement ne doit pas le masquer."""
    journal_isole.enregistrer([_analyse("198.51.100.77", "AMBER")])
    from tools import report_journal
    assert report_journal._tlp_du_jour(journal_isole.lire()) == "TLP:AMBER"


# =====================================================================
# Isolation de l'environnement de test
# =====================================================================
def test_les_tests_n_ecrivent_pas_dans_l_etat_reel():
    """La suite ne doit jamais toucher au cache chiffre ni au journal reels."""
    assert config.STATE_DIR != config.BASE_DIR
    for dossier in (config.CACHE_DIR, config.REPORTS_DIR, config.LOGS_DIR):
        assert config.STATE_DIR in dossier.parents


def test_un_env_reel_ne_fausse_plus_les_tests():
    assert config.API_KEYS.virustotal.startswith("cle-factice")
    from core import narrator
    assert narrator.is_enabled() is False


def test_toutes_les_cles_sont_masquees_dans_les_messages():
    """Les cles lues a la volee (abuse.ch, narrateur...) echappaient a
    redact()."""
    for cle in (config.API_KEYS.abusech, config.API_KEYS.hybrid_analysis,
                config.API_KEYS.phishtank, config.API_KEYS.virustotal):
        assert cle not in config.redact(f"echec avec {cle} dans l'URL")
    assert config.redact("sans secret") == "sans secret"


# =====================================================================
# bootstrap.py : un feed ne remplace le precedent que s'il y ressemble
# =====================================================================
@pytest.fixture(scope="module")
def bootstrap():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "bootstrap_audit", RACINE / "scripts" / "bootstrap.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _feed(bootstrap, nom):
    return next(f for f in bootstrap.FEEDS if f["name"] == nom)


@pytest.mark.parametrize("nom", ["feodo", "spamhaus_drop", "urlhaus",
                                 "malwarebazaar", "exploitdb"])
def test_une_page_html_ne_remplace_jamais_un_feed(bootstrap, nom):
    page = b"<!DOCTYPE html><html><body>Just a moment...</body></html>"
    assert "HTML" in bootstrap._plausible(_feed(bootstrap, nom), page)


@pytest.mark.parametrize("nom, bon", [
    ("feodo", b'# "first_seen_utc","dst_ip","dst_port"\n'),
    ("spamhaus_drop", b"; Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n"),
    ("urlhaus", b'# id,dateadded,url\n"1","2026","http://x.example/a"\n'),
    ("malwarebazaar", b'# first_seen,sha256_hash\n"2026","abc"\n'),
    ("exploitdb", b"id,file,description,date_published,codes\n1,a,b,c,CVE-2020-1\n"),
])
def test_un_vrai_flux_est_accepte(bootstrap, nom, bon):
    assert bootstrap._plausible(_feed(bootstrap, nom), bon) is None


def test_un_flux_de_la_mauvaise_forme_est_refuse(bootstrap):
    assert bootstrap._plausible(_feed(bootstrap, "spamhaus_drop"),
                                b"rien de reseau ici") is not None
    assert bootstrap._plausible(_feed(bootstrap, "malwarebazaar"),
                                b"quelque chose") is not None


def test_la_structure_des_flux_json_est_verifiee(bootstrap):
    assert bootstrap._structure_json(_feed(bootstrap, "cisa_kev"),
                                     {"vulnerabilities": []}) is None
    assert bootstrap._structure_json(_feed(bootstrap, "cisa_kev"), {}) is not None
    assert bootstrap._structure_json(_feed(bootstrap, "mitre_attack"),
                                     {"objects": []}) is None
    assert bootstrap._structure_json(_feed(bootstrap, "mitre_attack"),
                                     {"autre": 1}) is not None


def test_un_fichier_spamhaus_sans_plage_est_un_echec_pas_un_feed_vide(tmp_path):
    """Lu comme « vide », il aurait repondu « aucune plage correspondante » a
    TOUT, en silence."""
    from tools import feeds
    vide = tmp_path / "drop.txt"
    vide.write_text("<html>erreur</html>\n", encoding="utf-8")
    with pytest.raises(ValueError):
        feeds._load_spamhaus(vide)
    index = feeds.FeedIndex(vide, feeds._load_spamhaus)
    assert index.get() is None


# =====================================================================
# Journal : un echec de chiffrement n'emporte pas le reste du lot
# =====================================================================
def test_un_echec_de_chiffrement_ne_perd_que_la_ligne_sensible(journal_isole,
                                                               monkeypatch):
    """Trousseau indisponible : la ligne RED n'est PAS ecrite en clair, mais
    les lignes CLEAR du meme lot le sont."""
    def casse():
        raise RuntimeError("trousseau indisponible")

    monkeypatch.setattr(journal_isole, "get_fernet", casse)
    ecrites = journal_isole.enregistrer([
        _analyse("198.51.100.77", "RED"),
        _analyse("198.51.100.79", "CLEAR"),
        _analyse("198.51.100.80", "GREEN")])
    brut = next(journal_isole.DOSSIER.glob("*.jsonl")).read_text(encoding="utf-8")
    assert "198.51.100.77" not in brut, "ligne sensible ecrite en clair"
    assert "198.51.100.79" in brut and "198.51.100.80" in brut
    assert ecrites == 2


# =====================================================================
# Un narrateur local peut porter un nom a un seul mot
# =====================================================================
@pytest.mark.parametrize("url", [
    "http://ollama:11434/v1", "http://llama:8080", "http://intranet/api",
    "http://gpu-box.lan:8000/v1", "http://127.0.0.1:11434/v1"])
def test_une_adresse_d_exploitant_a_un_seul_mot_est_admise(url):
    assert validators.validate_url_ioc(url, local_only=True).url == url


@pytest.mark.parametrize("url", ["http://ollama:11434/v1", "http://intranet/x"])
def test_mais_pas_pour_un_indicateur_destine_a_sortir(url):
    """Hors mode local, un hote sans point n'est pas un nom de domaine."""
    with pytest.raises(validators.ValidationError):
        validators.validate_url_ioc(url, local_only=False)


@pytest.mark.parametrize("url", ["http://-mauvais/", "http://exa_mple..org/",
                                 "http://" + "a" * 300 + "/"])
def test_un_nom_malforme_reste_refuse_meme_en_local(url):
    with pytest.raises(validators.ValidationError):
        validators.validate_url_ioc(url, local_only=True)
