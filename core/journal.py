"""Journal quotidien des analyses — pour le rapport de fin de journee.

Pourquoi un fichier de plus
---------------------------
La session vit en memoire et disparait au redemarrage. Le journal d'audit
du cache, lui, ne garde volontairement que des CONDENSATS d'indicateurs
(REQ-S-02) : on ne peut rien en reconstruire.

Produire « le rapport de toutes les analyses du jour » demandait donc une
persistance dediee. Une ligne JSON par analyse, un fichier par jour.

Ce que cela implique, et qui doit etre dit
------------------------------------------
Ce journal contient les indicateurs EN CLAIR. C'est la difference avec le
journal d'audit, et c'est assume : un rapport qui ne nommerait pas les
indicateurs analyses ne servirait a rien.

Consequences, toutes prises en compte :

  * il vit dans reports/, deja exclu par .gitignore — il ne partira jamais
    dans un depot ;
  * il ne quitte jamais le poste : aucune route ne l'expose en dehors de
    127.0.0.1, et rien ne l'envoie a une source ;
  * il est purge avec la meme retention que le cache
    (config.CACHE_RETENTION_DAYS), pour la meme raison — une adresse IP
    est une donnee a caractere personnel au sens du RGPD ;
  * les analyses classees TLP:AMBER et TLP:RED y figurent : elles sont
    LOCALES par nature, et les exclure priverait justement l'analyste du
    compte rendu des cas les plus sensibles. Le cloisonnement interdit la
    sortie vers un tiers, pas la tenue d'un registre local. Mais elles n'y
    sont JAMAIS EN CLAIR : chaque ligne AMBER ou RED est chiffree avec la
    cle du cache (Fernet, cle dans le trousseau du systeme). Le cache etait
    chiffre pour que la base ne revele pas ce que la defense a vu ; laisser
    les memes indicateurs lisibles dans un fichier voisin annulait cette
    protection. Les niveaux CLEAR et GREEN, deja partis vers des sources
    publiques, restent lisibles : un journal qu'on peut parcourir au
    `grep` garde son interet pour eux.

Format : JSON Lines. Une ligne se lit sans charger tout le fichier, et
une ecriture interrompue ne corrompt que sa propre ligne.
"""
from __future__ import annotations

import json
import logging
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import config
from cache.database import get_fernet
from core.tlp import TLPLevel

log = logging.getLogger("threat_intel.journal")

DOSSIER = config.REPORTS_DIR / "journal"

# Une seule ecriture a la fois : le serveur MCP et le tableau de bord
# peuvent journaliser en meme temps.
_VERROU = threading.Lock()


def _fichier(jour: date | None = None) -> Path:
    jour = jour or datetime.now(timezone.utc).date()
    return DOSSIER / f"{jour.isoformat()}.jsonl"


def enregistrer(analyses: list) -> int:
    """Ajoute des analyses au journal du jour. Retourne le nombre ecrit.

    N'echoue jamais : un journal indisponible ne doit pas faire perdre une
    analyse. C'est un registre de confort, pas le resultat lui-meme.
    """
    if not analyses:
        return 0
    try:
        DOSSIER.mkdir(parents=True, exist_ok=True)
        chemin = _fichier()
        ecrites = 0
        with _VERROU:
            with open(chemin, "a", encoding="utf-8") as fh:
                for a in analyses:
                    # Echec PAR LIGNE : si le chiffrement d'une analyse
                    # sensible est impossible (trousseau indisponible), cette
                    # ligne-la n'est pas ecrite — jamais en clair — mais les
                    # autres le sont. Une exception remontant jusqu'ici
                    # abandonnait tout le lot, lignes CLEAR comprises.
                    try:
                        scellee = _sceller(_ligne(a))
                    except Exception as exc:
                        log.warning("Journal : une ligne n'a pas pu etre "
                                    "ecrite en toute securite (%s).",
                                    type(exc).__name__)
                        continue
                    fh.write(json.dumps(scellee, ensure_ascii=False,
                                        default=str) + "\n")
                    ecrites += 1
        return ecrites
    except Exception as exc:
        log.warning("Journal indisponible : %s", type(exc).__name__)
        return 0


def _sceller(ligne: dict) -> dict:
    """Chiffre une ligne classifiee AMBER ou RED ; laisse les autres en l'etat.

    Seuls l'horodatage et le niveau restent lisibles : de quoi trier, purger
    et compter, rien de plus.
    """
    niveau = TLPLevel.parse_prudent(ligne.get("tlp"))   # illisible : RED
    if not niveau.restricted:
        return ligne
    jeton = get_fernet().encrypt(
        json.dumps(ligne, ensure_ascii=False, default=str).encode("utf-8"))
    return {"at": ligne.get("at"), "tlp": niveau.value,
            "enc": jeton.decode("ascii")}


def _ouvrir(entree: dict) -> dict | None:
    """Dechiffre une ligne scellee. None si la cle ne correspond plus."""
    if "enc" not in entree:
        return entree
    try:
        clair = get_fernet().decrypt(entree["enc"].encode("ascii"))
        return json.loads(clair.decode("utf-8"))
    except Exception:
        return None


def _ligne(analyse) -> dict:
    """Ce qu'on garde d'une analyse : assez pour un rapport, pas plus."""
    return {
        "at": datetime.now(timezone.utc).isoformat(),
        "ioc": analyse.ioc.value,
        "type": analyse.ioc.type.value,
        "tlp": analyse.ioc.tlp.value,
        "score": round(analyse.score, 1),
        "band": analyse.band,
        "confidence": round(analyse.confidence, 3),
        "temporal_coverage": round(getattr(analyse, "temporal_coverage", 1.0), 3),
        "sources_responding": len(analyse.responding),
        "sources_total": len(analyse.results),
        "degraded": bool(analyse.degraded),
        "recommended_action": analyse.recommended_action,
        "mitre": [t["id"] for t in (analyse.mitre_techniques or [])][:20],
        "top_evidence": next(
            (r.evidence[0] for r in sorted(analyse.responding,
                                           key=lambda x: -x.score)
             if r.evidence), ""),
        "responding": [
            {"source": r.source, "score": round(r.score, 3),
             "status": r.status, "level": r.level.name}
            for r in sorted(analyse.responding, key=lambda x: -x.score)
        ],
    }


def lire(jour: date | None = None) -> list[dict]:
    """Analyses journalisees pour un jour donne, les plus recentes en tete.

    Une ligne illisible est ignoree, pas fatale : un journal partiellement
    corrompu vaut mieux qu'un rapport impossible a produire.
    """
    chemin = _fichier(jour)
    if not chemin.exists():
        return []
    entrees = []
    try:
        with open(chemin, encoding="utf-8") as fh:
            for numero, ligne in enumerate(fh, 1):
                ligne = ligne.strip()
                if not ligne:
                    continue
                try:
                    brute = json.loads(ligne)
                except json.JSONDecodeError:
                    log.info("Journal %s : ligne %d illisible, ignoree.",
                             chemin.name, numero)
                    continue
                entree = _ouvrir(brute)
                if entree is None:
                    log.info("Journal %s : ligne %d chiffree avec une autre "
                             "cle, ignoree.", chemin.name, numero)
                    continue
                entrees.append(entree)
    except OSError as exc:
        log.warning("Journal %s illisible : %s", chemin.name, exc)
        return []
    return entrees


def jours_disponibles(limite: int = 60) -> list[str]:
    """Dates pour lesquelles un journal existe, la plus recente en tete."""
    if not DOSSIER.exists():
        return []
    jours = sorted(
        (f.stem for f in DOSSIER.glob("*.jsonl") if f.stat().st_size),
        reverse=True,
    )
    return jours[:limite]


def resume(jour: date | None = None) -> dict:
    """Bilan d'une journee : de quoi ouvrir un rapport."""
    entrees = lire(jour)
    repartition: dict[str, int] = {}
    par_type: dict[str, int] = {}
    for e in entrees:
        repartition[e.get("band", "?")] = repartition.get(e.get("band", "?"), 0) + 1
        par_type[e.get("type", "?")] = par_type.get(e.get("type", "?"), 0) + 1

    # Les plus menacants : un indicateur analyse trois fois n'est pas trois
    # fois plus menacant. Il occupait pourtant trois lignes du classement,
    # et dix lignes ne montraient plus que quatre indicateurs distincts.
    # On garde son analyse la plus forte, et on dit combien de fois il est
    # passe — la repetition est une information, pas une ligne de plus.
    vus: dict[tuple, int] = {}
    meilleures: dict[tuple, dict] = {}
    for e in entrees:
        cle = (e.get("ioc"), e.get("type"))
        vus[cle] = vus.get(cle, 0) + 1
        garde = meilleures.get(cle)
        if garde is None or float(e.get("score") or 0) > float(
                garde.get("score") or 0):
            meilleures[cle] = e
    notables = sorted(
        (dict(e, analyses=vus[cle]) for cle, e in meilleures.items()),
        key=lambda e: -float(e.get("score") or 0))[:10]
    return {
        "date": (jour or datetime.now(timezone.utc).date()).isoformat(),
        "count": len(entrees),
        "distribution": repartition,
        "by_type": par_type,
        "degraded": sum(1 for e in entrees if e.get("degraded")),
        "notable": notables,
        "entries": entrees,
    }


def purger(jours: int | None = None) -> int:
    """Supprime les journaux plus vieux que la retention. Retourne le compte.

    Meme retention que le cache, et pour la meme raison : une adresse IP
    est une donnee a caractere personnel au sens du RGPD.
    """
    limite = jours if jours is not None else config.CACHE_RETENTION_DAYS
    if not DOSSIER.exists():
        return 0
    seuil = datetime.now(timezone.utc).date() - timedelta(days=limite)
    efface = 0
    for f in DOSSIER.glob("*.jsonl"):
        try:
            if date.fromisoformat(f.stem) < seuil:
                f.unlink()
                efface += 1
        except (ValueError, OSError):
            continue
    if efface:
        log.info("Journal : %d fichier(s) au-dela de %d jours supprime(s).",
                 efface, limite)
    return efface
