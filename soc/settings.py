"""Reglages de la couche SOC.

Tout vient de l'environnement et se relit A CHAUD (aucune valeur figee a
l'import) : un test, ou un exploitant qui recharge sa configuration, voit le
changement sans redemarrer. Aucun secret n'est ecrit ici (REQ-S-02).
"""
from __future__ import annotations

import hmac
import ipaddress
import os
from pathlib import Path

import config

LOOPBACK = {"127.0.0.1", "localhost", "::1"}

# Suffixes qui designent un reseau interne, quelle que soit l'organisation.
_SUFFIXES_INTERNES = (".local", ".lan", ".internal", ".intranet", ".corp",
                      ".home.arpa", ".localdomain")


def _liste(nom: str, defaut: str = "") -> list[str]:
    return [x.strip() for x in os.getenv(nom, defaut).split(",") if x.strip()]


def _bool(nom: str, defaut: bool = False) -> bool:
    return os.getenv(nom, "true" if defaut else "false").strip().lower() in (
        "1", "true", "yes", "oui")


def _int(nom: str, defaut: int) -> int:
    try:
        return int(os.getenv(nom, "") or defaut)
    except ValueError:
        return defaut


# -- stockage ----------------------------------------------------------
def db_path() -> Path:
    brut = os.getenv("SOC_DB_PATH")
    # Sous cache/ : deja exclu de Git (cache/*.db), et jamais dans le paquet soc/.
    return Path(brut) if brut else config.CACHE_DIR / "soc.db"


def blocklist_path() -> Path:
    brut = os.getenv("SOC_BLOCKLIST_FILE")
    return Path(brut) if brut else config.REPORTS_DIR / "blocklist.txt"


# -- exposition reseau et authentification -----------------------------
def bind_host() -> str:
    return os.getenv("SOC_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1"


def bind_port() -> int:
    return _int("SOC_PORT", 8420)


def tls_files() -> tuple[str, str] | None:
    cert, cle = os.getenv("SOC_TLS_CERT", ""), os.getenv("SOC_TLS_KEY", "")
    return (cert, cle) if cert and cle else None


def allowed_hosts() -> set[str]:
    """Noms sous lesquels un client DISTANT peut joindre le service."""
    return {h.lower() for h in _liste("SOC_ALLOWED_HOSTS")}


JETON_LONGUEUR_MIN = 24


def api_tokens() -> dict[str, str]:
    """jeton -> acteur. SOC_API_TOKEN (acteur « api ») et SOC_API_TOKENS
    (« nom:jeton,nom:jeton », un jeton par analyste ou par integration)."""
    out: dict[str, str] = {}
    unique = os.getenv("SOC_API_TOKEN", "").strip()
    if unique:
        out[unique] = "api"
    for paire in _liste("SOC_API_TOKENS"):
        nom, _, jeton = paire.partition(":")
        if nom.strip() and jeton.strip():
            out[jeton.strip()] = nom.strip()
    return out


def acteur_du_jeton(presente: str) -> str | None:
    """Acteur associe a un jeton, ou None. Comparaison a temps constant,
    sans sortie anticipee : le temps de reponse ne dit rien du jeton."""
    trouve = None
    candidat = (presente or "").encode("utf-8")
    for jeton, acteur in api_tokens().items():
        if hmac.compare_digest(jeton.encode("utf-8"), candidat):
            trouve = acteur
    return trouve


def est_bouclage(hote: str) -> bool:
    return (hote or "").strip("[]").lower() in LOOPBACK


# -- reseau interne et politique TLP -----------------------------------
def internal_networks() -> list:
    """Plages considerees comme internes, EN PLUS des plages privees."""
    out = []
    for cidr in _liste("SOC_INTERNAL_NETWORKS"):
        try:
            out.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return out


def internal_domains() -> list[str]:
    return [d.lower().lstrip(".") for d in _liste("SOC_INTERNAL_DOMAINS")]


def suffixes_internes() -> tuple[str, ...]:
    return _SUFFIXES_INTERNES + tuple("." + d for d in internal_domains())


def default_tlp() -> str:
    return os.getenv("SOC_DEFAULT_TLP", "GREEN").strip().upper() or "GREEN"


def sensitive_groups() -> set[str]:
    """Groupes de regles dont les indicateurs ne quittent jamais le poste."""
    return {g.lower() for g in _liste("SOC_SENSITIVE_RULE_GROUPS")}


def critical_assets() -> list[str]:
    """Noms ou adresses d'actifs critiques (sous-chaine, insensible a la casse)."""
    return [a.lower() for a in _liste("SOC_CRITICAL_ASSETS")]


# -- comportement ------------------------------------------------------
def workers() -> int:
    return max(1, _int("SOC_WORKERS", 3))


def reuse_minutes() -> int:
    return _int("SOC_REUSE_MINUTES", 15)


def dedup_minutes() -> int:
    return _int("SOC_DEDUP_MINUTES", 60)


def max_iocs_per_alert() -> int:
    return max(1, _int("SOC_MAX_IOCS_PER_ALERT", 15))


def rescore_minutes() -> int:
    """0 desactive la re-evaluation periodique."""
    return _int("SOC_RESCORE_MINUTES", 30)


def store_raw() -> bool:
    return _bool("SOC_STORE_RAW", False)


# -- ecritures vers le SOC (retour d'information) ----------------------
def sink_max_tlp() -> str:
    """Au-dela de ce niveau, un evenement ne quitte pas la base locale."""
    return os.getenv("SOC_SINK_MAX_TLP", "AMBER").strip().upper() or "AMBER"


def sink_ndjson() -> str:
    return os.getenv("SOC_SINK_NDJSON", "").strip()


def sink_syslog() -> str:
    return os.getenv("SOC_SINK_SYSLOG", "").strip()


def sink_webhook() -> str:
    return os.getenv("SOC_SINK_WEBHOOK", "").strip()


def sink_webhook_secret() -> str:
    return os.getenv("SOC_SINK_WEBHOOK_SECRET", "")


def thehive() -> tuple[str, str]:
    return (os.getenv("SOC_THEHIVE_URL", "").strip().rstrip("/"),
            os.getenv("SOC_THEHIVE_KEY", "").strip())


def responder_webhook() -> str:
    return os.getenv("SOC_RESPONDER_WEBHOOK", "").strip()


# -- surveillance de l'integrite des fichiers (FIM) ----------------------
def fim_paths() -> list[str]:
    """Racines surveillees. Vide : la surveillance est eteinte (defaut)."""
    return _liste("SOC_FIM_PATHS")


def fim_exclude() -> list[str]:
    return _liste("SOC_FIM_EXCLUDE")


def fim_interval_minutes() -> int:
    return _int("SOC_FIM_INTERVAL_MINUTES", 60)


def fim_mass_threshold() -> int:
    """Nombre de fichiers MODIFIES dans un meme passage au-dela duquel on parle
    de modification de masse (signe de chiffrement par un rancongiciel)."""
    return max(5, _int("SOC_FIM_MASS_THRESHOLD", 100))


def fim_alert_on_baseline() -> bool:
    return _bool("SOC_FIM_ALERT_ON_BASELINE", False)
