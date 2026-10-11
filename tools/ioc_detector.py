"""Detection automatique du type d'un indicateur.

L'utilisateur n'a pas a declarer ce qu'il soumet : le systeme reconnait
une adresse IP, un domaine, une URL ou une empreinte, et adapte sa
strategie d'investigation. Sert aussi a extraire des IOC en vrac depuis
un texte libre (rapport d'incident, capture, chaines d'un binaire).
"""
from __future__ import annotations

import re
from pathlib import Path

from config import IOCType
from core import validators
from core.models import IOC
from core.tlp import TLPLevel

# Extraction en vrac depuis du texte
_RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_RE_APRES_VERSION = re.compile(r"version[\s=:\"']{0,4}$", re.IGNORECASE)
_RE_IPV6 = re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b")
_RE_URL = re.compile(r"\b(?:https?|hxxps?)://[^\s\"'<>\\)\]]{4,2000}", re.IGNORECASE)
_RE_DOMAIN_TXT = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|info|biz|io|co|ru|cn|top|xyz|club|online|site|shop|live|"
    r"icu|vip|cc|tk|ml|ga|cf|gq|pw|su|ws|me|tv|fr|de|uk|it|es|nl|pl|br|in|jp|"
    r"tn|dz|ma|eu|edu|gov|mil|int)\b",
    re.IGNORECASE,
)
_RE_HASH_TXT = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")

# Faux positifs frequents lors de l'extraction en vrac
_NOISE_DOMAINS = {
    "example.com", "example.org", "example.net", "localhost.localdomain",
    "schemas.microsoft.com", "www.w3.org", "schema.org",
}
_NOISE_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}


def detect_type(raw: str) -> IOCType:
    """Devine le type d'un indicateur unique, sans lever d'exception."""
    try:
        value = validators.normalize(raw)
    except validators.ValidationError:
        return IOCType.UNKNOWN

    if "://" in value:
        return IOCType.URL
    try:
        _, htype = validators.validate_hash(value)
        return htype
    except validators.ValidationError:
        pass
    try:
        validators.validate_ip(value)
        return IOCType.IP
    except validators.ValidationError:
        pass
    try:
        validators.validate_domain(value)
        return IOCType.DOMAIN
    except validators.ValidationError:
        pass
    try:
        if Path(value).exists():
            return IOCType.FILE
    except (OSError, ValueError):
        # Nom que le systeme de fichiers refuse (caracteres interdits sous
        # Windows, nom trop long) : ce n'est pas un fichier, et ce n'est pas
        # une raison de lever une exception etrangere a la validation.
        pass
    return IOCType.UNKNOWN


def build(raw: str, tlp: TLPLevel | str | None = None) -> IOC:
    """Valide une entree et construit l'IOC correspondant.

    Leve ValidationError si l'entree n'est reconnue comme aucun type
    connu : mieux vaut un refus explicite qu'une analyse sur une valeur
    mal interpretee.
    """
    level = TLPLevel.parse(tlp)
    kind = detect_type(raw)

    if kind == IOCType.URL:
        # Un indicateur n'est jamais ouvert : pas de resolution DNS (voir
        # validators.validate_url_ioc). Sous TLP:AMBER ou RED, rien ne part
        # vers l'exterieur, donc une cible interne peut etre analysee.
        return IOC(value=validators.validate_url_ioc(
            raw, local_only=level.restricted).url,
            type=kind, tlp=level)
    if kind.is_hash:
        value, htype = validators.validate_hash(raw)
        return IOC(value=value, type=htype, tlp=level)
    if kind == IOCType.IP:
        return IOC(value=validators.validate_ip(raw), type=kind, tlp=level)
    if kind == IOCType.DOMAIN:
        return IOC(value=validators.validate_domain(raw), type=kind, tlp=level)
    if kind == IOCType.FILE:
        return IOC(value=str(Path(validators.normalize(raw)).resolve()),
                   type=kind, tlp=level)

    raise validators.ValidationError(
        f"Type d'indicateur non reconnu : {str(raw)[:120]!r}. "
        "Attendu : adresse IP, domaine, URL, empreinte MD5/SHA-1/SHA-256, "
        "ou chemin de fichier existant."
    )


def extract_from_text(text: str, *, limit: int = 500) -> dict[str, list[str]]:
    """Extrait tous les IOC d'un texte libre.

    Utilise par l'analyse statique (chaines d'un binaire) et par
    l'analyse de captures reseau. Le tri elimine le bruit connu et les
    adresses non routables, qui ne sont pas des indicateurs exploitables.
    """
    found: dict[str, set[str]] = {
        "ips": set(), "domains": set(), "urls": set(), "hashes": set()
    }

    for match in _RE_URL.finditer(text):
        url = match.group(0).rstrip(".,;:)\"'")
        url = re.sub(r"^hxxp(s?)://", r"http\1://", url, flags=re.IGNORECASE)
        found["urls"].add(url)
        host = validators.hote_de(url)
        if host:
            found["domains"].add(host)

    for match in _RE_IPV4.finditer(text):
        ip = match.group(0)
        if ip in _NOISE_IPS:
            continue
        # Un numero de version a quatre champs (« 5.1.0.0 » dans un manifeste
        # Windows) a la forme d'une adresse IPv4 : tout binaire en contient.
        # Sont ecartes les nombres COLLES au mot « version » (version="5.1.0.0",
        # FileVersion: 6.0.0.0), et les adresses finissant par « .0.0 » (une
        # adresse de reseau, pas un hote). Un simple voisinage ne suffit pas :
        # « server_version=2;c2=185.220.101.5 » doit rester lu.
        if ip.endswith(".0.0") or _RE_APRES_VERSION.search(
                text[max(0, match.start() - 16):match.start()]):
            continue
        try:
            validators.assert_public_ip(ip)
            found["ips"].add(ip)
        except validators.ValidationError:
            continue  # adresse interne : pas un indicateur exploitable

    for match in _RE_IPV6.finditer(text):
        ip = match.group(0)
        try:
            validators.assert_public_ip(validators.validate_ip(ip))
            found["ips"].add(ip)
        except validators.ValidationError:
            continue

    for match in _RE_DOMAIN_TXT.finditer(text):
        dom = match.group(0).lower().rstrip(".")
        if dom in _NOISE_DOMAINS:
            continue
        try:
            found["domains"].add(validators.validate_domain(dom))
        except validators.ValidationError:
            continue

    for match in _RE_HASH_TXT.finditer(text):
        found["hashes"].add(match.group(0).lower())

    return {k: sorted(v)[:limit] for k, v in found.items()}


def summarize_extraction(extracted: dict[str, list[str]]) -> str:
    parts = [f"{len(v)} {k}" for k, v in extracted.items() if v]
    return ", ".join(parts) if parts else "aucun indicateur extrait"
