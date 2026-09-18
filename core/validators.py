"""Validation des IOC et garde SSRF — REQ-S-05.

Toute donnee entrante traverse ce module avant d'atteindre la couche
sources. Rien de ce qui n'est pas valide ici ne genere de requete reseau.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse, urlsplit

import config
from config import IOCType

# ---------------------------------------------------------------------
# Expressions de reconnaissance
# ---------------------------------------------------------------------
_RE_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_RE_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_RE_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_RE_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*"
    r"\.[A-Za-z]{2,63}$"
)

MAX_IOC_LENGTH = 2048


class ValidationError(ValueError):
    """Entree refusee. Le message ne doit jamais contenir de secret."""


class SSRFBlocked(ValidationError):
    """La cible pointe vers une ressource interne ou reservee."""


@dataclass(frozen=True)
class ValidatedURL:
    """URL jugee sure, avec les adresses vers lesquelles elle resout."""
    url: str
    scheme: str
    hostname: str
    port: int | None
    resolved_ips: tuple[str, ...]


# ---------------------------------------------------------------------
# Normalisation d'entree
# ---------------------------------------------------------------------
def normalize(raw: object) -> str:
    """Nettoie une entree utilisateur et refuse ce qui est aberrant.

    Refuse : valeur non textuelle, chaine vide, chaine demesuree,
    caracteres de controle (injection de saut de ligne dans un en-tete).
    """
    if raw is None:
        raise ValidationError("Indicateur absent.")
    if not isinstance(raw, str):
        raise ValidationError("L'indicateur doit etre une chaine de caracteres.")

    value = raw.strip().strip('\'"')
    if not value:
        raise ValidationError("Indicateur vide.")
    if len(value) > MAX_IOC_LENGTH:
        raise ValidationError(
            f"Indicateur trop long ({len(value)} caracteres, maximum {MAX_IOC_LENGTH})."
        )
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValidationError("Indicateur contenant des caracteres de controle.")

    # Defang courant en Threat Intelligence : 1.2.3[.]4, hxxp://
    value = value.replace("[.]", ".").replace("(.)", ".")
    value = re.sub(r"^hxxp(s?)://", r"http\1://", value, flags=re.IGNORECASE)
    return value


# ---------------------------------------------------------------------
# Validation par type
# ---------------------------------------------------------------------
def validate_ip(raw: object) -> str:
    """Valide une adresse IPv4 ou IPv6 et retourne sa forme canonique."""
    value = normalize(raw)
    try:
        addr = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValidationError(f"Adresse IP invalide : {value!r}") from exc
    return str(addr)


def validate_domain(raw: object) -> str:
    """Valide un nom de domaine et retourne sa forme minuscule."""
    value = normalize(raw).lower().rstrip(".")
    if value.startswith("http://") or value.startswith("https://"):
        value = urlparse(value).hostname or ""
    # ValidationError derive de ValueError : lever depuis l'interieur du
    # try serait avale par le except. On teste donc sans lever.
    try:
        ipaddress.ip_address(value)
        est_une_ip = True
    except ValueError:
        est_une_ip = False
    if est_une_ip:
        raise ValidationError(
            f"{value!r} est une adresse IP, pas un domaine. "
            "Utiliser threat_intel_check_ip."
        )
    if not _RE_DOMAIN.match(value):
        raise ValidationError(f"Nom de domaine invalide : {value!r}")
    return value


def validate_hash(raw: object) -> tuple[str, IOCType]:
    """Valide une empreinte et retourne (valeur minuscule, type)."""
    value = normalize(raw).lower()
    if _RE_SHA256.match(value):
        return value, IOCType.HASH_SHA256
    if _RE_SHA1.match(value):
        return value, IOCType.HASH_SHA1
    if _RE_MD5.match(value):
        return value, IOCType.HASH_MD5
    raise ValidationError(
        f"Empreinte invalide : {value!r}. Attendu 32 (MD5), 40 (SHA-1) "
        "ou 64 (SHA-256) caracteres hexadecimaux."
    )


# ---------------------------------------------------------------------
# Garde SSRF — REQ-S-05
# ---------------------------------------------------------------------
def _is_blocked_address(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Retourne le motif du blocage, ou None si l'adresse est acceptable."""
    # Les proprietes de la bibliotheque standard couvrent le gros du sujet ;
    # les plages explicites de config couvrent le reste (metadonnees cloud).
    # L'ordre compte : la bibliotheque standard classe 169.254.0.0/16 comme
    # privee ET lien-local. Le motif lien-local est le plus informatif pour
    # un analyste — c'est la plage des metadonnees cloud — donc il passe
    # avant le motif generique.
    if addr.is_loopback:
        return "adresse de bouclage"
    if addr.is_link_local:
        return "adresse lien-local (metadonnees cloud)"
    if addr.is_private:
        return "adresse privee"
    if addr.is_reserved:
        return "adresse reservee"
    if addr.is_multicast:
        return "adresse multicast"
    if addr.is_unspecified:
        return "adresse non specifiee"

    networks = (
        config.SSRF_BLOCKED_NETWORKS
        if addr.version == 4
        else config.SSRF_BLOCKED_NETWORKS_V6
    )
    for cidr in networks:
        try:
            if addr in ipaddress.ip_network(cidr):
                return f"plage interdite {cidr}"
        except ValueError:
            continue

    # IPv6 encapsulant une IPv4 : ::ffff:127.0.0.1 doit etre refuse aussi.
    if addr.version == 6:
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None:
            reason = _is_blocked_address(mapped)
            if reason:
                return f"IPv4 encapsulee — {reason}"
    return None


def assert_public_ip(value: str) -> str:
    """Refuse une adresse IP non routable publiquement."""
    addr = ipaddress.ip_address(value)
    reason = _is_blocked_address(addr)
    if reason:
        raise SSRFBlocked(f"Cible refusee ({value}) : {reason}.")
    return str(addr)


def _resolve(hostname: str) -> list[str]:
    """Resout un nom vers toutes ses adresses. Liste vide si echec."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def validate_url(raw: object, *, resolve_dns: bool = True) -> ValidatedURL:
    """Valide une URL et applique la garde SSRF avant toute requete.

    Controles, dans l'ordre :
      1. schema limite a http / https ;
      2. presence d'un hote ;
      3. si l'hote est deja une IP, elle doit etre publique ;
      4. sinon, resolution DNS puis verification de CHAQUE adresse obtenue
         — un nom public peut resoudre vers 127.0.0.1 (attaque par DNS
         rebinding).
    """
    value = normalize(raw)
    parts = urlsplit(value)

    scheme = (parts.scheme or "").lower()
    if scheme not in config.ALLOWED_URL_SCHEMES:
        raise SSRFBlocked(
            f"Schema {scheme or '(absent)'!r} refuse. "
            f"Schemas autorises : {', '.join(sorted(config.ALLOWED_URL_SCHEMES))}."
        )

    hostname = (parts.hostname or "").strip("[]")
    if not hostname:
        raise ValidationError("URL sans nom d'hote.")

    try:
        port = parts.port
    except ValueError as exc:
        raise ValidationError("Port invalide dans l'URL.") from exc

    # Cas 1 : l'hote est litteralement une adresse IP
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        addr = None

    if addr is not None:
        reason = _is_blocked_address(addr)
        if reason:
            raise SSRFBlocked(f"Cible refusee ({hostname}) : {reason}.")
        return ValidatedURL(value, scheme, hostname, port, (str(addr),))

    # Cas 2 : l'hote est un nom
    if not _RE_DOMAIN.match(hostname) and hostname != "localhost":
        raise ValidationError(f"Nom d'hote invalide : {hostname!r}")
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise SSRFBlocked("Cible refusee (localhost) : adresse de bouclage.")

    if not resolve_dns:
        return ValidatedURL(value, scheme, hostname, port, ())

    resolved = _resolve(hostname)
    if not resolved:
        raise ValidationError(f"Resolution DNS impossible pour {hostname!r}.")

    for ip in resolved:
        reason = _is_blocked_address(ipaddress.ip_address(ip))
        if reason:
            raise SSRFBlocked(
                f"Cible refusee : {hostname} resout vers {ip} ({reason})."
            )

    return ValidatedURL(value, scheme, hostname, port, tuple(resolved))


def validate_redirect(location: str, *, origin: str) -> ValidatedURL:
    """Revalide une redirection avant de la suivre.

    Les redirections ne sont jamais suivies automatiquement : chaque saut
    repasse par la garde complete. Une redirection depuis un domaine public
    vers une adresse interne est le contournement SSRF classique.
    """
    target = location if "://" in location else _join(origin, location)
    return validate_url(target)


def _join(origin: str, location: str) -> str:
    base = urlsplit(origin)
    if location.startswith("//"):
        return f"{base.scheme}:{location}"
    if location.startswith("/"):
        return f"{base.scheme}://{base.netloc}{location}"
    return f"{base.scheme}://{base.netloc}/{location.lstrip('/')}"


# ---------------------------------------------------------------------
# Listes blanches (anti faux positifs)
# ---------------------------------------------------------------------
def is_allowlisted_ip(value: str) -> bool:
    """Vrai si l'adresse appartient a une infrastructure publique connue."""
    if value in config.ALLOWLIST_IPS:
        return True
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    for cidr in config.ALLOWLIST_NETWORKS:
        try:
            if addr in ipaddress.ip_network(cidr):
                return True
        except ValueError:
            continue
    return False


def is_allowlisted_domain(value: str) -> bool:
    """Vrai pour un domaine majeur connu, ou l'un de ses sous-domaines."""
    value = value.lower().rstrip(".")
    if value in config.ALLOWLIST_DOMAINS:
        return True
    return any(value.endswith("." + d) for d in config.ALLOWLIST_DOMAINS)
