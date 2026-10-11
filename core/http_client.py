"""Client HTTP durci — point de passage unique de toute sortie reseau.

Ce module n'est pas dans la structure initiale du cahier des charges ; il a
ete ajoute parce que les contraintes absolues n.2 (jamais verify=False),
n.7 (TLP = zero requete externe) et REQ-S-05 (garde SSRF, revalidation des
redirections) ne peuvent etre garanties que si elles sont appliquees a UN
SEUL endroit. Les disperser dans seize connecteurs reviendrait a esperer
qu'aucun d'eux ne les oublie.

Toute requete sortante du projet passe par ici. Un connecteur qui
utiliserait aiohttp directement contournerait les garanties de securite ;
c'est verifie par tests/test_ssrf.py.
"""
from __future__ import annotations

import asyncio
import json
import logging
import ssl
import time
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.robotparser import RobotFileParser

import aiohttp

import config
from config import SourceLevel
from core import validators
from core.rate_limiter import QuotaExceeded, limiter
from core.tlp import TLPGate, TLPViolation

log = logging.getLogger("threat_intel.http")

# Plafond de lecture d'une reponse. Le plus gros flux legitime du projet
# (OpenPhish) pese quelques Mo ; une reponse de plusieurs centaines de Mo est
# un incident, pas une donnee. Sans borne, resp.text() la chargeait en
# entier en memoire avant que quiconque ne puisse la refuser.
MAX_BODY_BYTES = 24 * 1024 * 1024

# En-tetes qui peuvent suivre une redirection vers un autre hote : ils ne
# portent aucun secret.
_EN_TETES_NEUTRES = {"accept", "accept-language", "content-type", "user-agent"}


def _decoder(brut: bytes, charset: str | None) -> str:
    """Decode un corps sans jamais lever : un jeu de caracteres inconnu ou
    des octets invalides ne doivent pas faire echouer une source."""
    if not brut:
        return ""
    try:
        return brut.decode(charset or "utf-8", errors="replace")
    except LookupError:
        return brut.decode("utf-8", errors="replace")


async def _lire_borne(resp) -> tuple[bytes, bool]:
    """Lit le corps par blocs, en s'arretant au plafond. -> (octets, depasse).

    Une taille annoncee au-dela du plafond est refusee avant d'en lire un
    seul octet."""
    if (resp.content_length or 0) > MAX_BODY_BYTES:
        return b"", True
    morceaux: list[bytes] = []
    total = 0
    async for bloc in resp.content.iter_chunked(64 * 1024):
        total += len(bloc)
        if total > MAX_BODY_BYTES:
            return b"", True
        morceaux.append(bloc)
    return b"".join(morceaux), False


@dataclass
class HTTPResult:
    """Reponse d'une source. Ne leve jamais : l'echec est une donnee."""
    ok: bool
    status: int | None = None
    json: Any = None
    text: str | None = None
    error: str | None = None
    url: str | None = None

    @property
    def unavailable(self) -> bool:
        return not self.ok


class SecureHTTPClient:
    """Session partagee appliquant toutes les regles de sortie reseau."""

    def __init__(self) -> None:
        self._session: aiohttp.ClientSession | None = None

    @staticmethod
    def _contexte_tls():
        """Construit le contexte TLS sur le magasin d'autorites de certifi.

        Pourquoi ne pas s'en remettre au contexte par defaut : celui-ci
        charge le magasin du SYSTEME. Sous Windows, ce magasin ne contient
        que les autorites deja rencontrees, et ne se complete qu'a la
        demande ; plusieurs sources legitimes — IPVoid, URLVoid,
        CyberCrime Tracker — echouent alors avec « certificate has
        expired » alors que leur certificat est parfaitement valide. Le
        defaut n'est pas chez elles, il est dans notre magasin.

        S'appuyer sur certifi rend le comportement identique sous Windows,
        Linux et macOS (REQ-NF-03) et rend la mise a jour des autorites
        explicite : elle suit une dependance versionnee, pas l'etat du
        poste.

        La verification reste ACTIVE : on change de magasin, jamais de
        niveau d'exigence (contrainte absolue n.2).
        """
        if not config.VERIFY_TLS:      # jamais en exploitation
            return False
        try:
            import certifi
            return ssl.create_default_context(cafile=certifi.where())
        except ImportError:
            log.warning(
                "certifi absent — repli sur le magasin systeme. Certaines "
                "sources peuvent etre refusees a tort."
            )
            return True

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            # La verification reste active : contrainte absolue n.2.
            connector = aiohttp.TCPConnector(ssl=self._contexte_tls(), limit=20)
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=aiohttp.ClientTimeout(total=config.HTTP_TIMEOUT_S),
                headers={"User-Agent": config.USER_AGENT},
            )
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    # -----------------------------------------------------------------
    async def request(
        self,
        method: str,
        url: str,
        *,
        source: str,
        level: SourceLevel,
        gate: TLPGate | None = None,
        params: Mapping[str, Any] | None = None,
        data: Any = None,
        json_body: Any = None,
        headers: Mapping[str, str] | None = None,
        expect_json: bool = True,
        max_wait: float | None = 20.0,
        trusted_endpoint: bool = False,
    ) -> HTTPResult:
        """Emet une requete apres avoir franchi toutes les barrieres.

        Ordre des controles — aucun ne peut etre saute :
          1. cloisonnement TLP (contrainte n.7) ;
          2. garde SSRF sur l'URL (REQ-S-05) ;
          3. quota et debit de la source ;
          4. emission, TLS verifie, redirections non suivies ;
          5. si redirection, revalidation complete de chaque saut.
        """
        # 1. TLP — avant tout le reste
        if gate is not None:
            try:
                gate.assert_permits(source, level)
            except TLPViolation as exc:
                return HTTPResult(ok=False, error=str(exc), url=url)

        # 2. SSRF. La resolution DNS est bloquante : executee dans la boucle
        # d'evenements, elle gelait toutes les sources du meme niveau pendant
        # sa duree. Un fil dedie la sort de la boucle.
        try:
            if trusted_endpoint:
                # Adresse fixee par l'exploitant (voir core/narrator.py) :
                # schema et forme verifies, mais un hote local est admis.
                # Les redirections, elles, restent revalidees une a une.
                validated = validators.validate_url_ioc(url, local_only=True)
            else:
                validated = await asyncio.to_thread(validators.validate_url, url)
        except validators.ValidationError as exc:
            log.warning("Requete refusee vers %s : %s", source, exc)
            return HTTPResult(ok=False, error=str(exc), url=url)

        # 3. Quota et debit
        try:
            await limiter.acquire(source, max_wait=max_wait)
        except QuotaExceeded as exc:
            return HTTPResult(ok=False, error=str(exc), url=validated.url)

        if gate is not None:
            gate.note_allowed(source)

        # 4. Emission
        return await self._send(
            method, validated.url, source=source, params=params, data=data,
            json_body=json_body, headers=headers, expect_json=expect_json,
            hops=0, gate=gate, level=level,
        )

    async def _send(
        self, method: str, url: str, *, source: str,
        params, data, json_body, headers, expect_json: bool,
        hops: int, gate: TLPGate | None, level: SourceLevel,
    ) -> HTTPResult:
        session = await self._get_session()
        merged = dict(headers or {})
        try:
            async with session.request(
                method, url, params=params, data=data, json=json_body,
                headers=merged, allow_redirects=False,  # REQ-S-05
            ) as resp:
                # 5. Redirection : chaque saut est revalide
                if resp.status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location", "")
                    if not location:
                        return HTTPResult(ok=False, status=resp.status,
                                          error="Redirection sans en-tete Location.",
                                          url=url)
                    if hops >= config.HTTP_MAX_REDIRECTS:
                        return HTTPResult(ok=False, status=resp.status,
                                          error="Trop de redirections.", url=url)
                    try:
                        nxt = await asyncio.to_thread(
                            validators.validate_redirect, location, origin=url)
                    except validators.ValidationError as exc:
                        log.warning("Redirection refusee depuis %s : %s", source, exc)
                        return HTTPResult(
                            ok=False, status=resp.status,
                            error=f"Redirection refusee : {exc}", url=url,
                        )
                    # Une redirection vers un AUTRE hote ne porte jamais les
                    # en-tetes d'authentification : x-apikey, Key, Auth-Key...
                    # partiraient sinon chez un tiers designe par la reponse
                    # d'un serveur distant. (aiohttp le fait de lui-meme quand
                    # il suit les redirections ; nous les suivons a la main, a
                    # cause de la revalidation, donc la regle est a nous.)
                    suivants = headers
                    if validators.hote_de(nxt.url) != validators.hote_de(url):
                        suivants = {k: v for k, v in (headers or {}).items()
                                    if k.lower() in _EN_TETES_NEUTRES}
                    return await self._send(
                        method, nxt.url, source=source, params=None, data=data,
                        json_body=json_body, headers=suivants,
                        expect_json=expect_json, hops=hops + 1,
                        gate=gate, level=level,
                    )

                brut, trop_gros = await _lire_borne(resp)
                if trop_gros:
                    return HTTPResult(
                        ok=False, status=resp.status, url=url,
                        error=(f"Reponse trop volumineuse (plus de "
                               f"{MAX_BODY_BYTES // (1024 * 1024)} Mo) : abandonnee."))
                body = _decoder(brut, resp.charset)
                if resp.status >= 400:
                    return HTTPResult(
                        ok=False, status=resp.status, text=body[:600],
                        error=f"HTTP {resp.status}", url=url,
                    )

                payload = None
                if expect_json and body:
                    try:
                        payload = json.loads(body)
                    except ValueError:
                        payload = None
                return HTTPResult(ok=True, status=resp.status,
                                  json=payload, text=body, url=url)

        except asyncio.TimeoutError:
            return HTTPResult(ok=False, error="Delai depasse.", url=url)
        except aiohttp.ClientSSLError as exc:
            # Un echec TLS n'est jamais contourne : c'est un refus.
            return HTTPResult(
                ok=False,
                error=f"Verification TLS echouee : {config.redact(str(exc))}",
                url=url,
            )
        except aiohttp.ClientError as exc:
            return HTTPResult(
                ok=False, error=config.redact(str(exc)) or "Erreur reseau.", url=url
            )

    async def get(self, url: str, **kw) -> HTTPResult:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw) -> HTTPResult:
        return await self.request("POST", url, **kw)


client = SecureHTTPClient()


# ---------------------------------------------------------------------
# robots.txt — RFC 9309
# ---------------------------------------------------------------------
_ROBOTS_JETON = "MCP-ThreatIntel"
_ROBOTS_TTL_S = 24 * 3600          # un robots.txt change rarement
_ROBOTS_ECHEC_TTL_S = 600          # une panne ne doit pas bloquer un jour entier
_ROBOTS: dict[str, tuple[float, "RobotFileParser | bool"]] = {}


async def _charger_robots(domain: str, gate: TLPGate | None):
    """Lit et analyse le robots.txt d'un domaine. -> (regle, duree de validite).

    La regle est soit un RobotFileParser, soit un booleen (tout autorise /
    tout interdit). Les cas, conformes a la RFC 9309 :

      * 2xx          le fichier est analyse ;
      * 4xx          pas de fichier, donc pas de restriction ;
      * 5xx, reseau  le fichier existe peut-etre mais on ne peut pas le lire :
                     la RFC impose de considerer l'acces comme interdit. Cette
                     decision est memorisee peu de temps seulement.

    L'analyse est confiee a la bibliotheque standard : l'ancienne version
    maison ignorait les directives Allow, les jokers, et se trompait sur les
    groupes a plusieurs User-agent. Elle autorisait aussi tout quand le
    fichier etait injoignable, ce que la RFC interdit.
    """
    res = await client.get(
        f"https://{domain}/robots.txt", source=f"robots:{domain}",
        level=SourceLevel.SCRAPING, gate=gate, expect_json=False, max_wait=5.0,
    )
    if res.ok:
        if not (res.text or "").strip():
            return True, _ROBOTS_TTL_S
        parseur = RobotFileParser()
        parseur.parse(res.text.splitlines())
        return parseur, _ROBOTS_TTL_S
    if res.status is not None and 400 <= res.status < 500:
        return True, _ROBOTS_TTL_S
    log.info("robots.txt de %s illisible (%s) : acces considere interdit.",
             domain, res.error or res.status)
    return False, _ROBOTS_ECHEC_TTL_S


async def check_robots(domain: str, path: str = "/",
                       gate: TLPGate | None = None) -> bool:
    """Verifie le robots.txt avant de scraper (regle de scraping n.1)."""
    maintenant = time.monotonic()
    memorise = _ROBOTS.get(domain)
    if memorise is None or memorise[0] < maintenant:
        regle, duree = await _charger_robots(domain, gate)
        memorise = (maintenant + duree, regle)
        _ROBOTS[domain] = memorise

    regle = memorise[1]
    if isinstance(regle, bool):
        return regle
    autorise = regle.can_fetch(_ROBOTS_JETON, path)
    if not autorise:
        log.info("robots.txt de %s interdit %s", domain, path)
    return autorise
