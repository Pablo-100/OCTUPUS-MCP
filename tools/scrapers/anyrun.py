"""Any.run — resultats publics de bac a sable. Niveau 2.

Any.run publie les analyses lancees en mode communautaire. La page
publique d'un echantillon, atteignable par empreinte, expose le verdict
retenu, la famille quand elle est nommee, et les techniques MITRE
observees pendant la detonation.

REQ-S-01 — aucune soumission
----------------------------
Any.run accepte des envois de fichiers. Ce module ne le fait jamais : il
lit une page publique correspondant a une empreinte deja connue. Aucune
fonction d'envoi n'existe ici.

Regle de scraping n.6 — lecture partielle
-----------------------------------------
La mise en page d'Any.run peut changer sans preavis, et l'application
principale est une interface riche qui ne rend pas son contenu cote
serveur. Ce connecteur ne doit donc JAMAIS faire echouer une analyse :
s'il ne reconnait pas ce qu'il lit, il retourne « lecture partielle » et
le moteur recalcule le score sur les sources qui ont repondu.

Les techniques MITRE relevees ici sont des identifiants DECLARES par la
plateforme dans sa propre page, recopies tels quels avec leur source.
Aucune technique n'est deduite par ce module.
"""
from __future__ import annotations

import config

import re

from config import IOCType
from core.models import IOC, SourceResult
from core.tlp import TLPGate
from tools.scrapers.base import ScraperConnector

_PAGE = "https://any.run/report"

_RE_TECHNIQUE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")

# Les verdicts publies par Any.run, du plus grave au plus anodin.
_VERDICTS = [
    ("malicious activity", 0.95, "activite malveillante"),
    ("malicious", 0.95, "malveillant"),
    ("suspicious activity", 0.6, "activite suspecte"),
    ("suspicious", 0.6, "suspect"),
    ("no threats detected", 0.05, "aucune menace detectee"),
    ("no specific threat", 0.05, "aucune menace specifique"),
]

# Familles frequemment nommees dans les rapports publics. La liste sert
# uniquement a reconnaitre un nom deja present dans la page : elle ne
# sert jamais a deviner une famille absente.
_RE_FAMILLE = re.compile(
    r"\b(emotet|qakbot|qbot|agenttesla|formbook|redline|remcos|njrat|"
    r"asyncrat|lokibot|raccoon|vidar|smokeloader|trickbot|dridex|"
    r"cobaltstrike|cobalt strike|amadey|stealc|lumma)\b", re.IGNORECASE)


class AnyRunConnector(ScraperConnector):
    # Desactive : structurellement incapable de repondre.
    #
    # Une page de rapport Any.run s'adresse par TACHE
    # (/report/<empreinte>/<identifiant-de-tache>), jamais par empreinte
    # seule ; l'adresse /report/<empreinte> repond HTTP 404 pour n'importe
    # quelle empreinte, y compris une connue. Le trouver demanderait la
    # recherche authentifiee de la plateforme. Meme principe que Talos, IPVoid
    # et MXToolbox : une source qui echoue a coup sur n'est pas une
    # information, c'est du bruit — et une requete espacee de 3 s a chaque
    # analyse de hash. La classe reste testable ; elle se reactive d'une ligne.
    enabled = False

    name = "anyrun"
    domain = "any.run"
    supports = {IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256}
    weight = 8
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        chemin = f"/report/{ioc.value}"
        html, erreur = await self._get_html(f"{_PAGE}/{ioc.value}", chemin, gate)
        if erreur:
            return self.partial(erreur)

        # Page d'absence : Any.run repond 200 avec un contenu « rien ».
        minuscule = html.lower()
        if ("not found" in minuscule and "report" in minuscule) or len(html) < 400:
            return self.clean(
                evidence=["Any.run : aucune analyse publique pour cette empreinte."])

        texte = self._texte_visible(html)
        if not texte:
            return self.partial("contenu rendu cote client, illisible sans navigateur")

        verdict, score, libelle = self._verdict(texte)
        if verdict is None:
            return self.partial("verdict introuvable dans la page")

        famille = self._famille(texte)
        techniques = self._techniques(html)

        if score <= 0.1 and not famille and not techniques:
            return self.clean(
                data={"verdict": libelle},
                evidence=[f"Any.run : analyse publique presente, verdict "
                          f"« {libelle} »."],
            )

        # Une famille nommee par la plateforme est plus probante qu'un
        # verdict seul : elle est verifiable et elle ouvre le mapping
        # MITRE de niveau 2 depuis le bundle STIX local.
        if famille:
            score = max(score, 0.85)

        preuve = f"Any.run : detonation publique, verdict « {libelle} »"
        if famille:
            preuve += f", famille {famille}"
        if techniques:
            preuve += f", {len(techniques)} technique(s) ATT&CK observee(s)"
        preuve += "."

        return self.ok(
            score=score,
            observed_at=self._date_de_page(texte),
            data={
                "verdict": libelle,
                "malware_family": famille,
                "techniques_observed": techniques[:12],
                "report_url": f"{_PAGE}/{ioc.value}",
            },
            # Identifiants DECLARES par Any.run dans sa propre page,
            # recopies tels quels. tools/mitre.py les citera avec leur
            # source : « observe par Any.run ».
            mitre=techniques[:12],
            evidence=[preuve],
        )

    # -- lecture de la page --------------------------------------------
    @staticmethod
    def _texte_visible(html: str) -> str:
        """Texte de la page, scripts et styles retires."""
        try:
            soup = ScraperConnector._soup(html)
            for balise in soup(["script", "style", "noscript"]):
                balise.decompose()
            return soup.get_text(" ", strip=True).lower()
        except Exception:
            return ""

    @staticmethod
    def _verdict(texte: str) -> tuple[str | None, float, str]:
        for motif, score, libelle in _VERDICTS:
            if motif in texte:
                return motif, score, libelle
        return None, 0.0, ""

    @staticmethod
    def _famille(texte: str) -> str | None:
        trouve = _RE_FAMILLE.search(texte)
        return trouve.group(1).lower() if trouve else None

    @staticmethod
    def _techniques(html: str) -> list[str]:
        """Identifiants ATT&CK cites dans la page, dedoublonnes et tries."""
        vus = sorted(set(_RE_TECHNIQUE.findall(html)))
        # Une page qui en cite des dizaines est probablement la
        # documentation de la matrice, pas un rapport : on s'abstient.
        return vus if len(vus) <= 30 else []
