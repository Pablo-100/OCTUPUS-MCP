"""Politique du SOC — classification TLP, priorite, decision, reponse.

Le score d'un indicateur (tools/correlator.py) dit « a quel point cet
indicateur est mauvais ». Un analyste, lui, doit repondre a une autre
question : « dans quel ordre traiter mes alertes, et lesquelles puis-je
laisser ? ». Ce module la traite, avec la meme exigence que le correlateur :
une fonction PURE, deterministe, et chaque point du resultat explique.

Aucun modele de langage ici. La priorite d'une alerte est un calcul que
l'analyste peut refaire a la main — c'est la condition pour qu'il s'y fie.
"""
from __future__ import annotations

from core import validators
from core.tlp import TLPLevel
from soc import settings

# -- priorite -----------------------------------------------------------
POIDS_INDICATEUR = 0.75      # part de l'indicateur le plus menacant
POIDS_REGLE = 0.25           # part de la gravite de la regle du SIEM
PLANCHER_CONFIANCE = 0.6     # un score peu fonde pese au moins 60 %
BONUS_ACTIF_CRITIQUE = 10
BONUS_RECURRENCE_MAX = 8
FACTEUR_FAUX_POSITIF = 0.2   # un indicateur deja juge faux positif ici
PLANCHER_CONFIRME = 85       # un indicateur deja confirme malveillant ici
PLANCHER_SURVEILLE = 70      # un indicateur de la liste de surveillance
PLANCHER_LISTE_CUREE = 85    # une liste curee le designe formellement

SEUIL_ESCALADE = 75
SEUIL_ENQUETE = 40
SEUIL_BRUIT = 20
GRAVITE_REGLE_BRUIT_MAX = 10  # une regle grave n'est jamais ecartee d'office
GRAVITE_ESCALADE_DIRECTE = 14  # niveaux « critique » du SIEM : on n'attend pas un score

DECISIONS = ("escalate", "investigate", "review", "likely_false_positive")


def _r(code: str, en: str, fr: str, **params) -> dict:
    return {"code": code, "en": en, "fr": fr, "params": params}


# ---------------------------------------------------------------------
# Classification TLP d'un indicateur tire d'une alerte
# ---------------------------------------------------------------------
def tlp_pour(alerte: dict) -> TLPLevel:
    """Niveau a appliquer aux indicateurs d'une alerte.

    Le defaut est configurable (SOC_DEFAULT_TLP, GREEN : toutes les sources,
    chaque requete journalisee). Il monte a AMBER des que l'alerte releve d'un
    groupe de regles sensible, et ne descend jamais sous le niveau demande par
    l'emetteur ou par l'analyste : une classification ne se dilue pas.
    """
    niveaux = [TLPLevel.parse_prudent(settings.default_tlp()),
               TLPLevel.parse_prudent(alerte.get("tlp") or "CLEAR")]
    groupes = {g.lower() for g in (alerte.get("rule") or {}).get("groups", [])}
    if groupes & settings.sensitive_groups():
        niveaux.append(TLPLevel.AMBER)
    return TLPLevel.strictest(*niveaux)


def actif_critique(alerte: dict) -> bool:
    actif = alerte.get("asset") or {}
    cibles = [str(actif.get("name", "")).lower(), str(actif.get("ip", "")).lower()]
    return any(m and m in c for m in settings.critical_assets() for c in cibles if c)


# ---------------------------------------------------------------------
# Priorite et decision
# ---------------------------------------------------------------------
def _poids_indicateur(e: dict) -> tuple[float, list[dict]]:
    """Contribution (0-100) d'un indicateur enrichi, avec ses raisons."""
    raisons: list[dict] = []
    if e.get("allowlisted"):
        raisons.append(_r("allowlisted",
                          f"{e['value']} is on the organisation allowlist.",
                          f"{e['value']} figure sur la liste blanche de l'organisation.",
                          ioc=e["value"]))
        return 0.0, raisons

    score = float(e.get("score") or 0.0)
    confiance = float(e.get("confidence") or 0.0)
    eff = score * (PLANCHER_CONFIANCE + (1 - PLANCHER_CONFIANCE) * confiance)

    # Meme principe que le plancher des sources probantes du correlateur :
    # un C2 actif confirme par une liste curee ne se dilue pas parce que peu de
    # sources ont ete consultees (donc une confiance faible). Un faux positif
    # connu ici ou la liste blanche (traites plus bas / plus haut) l'emportent.
    verdict = e.get("verdict")
    if e.get("authoritative") and verdict != "false_positive":
        if eff < PLANCHER_LISTE_CUREE:
            eff = PLANCHER_LISTE_CUREE
            raisons.append(_r(
                "curated_list",
                f"{e['value']} is formally listed by a curated source "
                f"(score floor {PLANCHER_LISTE_CUREE}).",
                f"{e['value']} est formellement liste par une source curee "
                f"(plancher {PLANCHER_LISTE_CUREE}).", ioc=e["value"]))
    if verdict == "false_positive":
        eff *= FACTEUR_FAUX_POSITIF
        raisons.append(_r("known_fp",
                          f"{e['value']} was judged a false positive here before.",
                          f"{e['value']} a deja ete juge faux positif ici.",
                          ioc=e["value"]))
    elif verdict == "confirmed":
        eff = max(eff, PLANCHER_CONFIRME)
        raisons.append(_r("known_tp",
                          f"{e['value']} was confirmed malicious here before.",
                          f"{e['value']} a deja ete confirme malveillant ici.",
                          ioc=e["value"]))
    if e.get("watch"):
        eff = max(eff, PLANCHER_SURVEILLE)
        raisons.append(_r("watchlist", f"{e['value']} is on the watchlist.",
                          f"{e['value']} figure sur la liste de surveillance.",
                          ioc=e["value"]))
    raisons.append(_r(
        "ioc_score",
        f"{e['value']}: score {score:.0f}, confidence {confiance:.0%} "
        f"-> weighted {eff:.0f}.",
        f"{e['value']} : score {score:.0f}, confiance {confiance:.0%} "
        f"-> pondere {eff:.0f}.", ioc=e["value"], score=score,
        confidence=confiance, weighted=round(eff, 1)))
    return eff, raisons


_TYPES_EMPREINTE = ("md5", "sha1", "sha256")


def _empreinte_inconnue(e: dict) -> bool:
    return (e.get("type") in _TYPES_EMPREINTE and not e.get("error")
            and not e.get("allowlisted") and e.get("verdict") != "benign"
            and float(e.get("score") or 0) < 5
            and not e.get("watch"))


def evaluer(alerte: dict, entrees: list[dict]) -> dict:
    """-> {priority, decision, reasons}. Pure : memes entrees, meme sortie."""
    raisons: list[dict] = []
    niveau = int((alerte.get("rule") or {}).get("level") or 0)
    part_regle = niveau / 15 * 100

    # Une empreinte que AUCUNE source ne connait n'est pas une empreinte saine :
    # tout binaire neuf ou sur mesure est dans ce cas. Son « score 0 » ne dit
    # rien — le compter comme un verdict benin effacerait le signal du SIEM
    # (un executable deguise en PDF classe 20/100).
    inconnus = [e for e in entrees if _empreinte_inconnue(e)]
    evaluees = [e for e in entrees
                if not e.get("error") and e not in inconnus
                and (e.get("score") is not None or e.get("allowlisted"))]
    contributions = []
    for e in evaluees:
        eff, r = _poids_indicateur(e)
        contributions.append(eff)
        raisons += r

    if contributions:
        eff_max = max(contributions)
        priorite = POIDS_INDICATEUR * eff_max + POIDS_REGLE * part_regle
        raisons.append(_r(
            "formula",
            f"Priority = {POIDS_INDICATEUR} x {eff_max:.0f} (worst indicator) "
            f"+ {POIDS_REGLE} x {part_regle:.0f} (rule severity {niveau}/15).",
            f"Priorite = {POIDS_INDICATEUR} x {eff_max:.0f} (pire indicateur) "
            f"+ {POIDS_REGLE} x {part_regle:.0f} (gravite de la regle {niveau}/15).",
            worst=round(eff_max, 1), rule=round(part_regle, 1)))
    else:
        eff_max = 0.0
        priorite = 0.8 * part_regle
        if inconnus:
            raisons.append(_r(
                "unknown_hash",
                "The file hash is unknown to every source, which is not evidence "
                "of safety: ranked on the SIEM rule severity only.",
                "L'empreinte du fichier est inconnue de toutes les sources, ce qui "
                "n'est pas une preuve d'innocuite : classement sur la seule "
                "gravite de la regle du SIEM."))
        else:
            raisons.append(_r(
                "no_external",
                "No external indicator to enrich: ranked on the SIEM rule severity only.",
                "Aucun indicateur externe a enrichir : classement sur la seule gravite "
                "de la regle du SIEM."))

    if actif_critique(alerte):
        priorite += BONUS_ACTIF_CRITIQUE
        raisons.append(_r("critical_asset",
                          f"Critical asset (+{BONUS_ACTIF_CRITIQUE}).",
                          f"Actif critique (+{BONUS_ACTIF_CRITIQUE})."))

    occurrences = int(alerte.get("occurrences") or 1)
    if occurrences > 1:
        bonus = min(BONUS_RECURRENCE_MAX, 2 * (occurrences - 1))
        priorite += bonus
        raisons.append(_r("recurrence",
                          f"Repeated {occurrences} times (+{bonus}).",
                          f"Repetee {occurrences} fois (+{bonus}).",
                          count=occurrences))

    priorite = round(max(0.0, min(100.0, priorite)), 1)

    # -- decision --------------------------------------------------------
    # Escalade d'office : deja confirme ici, sur surveillance, ou designe
    # formellement par une liste curee — sauf liste blanche ou faux positif
    # connu, qui l'emportent.
    connu_grave = any(
        (e.get("verdict") == "confirmed" or e.get("watch")
         or (e.get("authoritative") and e.get("verdict") != "false_positive"))
        and not e.get("allowlisted") for e in evaluees)
    degrade = any(e.get("degraded") for e in evaluees)
    sur = bool(evaluees) and all(
        e.get("allowlisted") or float(e.get("confidence") or 0) >= 0.4
        for e in evaluees)

    if priorite >= SEUIL_ESCALADE or connu_grave or niveau >= GRAVITE_ESCALADE_DIRECTE:
        decision = "escalate"
        if niveau >= GRAVITE_ESCALADE_DIRECTE and priorite < SEUIL_ESCALADE:
            raisons.append(_r(
                "critical_rule",
                f"The SIEM rule is critical ({niveau}/15): escalated without "
                "waiting for an indicator score.",
                f"La regle du SIEM est critique ({niveau}/15) : escalade sans "
                "attendre un score d'indicateur."))
    elif (priorite < SEUIL_BRUIT and sur and not degrade
          and niveau < GRAVITE_REGLE_BRUIT_MAX):
        decision = "likely_false_positive"
        raisons.append(_r(
            "noise",
            "Low priority, confident benign verdicts and a low-severity rule: "
            "suppressed from the main queue (still listed under Noise).",
            "Priorite basse, verdicts benins fiables et regle peu grave : "
            "ecartee de la file principale (consultable sous Bruit)."))
    elif priorite >= SEUIL_ENQUETE:
        decision = "investigate"
    else:
        decision = "review"

    if degrade:
        raisons.append(_r(
            "degraded",
            "Some verdicts come from degraded mode (offline or no source answered): "
            "this alert is never suppressed automatically.",
            "Certains verdicts viennent du mode degrade (hors ligne ou aucune source "
            "n'a repondu) : cette alerte n'est jamais ecartee automatiquement."))

    return {"priority": priorite, "decision": decision, "reasons": raisons}


# ---------------------------------------------------------------------
# Reponse : ce que l'on PROPOSE, jamais ce que l'on execute
# ---------------------------------------------------------------------
SEUIL_BLOCAGE_SCORE = 80
SEUIL_BLOCAGE_CONFIANCE = 0.5


def proposer_actions(alerte: dict, evaluation: dict, entrees: list[dict]) -> list[dict]:
    """Blocages proposes a l'analyste, qui approuve ou refuse.

    Le cahier des charges fait de l'analyste le decideur ; une proposition
    respecte cela, un blocage automatique non. Sont ecartes d'office : les
    indicateurs de liste blanche (dure ou souple), l'infrastructure partagee
    (un CDN heberge des milliers de sites legitimes), et tout ce qui n'est
    pas routable publiquement — bloquer une adresse interne est un incident,
    pas une reponse.
    """
    if evaluation["decision"] != "escalate":
        return []
    propositions = []
    for e in entrees:
        if e.get("error") or e.get("allowlisted") or e.get("type") not in (
                "ip", "domain", "url"):
            continue
        if e.get("verdict") == "false_positive":
            continue
        # Une liste curee qui designe formellement l'indicateur suffit, comme
        # pour l'escalade : peu de sources consultees (confiance basse) ne
        # change rien au fait qu'un C2 actif y figure.
        if not e.get("authoritative") and (
                float(e.get("score") or 0) < SEUIL_BLOCAGE_SCORE
                or float(e.get("confidence") or 0) < SEUIL_BLOCAGE_CONFIANCE):
            continue
        valeur, kind = e["value"], e["type"]
        if kind == "ip":
            if validators.is_allowlisted_ip(valeur):
                continue
            try:
                validators.assert_public_ip(valeur)
            except validators.ValidationError:
                continue
        elif kind == "domain" and validators.is_allowlisted_domain(valeur):
            continue
        propositions.append({
            "kind": f"block_{kind}",
            "target": valeur,
            "tlp": e.get("tlp", "TLP:RED"),
            "score": e.get("score"),
            "reason": (e.get("evidence") or [""])[0] if isinstance(
                e.get("evidence"), list) else "",
        })
    return propositions
