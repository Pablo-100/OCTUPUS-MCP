"""Moteur de correlation et de scoring deterministe — REQ-S-08.

Le score N'EST PAS calcule par le modele de langage. C'est une fonction
pure : memes entrees, meme sortie, a chaque execution et sur n'importe
quelle machine.

Ce choix n'est pas cosmetique. Un score produit par un modele serait
non reproductible (68 puis 73 sans que rien n'ait change), non auditable
(impossible d'expliquer pourquoi ce chiffre) et expose a l'hallucination.
Or un score de menace fonde des decisions operationnelles — bloquer une
adresse, isoler un poste — qui doivent pouvoir etre justifiees apres coup.

    Score_brut = 100 x (somme wi.si.fi) / (somme wi)
    fi         = 0.5 ** (delta_t_jours / demi_vie)

Le denominateur ne porte que sur les sources ayant REPONDU : une source
en panne ne doit pas diluer le verdict des autres.
"""
from __future__ import annotations

import re

from datetime import datetime, timezone

import config
from config import IOCType
from core.models import IOC, Analysis, SourceResult, Status
from core import validators


def freshness_factor(observed_at: datetime | None, half_life_days: float) -> float:
    """Facteur de decroissance fi de la formule.

    Une observation d'aujourd'hui vaut 1,0 ; une observation vieille d'une
    demi-vie vaut 0,5 ; deux demi-vies, 0,25.

    Une source qui ne date pas son observation est traitee comme actuelle,
    FAUTE DE MIEUX. Ce n'est pas une propriete du systeme, c'est un defaut
    d'information, et il ne doit pas etre presente comme autre chose :

      * la plupart des sources datent desormais leur reponse — un feed
        local par la date de son fichier, Shodan par last_update, un flux
        par l'heure de son telechargement ;
      * deux sources declarent une fraicheur EXACTE, et seulement
        celles-la : voir config.FRESHNESS_EXACT_SOURCES ;
      * le residu reellement inconnu ne change pas le score — ne pas
        connaitre la date d'une observation ne la rend pas fausse — mais
        fait baisser la CONFIANCE, via config.TEMPORAL_COVERAGE_FLOOR.

    L'argument « les feeds ne contiennent que des entrees vivantes » est
    vrai POUR UN FEED. Il ne justifie rien au-dela, et ne doit plus servir
    de justification par defaut a toute source muette.
    """
    if observed_at is None:
        return 1.0
    if half_life_days <= 0:
        return 1.0
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=timezone.utc)

    delta_days = (datetime.now(timezone.utc) - observed_at).total_seconds() / 86400.0
    if delta_days <= 0:
        return 1.0
    factor = 0.5 ** (delta_days / half_life_days)
    return max(0.0, min(1.0, factor))


def _greynoise_benign(results: list[SourceResult]) -> SourceResult | None:
    """Repere un verdict GreyNoise « bruit de fond d'Internet »."""
    for r in results:
        if r.source == "greynoise" and r.responded:
            if r.data.get("classification") in ("benign", "benign_mass_scanner"):
                return r
    return None


def _deduplicate(results: list[SourceResult]) -> list[SourceResult]:
    """Une source, une voix.

    Une meme source peut etre interrogee par deux chemins : MalwareBazaar
    et URLhaus existent a la fois en feed local (niveau 1) et en API
    (niveau 3). Sans deduplication, un « inconnu de nos bases » compterait
    deux fois au denominateur et ecraserait le score des autres sources.

    En cas de doublon, on retient le verdict le PLUS INFORME : une source
    qui connait l'indicateur l'emporte sur la meme source qui l'ignore, et
    une reponse fraiche l'emporte sur une reponse issue du cache.
    """
    def rang(r: SourceResult) -> tuple:
        return (
            r.status == Status.OK,      # connaitre l'IOC prime
            r.score,                    # puis le signal le plus fort
            not r.from_cache,           # puis la fraicheur
            -int(r.level),              # puis la source la moins couteuse
        )

    best: dict[str, SourceResult] = {}
    for r in results:
        current = best.get(r.source)
        if current is None or rang(r) > rang(current):
            best[r.source] = r
    retenus = list(best.values())

    # Deuxieme passe : deux NOMS de source peuvent designer le meme
    # FOURNISSEUR (Shodan InternetDB est derive des scans de l'API Shodan).
    # Les compter tous deux ferait peser deux fois une seule observation.
    # Seules les reponses exploitables sont concernees : une source sans cle
    # ou en panne ne vote pas, et doit rester visible dans le rapport.
    def fournisseur(r: SourceResult) -> str:
        return config.SOURCE_PROVIDERS.get(r.source, r.source)

    gagnant: dict[str, SourceResult] = {}
    for r in retenus:
        if r.responded and (fournisseur(r) not in gagnant
                            or rang(r) > rang(gagnant[fournisseur(r)])):
            gagnant[fournisseur(r)] = r
    return [r for r in retenus
            if not r.responded or gagnant[fournisseur(r)] is r]


def correlate(ioc: IOC, results: list[SourceResult]) -> Analysis:
    """Agrege les verdicts en un score borne, trace et reproductible."""
    results = _deduplicate(results)
    analysis = Analysis(ioc=ioc, results=list(results))
    half_life = float(ioc.half_life_days)

    responding = [r for r in results if r.responded]

    # ---- Etapes 1 a 3 : normalisation, fraicheur, agregation ----------
    numerator = 0.0
    denominator = 0.0
    contributions: list[dict] = []

    authoritative_hit: SourceResult | None = None

    for r in responding:
        w = float(r.weight)
        s = float(r.score)
        f = freshness_factor(r.observed_at, half_life)

        # Asymetrie : le silence d'une source specialisee ne prouve rien.
        narrow_miss = r.narrow_miss
        effective_w = r.effective_weight

        numerator += effective_w * s * f
        denominator += effective_w

        if (r.source in config.AUTHORITATIVE_SOURCES
                and s >= config.AUTHORITATIVE_HIT_THRESHOLD
                and f >= config.AUTHORITATIVE_FRESHNESS_MIN):
            authoritative_hit = r

        contributions.append({
            "source": r.source,
            "weight": w,
            "effective_weight": round(effective_w, 2),
            "narrow_miss_discount": narrow_miss,
            "normalized_score": round(s, 4),
            "freshness": round(f, 4),
            "contribution_points": round(100.0 * effective_w * s * f, 2),
        })

    if denominator == 0.0:
        # Aucune source n'a repondu : pas de verdict, et il faut le dire.
        analysis.score = 0.0
        analysis.confidence = 0.0
        analysis.band = "indetermine"
        analysis.recommended_action = (
            "Aucune source n'a repondu. Verdict impossible — ne pas conclure."
        )
        analysis.degraded = True
        analysis.degraded_notice = (
            "Aucune source consultable. Ce resultat ne constitue pas un verdict."
        )
        analysis.adjustments = []
        return analysis

    raw_score = 100.0 * numerator / denominator
    score = raw_score
    adjustments: list[dict] = []

    # ---- Etape 4 : corrections --------------------------------------
    # 4a. Liste blanche d'infrastructures connues.
    #     Sans elle, 8.8.8.8 — qui cumule des milliers de signalements
    #     errones — serait classe malveillant, et l'outil perdrait toute
    #     credibilite des la premiere demonstration.
    #
    #     Deux niveaux (voir config.py) :
    #       dure    resolveur public ou domaine majeur exact — le plafond
    #               l'emporte sur tout, preuve comprise ;
    #       souple  plage CDN / cloud partagee, ou sous-domaine d'un domaine
    #               majeur — le plafond s'applique SAUF si une liste curee
    #               designe formellement l'indicateur. Un C2 liste par Feodo
    #               derriere une plage Cloudflare n'est pas un CDN anodin.
    if ioc.type == IOCType.IP:
        liste_dure = validators.is_hard_allowlisted_ip(ioc.value)
        liste_souple = (not liste_dure) and validators.is_shared_infra_ip(ioc.value)
    elif ioc.type == IOCType.DOMAIN:
        liste_dure = validators.is_hard_allowlisted_domain(ioc.value)
        liste_souple = ((not liste_dure)
                        and validators.is_allowlisted_domain(ioc.value))
    else:
        liste_dure = liste_souple = False

    preuve_probante = authoritative_hit is not None
    allowlisted = liste_dure or (liste_souple and not preuve_probante)

    if liste_souple and preuve_probante and score > config.ALLOWLIST_SCORE_CAP:
        adjustments.append({
            "rule": "allowlist_overridden_by_authoritative_source",
            "before": round(score, 2),
            "after": round(score, 2),
            "source": authoritative_hit.source,
            "reason": (
                "Infrastructure partagee (CDN ou cloud) normalement plafonnee, "
                f"mais {authoritative_hit.source} designe formellement "
                "l'indicateur : le plafond n'est pas applique."
            ),
        })
    if allowlisted and score > config.ALLOWLIST_SCORE_CAP:
        adjustments.append({
            "rule": "allowlist_infrastructure",
            "before": round(score, 2),
            "after": float(config.ALLOWLIST_SCORE_CAP),
            "reason": (
                "Infrastructure publique connue (resolveur, CDN ou fournisseur "
                "majeur) : score plafonne."
            ),
        })
        score = float(config.ALLOWLIST_SCORE_CAP)

    # 4b. Correctif GreyNoise.
    #     Applique en ajustement additif et non comme poids negatif : un
    #     poids negatif rendrait le denominateur instable et le score non
    #     borne. Voir la note dans config.GREYNOISE_BENIGN_ADJUSTMENT.
    gn = _greynoise_benign(results)
    if gn is not None and score > 0:
        before = score
        score = max(0.0, score + config.GREYNOISE_BENIGN_ADJUSTMENT)
        adjustments.append({
            "rule": "greynoise_benign_mass_scanner",
            "before": round(before, 2),
            "after": round(score, 2),
            "delta": config.GREYNOISE_BENIGN_ADJUSTMENT,
            "reason": (
                "GreyNoise classe cette adresse en balayage Internet de masse : "
                "elle scanne tout le monde sans cibler l'organisation."
            ),
        })

    # 4c. Plancher des sources probantes.
    #     Une liste curee qui identifie formellement une menace active ne
    #     doit pas voir son verdict dilue par des sources qui ignorent
    #     simplement l'indicateur. La liste blanche (4a) reste prioritaire :
    #     si l'adresse est une infrastructure publique connue, le plafond
    #     l'emporte sur ce plancher.
    if (authoritative_hit is not None and not allowlisted
            and score < config.AUTHORITATIVE_SCORE_FLOOR):
        before = score
        score = float(config.AUTHORITATIVE_SCORE_FLOOR)
        adjustments.append({
            "rule": "authoritative_source_floor",
            "before": round(before, 2),
            "after": score,
            "source": authoritative_hit.source,
            "reason": (
                f"{authoritative_hit.source} identifie formellement cette menace "
                "(liste curee, verification manuelle, faux positifs rares). "
                "Le verdict ne se dilue pas dans le silence des autres sources."
            ),
        })

    # 4d. Bornage
    score = max(0.0, min(100.0, score))

    # ---- Confiance ---------------------------------------------------
    # Couverture = part du poids INTERROGE qui a effectivement repondu.
    #
    # « Interroge » exclut deux categories jamais sollicitees : les sources
    # bloquees par le cloisonnement TLP et celles dont la cle est absente.
    # Les compter au denominateur plafonnait la couverture a ~23 % pour qui
    # n'a aucune cle — alors que rien n'avait ete tente. Seules les PANNES
    # (source sollicitee, restee muette) abaissent la couverture, ce qui est
    # exactement ce qu'elle doit mesurer.
    #
    # Le silence d'une source a couverture etroite est abattu au meme
    # coefficient que dans le score : le compter plein ici et au quart
    # ailleurs serait incoherent.
    attempted = [r for r in results
                 if r.status not in (Status.BLOCKED, Status.NO_KEY)]
    # `denominator` somme deja le poids effectif des sources qui ont repondu ;
    # il ne reste a ajouter que celles qui ont ete sollicitees SANS repondre.
    muettes = sum(float(r.weight) for r in attempted if not r.responded)
    total_weight = (denominator + muettes) or denominator
    coverage = min(1.0, denominator / total_weight)

    # Concordance. Meme principe : le silence d'une liste specialisee n'est
    # ni un accord ni un desaccord — il ne dit rien. Le compter comme un
    # desaccord faisait chuter a 4 % la confiance d'un C2 actif confirme par
    # Feodo, au seul motif que d'autres listes etroites ne le connaissaient
    # pas (c'est leur role).
    verdict_malicious = score >= 50.0
    votants = [r for r in responding if not r.narrow_miss]
    if not votants:
        votants = responding
    agreeing = sum(1 for r in votants if r.malicious == verdict_malicious)
    concordance = agreeing / len(votants)

    # Ampleur du faisceau. Un score de 85 fonde sur une seule source n'a pas
    # la valeur d'un score de 85 confirme par six sources concordantes, meme
    # si la couverture ponderee et la concordance sont formellement de 1,0.
    # Ce facteur traduit cette difference dans le chiffre publie.
    breadth = min(1.0, len(responding) / float(config.EARLY_STOP_MIN_SOURCES))

    # Couverture temporelle. Une source qui ne date pas son observation
    # est traitee comme actuelle faute de mieux — c'est une hypothese, et
    # elle doit se voir. Elle ne touche pas au score : ne pas connaitre
    # la date d'une observation ne la rend pas fausse, et penaliser un
    # verdict de bac a sable pour cette raison serait une faute
    # d'analyse. Elle pese sur la confiance, qui dit precisement a quel
    # point un verdict est solide.
    poids_repondant = sum(float(r.weight) for r in responding) or 1.0
    poids_date = sum(
        float(r.weight) for r in responding
        if r.observed_at is not None or r.source in config.FRESHNESS_EXACT_SOURCES
    )
    part_datee = min(1.0, poids_date / poids_repondant)
    plancher = config.TEMPORAL_COVERAGE_FLOOR
    temporal = plancher + (1.0 - plancher) * part_datee

    analysis.score = score
    analysis.confidence = round(coverage * concordance * breadth * temporal, 4)
    analysis.temporal_coverage = round(part_datee, 4)
    analysis.undated_sources = sorted(
        r.source for r in responding
        if r.observed_at is None and r.source not in config.FRESHNESS_EXACT_SOURCES
    )
    analysis.band, analysis.recommended_action = config.band_for_score(score)
    analysis.adjustments = adjustments

    # ---- Tracabilite (REQ-S-08) --------------------------------------
    analysis.results = list(results)
    analysis.mitre_techniques = _collect_mitre(results)
    analysis._computation = {
        "formula": "100 * sum(wi*si*fi) / sum(wi), sur les sources ayant repondu",
        "numerator": round(numerator, 4),
        "denominator": round(denominator, 4),
        "raw_score": round(raw_score, 2),
        "final_score": round(score, 2),
        "half_life_days": half_life,
        "contributions": contributions,
        "coverage": round(coverage, 4),
        "concordance": round(concordance, 4),
        "breadth": round(breadth, 4),
        "temporal_coverage": round(part_datee, 4),
        "temporal_factor": round(temporal, 4),
        "temporal_floor": plancher,
        "undated_sources": analysis.undated_sources,
        "sources_responding": len(responding),
        "sources_attempted": len(attempted),
    }
    return analysis


# Un identifiant de TECHNIQUE s'ecrit T1071, une sous-technique
# T1071.001. TA0011 est une TACTIQUE — un objectif, pas un procede : elle
# n'a pas de fiche de technique et n'a rien a faire dans cette liste.
# Certaines sources melangent les deux ; le filtre est donc pose ici,
# au point de rassemblement, plutot que dans chaque connecteur.
_RE_TECHNIQUE_VALIDE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _collect_mitre(results: list[SourceResult]) -> list[dict]:
    """Rassemble les techniques MITRE, en conservant leur source.

    Regle absolue : toute technique affichee porte la source qui l'a
    fournie. Aucune technique deduite par un modele de langage n'est
    presentee — un rattachement invente est pire qu'un rattachement
    absent, car il oriente l'analyste vers une fausse piste.
    """
    seen: dict[str, dict] = {}
    for r in results:
        for tid in r.mitre:
            tid = str(tid).strip().upper()
            if not _RE_TECHNIQUE_VALIDE.match(tid):
                continue
            if tid not in seen:
                seen[tid] = {"id": tid, "sources": [], "name": "", "tactic": ""}
            if r.source not in seen[tid]["sources"]:
                seen[tid]["sources"].append(r.source)
    return sorted(seen.values(), key=lambda t: t["id"])


def explain(analysis: Analysis) -> str:
    """Restitution textuelle du calcul, lisible par un humain.

    Sert a la fois au rapport et a la soutenance : le jury doit pouvoir
    refaire le calcul a la main.
    """
    comp = analysis._computation
    if not comp:
        return "Aucun calcul disponible : aucune source n'a repondu."

    lines = [
        f"IOC        : {analysis.ioc.value}  [{analysis.ioc.type.value}]",
        f"Classement : {analysis.band}  —  score {analysis.score:.1f}/100, "
        f"confiance {analysis.confidence:.0%}",
        "",
        f"Formule    : {comp['formula']}",
        (f"Non datees : {', '.join(comp['undated_sources'])} — traitees comme "
         f"actuelles faute de mieux ; le score n'en depend pas, la confiance si."
         if comp["undated_sources"] else
         "Fraicheur  : toutes les sources datent leur reponse."),
        ("Demi-vie   : aucune decroissance (une empreinte ne se perime pas)"
         if not comp["half_life_days"] else
         f"Demi-vie   : {comp['half_life_days']:.0f} jours"),
        "",
        "Contributions source par source :",
        f"  {'source':<22} {'poids':>6} {'score':>7} {'fraich.':>8} {'points':>9}",
    ]
    for c in sorted(comp["contributions"],
                    key=lambda x: x["contribution_points"], reverse=True):
        lines.append(
            f"  {c['source']:<22} {c['weight']:>6.0f} {c['normalized_score']:>7.3f} "
            f"{c['freshness']:>8.3f} {c['contribution_points']:>9.2f}"
        )
    lines += [
        "",
        f"  Numerateur   = {comp['numerator']:.4f}",
        f"  Denominateur = {comp['denominator']:.4f}  (somme des poids ayant repondu)",
        f"  Score brut   = 100 x {comp['numerator']:.4f} / {comp['denominator']:.4f} "
        f"= {comp['raw_score']:.2f}",
    ]
    for adj in analysis.adjustments:
        lines.append(
            f"  Correction   : {adj['rule']} — {adj['before']:.2f} -> {adj['after']:.2f}"
        )
    lines += [
        f"  Score final  = {comp['final_score']:.2f}",
        "",
        f"  Couverture   = {comp['coverage']:.3f}  "
        f"({comp['sources_responding']}/{comp['sources_attempted']} sources)",
        f"  Concordance  = {comp['concordance']:.3f}",
        f"  Ampleur      = {comp.get('breadth', 1.0):.3f}",
        f"  Temporel     = {comp.get('temporal_factor', 1.0):.3f}  "
        f"({comp.get('temporal_coverage', 1.0):.0%} du poids date, "
        f"plancher {comp.get('temporal_floor', 1.0):.2f})",
        f"  Confiance    = couverture x concordance x ampleur x temporel "
        f"= {analysis.confidence:.3f}",
    ]
    if analysis.degraded_notice:
        lines += ["", f"  ATTENTION : {analysis.degraded_notice}"]
    return "\n".join(lines)
