"""Triage — le travail qu'un analyste fait avant meme d'avoir ouvert l'alerte.

Une alerte entre, ses indicateurs sont enrichis, elle est classee, et ce qui
ne merite pas d'attention est ecarte de la file. L'analyste ne voit que ce qu'il
doit traiter, dans l'ordre ou il doit le traiter, avec les raisons.

Rien ici ne contourne le moteur : chaque indicateur passe par
pipeline.analyze_ioc(), donc par les memes gardes (SSRF, TLP, quotas, ordre
d'interrogation). Ce module ajoute de la MEMOIRE (deja vu, verdicts, listes),
de la DEDUPLICATION, et de la POLITIQUE (priorite, decision) — il ne recalcule
jamais un score.
"""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Any

import config
from config import SourceLevel
from core import pipeline, validators
from core.sanitizer import sanitize_text
from core.tlp import TLPLevel
from soc import ingest, policy, settings, sinks
from soc.store import STATUTS_OUVERTS, get_store
from tools import correlator

log = logging.getLogger("threat_intel.soc.triage")

VERDICTS_ALERTE = ("true_positive", "false_positive", "benign", "needs_info")
_VERS_IOC = {"true_positive": "confirmed", "false_positive": "false_positive",
             "benign": "benign"}


def _maintenant() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def evenement(doc: dict, acteur: str, kind: str, texte: str = "") -> None:
    """Ajoute une ligne a l'historique de l'alerte (qui, quand, quoi)."""
    doc.setdefault("events", []).append(
        {"at": _maintenant(), "actor": acteur, "type": kind, "text": texte[:500]})
    del doc["events"][:-200]


# ---------------------------------------------------------------------
# Resume d'une analyse — ce que la file garde d'un indicateur enrichi
# ---------------------------------------------------------------------
def _liste_curee(analysis) -> bool:
    """Une liste CUREE (Feodo, URLhaus, MalwareBazaar...) designe-t-elle
    formellement l'indicateur ? Memes criteres que le plancher du correlateur
    (source probante, verdict >= 0,9, observation recente), et le score final
    doit les avoir suivis : une liste blanche qui a plafonne le score l'emporte.
    """
    if analysis.score < config.AUTHORITATIVE_SCORE_FLOOR:
        return False
    demi_vie = float(analysis.ioc.half_life_days)
    return any(
        r.source in config.AUTHORITATIVE_SOURCES
        and r.score >= config.AUTHORITATIVE_HIT_THRESHOLD
        and correlator.freshness_factor(r.observed_at, demi_vie)
        >= config.AUTHORITATIVE_FRESHNESS_MIN
        for r in analysis.responding)


def _resume(analysis, niveau: TLPLevel) -> dict:
    reponses = sorted(analysis.responding, key=lambda r: -r.score)
    # Les constats d'abord : « absent de la liste » n'est pas une preuve, et ne
    # sert que s'il n'y a rien d'autre a montrer.
    positives = [r for r in reponses if r.evidence and r.score > 0]
    retenues = positives or [r for r in reponses if r.evidence][:1]
    preuves = [sanitize_text(r.evidence[0], max_len=220).text
               for r in retenues][:3]
    familles = sorted({r.malware_family for r in reponses if r.malware_family})
    return {
        "score": round(analysis.score, 1),
        "band": analysis.band,
        "confidence": round(analysis.confidence, 3),
        "sources_responding": len(analysis.responding),
        "sources_total": len(analysis.results),
        "mitre": [t["id"] for t in analysis.mitre_techniques][:10],
        "evidence": preuves,
        "families": [sanitize_text(f, max_len=40).text for f in familles][:5],
        "degraded": bool(analysis.degraded),
        "authoritative": _liste_curee(analysis),
        "tlp": niveau.value,
        "at": time.time(),
    }


def _entree(ind: dict, niveau: TLPLevel, memoire: dict) -> dict:
    return {
        "value": ind["value"], "type": ind["type"], "role": ind.get("role", ""),
        "tlp": niveau.value,
        "verdict": memoire.get("verdict", ""),
        "watch": memoire.get("listing") == "watch",
        "allowlisted": memoire.get("listing") == "allow",
        "seen_count": int(memoire.get("seen_count") or 0),
    }


def _proposer(doc: dict) -> None:
    """Enregistre les actions de reponse proposees, une seule fois chacune."""
    s = get_store()
    existantes = {(a["kind"], a.get("target"))
                  for a in s.list_actions(alert_id=doc["id"])}
    for action in policy.proposer_actions(doc, doc, doc.get("enrichment") or []):
        if (action["kind"], action["target"]) in existantes:
            continue
        s.add_action(doc["id"], action.pop("kind"), action, doc["tlp"])


class Runtime:
    """File de traitement : N taches paralleles, une alerte a la fois chacune."""

    def __init__(self) -> None:
        self._file: asyncio.Queue | None = None
        self._taches: list[asyncio.Task] = []
        self._attentes: dict[str, asyncio.Event] = {}
        self._actifs: set[str] = set()
        self._sem: asyncio.Semaphore | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.demarre = False

    # -- cycle de vie ----------------------------------------------------
    async def demarrer(self) -> None:
        boucle = asyncio.get_running_loop()
        if self.demarre and self._loop is boucle:
            return
        # Etat herite d'une autre boucle d'evenements (redemarrage d'un test,
        # d'une application) : ses taches sont mortes avec elle.
        self._taches.clear()
        self._attentes.clear()
        self._actifs.clear()
        self._loop = boucle
        self._file = asyncio.Queue()
        self._sem = asyncio.Semaphore(4)
        self.demarre = True
        for _ in range(settings.workers()):
            self._taches.append(asyncio.create_task(self._boucle()))
        if settings.rescore_minutes() > 0:
            self._taches.append(asyncio.create_task(self._surveiller()))
        # Reprise : une alerte restee « en cours » par un arret brutal repart.
        for doc in get_store().list_alerts(statuses=("new", "enriching"), limit=500):
            self._file.put_nowait(doc["id"])

    async def arreter(self) -> None:
        for t in self._taches:
            t.cancel()
        await asyncio.gather(*self._taches, return_exceptions=True)
        self._taches.clear()
        self.demarre = False
        await sinks.fermer()

    async def _boucle(self) -> None:
        while True:
            alert_id = await self._file.get()
            try:
                await self.traiter(alert_id)
            except asyncio.CancelledError:
                raise
            except Exception as exc:                       # jamais fatal
                log.warning("Triage de %s en echec : %s", alert_id,
                            type(exc).__name__)

    async def _surveiller(self) -> None:
        while True:
            await asyncio.sleep(settings.rescore_minutes() * 60)
            try:
                await self.reevaluer()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("Re-evaluation en echec : %s", type(exc).__name__)

    # -- depot d'une alerte ---------------------------------------------
    async def soumettre(self, payload: Any, *, acteur: str = "api",
                        attendre: float = 0.0) -> dict:
        """Recoit une alerte. Idempotent, deduplique, et enrichi en fond.

        -> {id, status, duplicate?, merged?, ignored?}. Avec `attendre`
        (secondes), patiente jusqu'a la fin du triage pour rendre l'alerte
        deja enrichie — c'est ce qu'attend un script d'integration.
        """
        s = get_store()
        # Demarre AVANT de creer l'alerte : la reprise au demarrage relit les
        # alertes « new », et celle-ci serait sinon traitee deux fois.
        await self.demarrer()
        try:
            doc = ingest.normaliser(payload)
        except ingest.AlerteIgnoree as exc:
            return {"ignored": True, "reason": str(exc)}

        # Idempotence : le SIEM rejoue une alerte, on ne la double pas.
        existante = s.find_by_external(doc["source"], doc["external_id"])
        if existante is not None:
            return {"id": existante["id"], "status": existante["status"],
                    "duplicate": True}

        # Deduplication : meme regle, meme actif, memes indicateurs.
        parente = s.find_open_by_fingerprint(
            doc["fingerprint"], time.time() - settings.dedup_minutes() * 60)
        if parente is not None:
            parente["occurrences"] = int(parente.get("occurrences") or 1) + 1
            evenement(parente, acteur, "repeat",
                      f"Alerte identique recue ({parente['occurrences']} fois).")
            if parente.get("enrichment"):
                ev = policy.evaluer(parente, parente["enrichment"])
                parente.update(priority=ev["priority"], reasons=ev["reasons"])
                if parente["status"] == "suppressed" and ev["decision"] != "likely_false_positive":
                    parente.update(decision=ev["decision"], status="triaged")
            s.save_alert(parente)
            return {"id": parente["id"], "status": parente["status"], "merged": True}

        # Le niveau de l'alerte est le plus strict entre celui de l'emetteur
        # et celui que la politique impose : il decide aussi du chiffrement.
        doc["tlp"] = policy.tlp_pour(doc).value
        evenement(doc, acteur, "received", f"Source : {doc['source']}.")
        alert_id = s.create_alert(doc)
        s.link_iocs(alert_id, [i["value"] for i in doc["indicators"]])
        s.audit(acteur, "alert.ingest", alert_id, doc["source"])

        self._attentes[alert_id] = asyncio.Event()
        self._file.put_nowait(alert_id)

        if attendre > 0:
            try:
                await asyncio.wait_for(self._attentes[alert_id].wait(),
                                       timeout=min(attendre, 60.0))
            except asyncio.TimeoutError:
                pass
        courante = s.get_alert(alert_id) or {}
        return {"id": alert_id, "status": courante.get("status", "new")}

    # -- traitement -------------------------------------------------------
    async def _enrichir(self, ind: dict, niveau: TLPLevel, doc: dict) -> dict:
        s = get_store()
        valeur, kind = ind["value"], ind["type"]
        memoire = s.get_ioc(valeur) or {}
        entree = _entree(ind, niveau, memoire)

        autres = s.alerts_sharing_ioc(valeur, exclude=doc["id"], limit=10)
        if autres:
            entree["other_alerts"] = len(autres)
            entree["last_other"] = {
                "id": autres[0]["id"], "title": autres[0].get("title", "")[:120],
                "status": autres[0].get("status"),
                "decision": autres[0].get("decision")}

        if entree["allowlisted"]:
            entree.update(score=0.0, band="benin", confidence=1.0,
                          sources_responding=0, sources_total=0, mitre=[],
                          evidence=[], degraded=False)
            return entree

        resume = memoire.get("summary")
        recent = (resume and not resume.get("degraded")
                  and time.time() - float(resume.get("at") or 0)
                  < settings.reuse_minutes() * 60)
        if recent:
            entree.update(resume, reused=True, tlp=niveau.value)
            s.remember_ioc(valeur, kind, niveau.value)
            return entree

        try:
            async with self._sem:
                analyse = await pipeline.analyze_ioc(valeur, tlp=niveau)
        except validators.ValidationError as exc:
            entree["error"] = f"invalid: {str(exc)[:120]}"
            return entree
        except Exception as exc:
            entree["error"] = type(exc).__name__
            return entree

        try:                    # alimente la session et le journal quotidien
            import server as mcp_server
            mcp_server._remember([analyse])
        except Exception:
            pass

        resume = _resume(analyse, niveau)
        entree.update(resume)
        s.remember_ioc(valeur, kind, niveau.value, score=resume["score"],
                       band=resume["band"], summary=resume)
        return entree

    async def traiter(self, alert_id: str) -> None:
        # Une alerte n'est jamais traitee par deux taches a la fois (reprise
        # au demarrage et file peuvent la designer toutes deux).
        if alert_id in self._actifs:
            return
        self._actifs.add(alert_id)
        try:
            await self._traiter(alert_id)
        finally:
            self._actifs.discard(alert_id)

    async def _traiter(self, alert_id: str) -> None:
        s = get_store()
        doc = s.get_alert(alert_id)
        if doc is None or doc["status"] not in ("new", "enriching"):
            self._liberer(alert_id)
            return
        doc["status"] = "enriching"
        s.save_alert(doc)

        try:
            niveau = policy.tlp_pour(doc)
            entrees = list(await asyncio.gather(
                *(self._enrichir(i, niveau, doc) for i in doc["indicators"])))
            self._appliquer(doc, entrees, acteur="octupus")
            _proposer(doc)
        except Exception as exc:
            log.warning("Enrichissement de %s incomplet : %s", alert_id,
                        type(exc).__name__)
            self._appliquer(doc, doc.get("enrichment") or [], acteur="octupus")
            evenement(doc, "octupus", "error",
                      f"Enrichissement incomplet ({type(exc).__name__}).")
        s.save_alert(doc)
        s.audit("octupus", "alert.triaged", alert_id, doc.get("decision", ""))
        await sinks.emettre("enriched", doc)
        self._liberer(alert_id)

    def _appliquer(self, doc: dict, entrees: list[dict], *, acteur: str) -> None:
        """Recalcule priorite et decision a partir d'enrichissements."""
        ev = policy.evaluer(doc, entrees)
        doc.update(enrichment=entrees, priority=ev["priority"],
                   decision=ev["decision"], reasons=ev["reasons"])
        if doc["status"] in ("new", "enriching", "suppressed", "triaged"):
            doc["status"] = ("suppressed" if ev["decision"] == "likely_false_positive"
                             else "triaged")
        evenement(doc, acteur, "triaged",
                  f"Priorite {ev['priority']:.0f}, decision {ev['decision']}.")
        # `proposer_actions` lit l'evaluation dans le meme dictionnaire.
        doc["decision"] = ev["decision"]

    def _liberer(self, alert_id: str) -> None:
        evt = self._attentes.pop(alert_id, None)
        if evt is not None:
            evt.set()

    # -- re-evaluation : « propre hier, liste aujourd'hui » -----------------
    async def reevaluer(self) -> int:
        """Relit les feeds LOCAUX pour les alertes ouvertes. Gratuit, et sans
        la moindre divulgation : aucune source externe n'est interrogee."""
        s = get_store()
        depuis = time.time() - 48 * 3600
        modifiees = 0
        # Les alertes ecartees comme bruit en font partie : « propre hier »
        # est justement ce qui les avait fait ecarter.
        for doc in s.list_alerts(statuses=("triaged", "in_progress", "suppressed"),
                                 since=depuis, limit=300):
            changees = []
            for e in doc.get("enrichment") or []:
                if e.get("allowlisted") or e.get("error") or e.get("score") is None \
                        or float(e["score"]) >= 40:
                    continue
                try:
                    async with self._sem:
                        analyse = await pipeline.analyze_ioc(
                            e["value"], tlp=TLPLevel.parse_prudent(e["tlp"]),
                            max_level=SourceLevel.LOCAL_FEED,
                            allow_early_stop=False)
                except Exception:
                    continue
                nouveau = float(analyse.score)
                if nouveau >= 60 and nouveau - float(e["score"]) >= 30:
                    changees.append((e["value"], float(e["score"]), nouveau))
                    e.update(_resume(analyse, TLPLevel.parse_prudent(e["tlp"])))
            if not changees:
                continue
            modifiees += 1
            for valeur, avant, apres in changees:
                evenement(doc, "octupus", "rescored",
                          f"{valeur} : {avant:.0f} -> {apres:.0f} (feeds locaux).")
            doc.setdefault("rescored", []).extend(
                {"value": v, "before": a, "after": n, "at": _maintenant()}
                for v, a, n in changees)
            self._appliquer(doc, doc["enrichment"], acteur="octupus")
            _proposer(doc)
            s.save_alert(doc)
            s.audit("octupus", "alert.rescored", doc["id"])
            await sinks.emettre("rescored", doc)
        return modifiees


runtime = Runtime()


# ---------------------------------------------------------------------
# Gestes de l'analyste
# ---------------------------------------------------------------------
class GesteRefuse(Exception):
    """Le geste n'est pas possible dans l'etat actuel (message pour l'API)."""


def _charger(alert_id: str) -> dict:
    doc = get_store().get_alert(alert_id)
    if doc is None:
        raise GesteRefuse("not_found")
    return doc


def prendre_en_charge(alert_id: str, acteur: str) -> dict:
    s = get_store()
    doc = _charger(alert_id)
    if doc["status"] == "closed":
        raise GesteRefuse("closed")
    if doc.get("owner") and doc["owner"] != acteur:
        raise GesteRefuse(f"already_owned:{doc['owner']}")
    doc.update(owner=acteur, status="in_progress")
    evenement(doc, acteur, "claimed")
    s.save_alert(doc)
    s.audit(acteur, "alert.claim", alert_id)
    return doc


def ajouter_note(alert_id: str, acteur: str, texte: str) -> dict:
    s = get_store()
    doc = _charger(alert_id)
    texte = " ".join(str(texte).split())[:2000]
    if not texte:
        raise GesteRefuse("empty_note")
    doc.setdefault("notes", []).append(
        {"at": _maintenant(), "actor": acteur, "text": texte})
    evenement(doc, acteur, "note")
    s.save_alert(doc)
    s.audit(acteur, "alert.note", alert_id)
    return doc


def reclasser(alert_id: str, acteur: str, tlp: str) -> dict:
    """Releve le TLP d'une alerte. Le baisser est refuse : une classification
    ne se dilue pas, et une alerte deja enrichie a deja fait sortir ce qu'elle
    devait faire sortir."""
    s = get_store()
    doc = _charger(alert_id)
    nouveau = TLPLevel.parse(tlp)
    actuel = TLPLevel.parse_prudent(doc["tlp"])
    if nouveau.rank < actuel.rank:
        raise GesteRefuse("tlp_downgrade_refused")
    doc["tlp"] = nouveau.value
    evenement(doc, acteur, "reclassified", nouveau.value)
    s.save_alert(doc)        # le niveau decide du chiffrement : reecrit
    s.audit(acteur, "alert.tlp", alert_id, nouveau.value)
    return doc


def _propager(valeurs: set[str], exclure: str) -> int:
    """Un verdict change le sort des alertes ouvertes qui portent le meme
    indicateur : on les re-classe sans rien interroger. Chaque alerte n'est
    re-classee qu'UNE fois, quel que soit le nombre d'indicateurs partages."""
    s = get_store()
    memoires = {v.lower(): (s.get_ioc(v) or {}) for v in valeurs}
    concernees: dict[str, dict] = {}
    for valeur in valeurs:
        for autre in s.alerts_sharing_ioc(valeur, exclude=exclure, limit=100):
            if autre["status"] in STATUTS_OUVERTS + ("suppressed",):
                concernees.setdefault(autre["id"], autre)

    for autre in concernees.values():
        for e in autre.get("enrichment") or []:
            memoire = memoires.get(e["value"].lower())
            if memoire is not None:
                e.update(verdict=memoire.get("verdict", ""),
                         watch=memoire.get("listing") == "watch",
                         allowlisted=memoire.get("listing") == "allow")
        ev = policy.evaluer(autre, autre.get("enrichment") or [])
        autre.update(priority=ev["priority"], decision=ev["decision"],
                     reasons=ev["reasons"])
        if autre["status"] in ("triaged", "suppressed"):
            autre["status"] = ("suppressed"
                               if ev["decision"] == "likely_false_positive"
                               else "triaged")
        evenement(autre, "octupus", "reprioritized",
                  "Verdict rendu sur une autre alerte avec le meme indicateur.")
        s.save_alert(autre)
    return len(concernees)


async def rendre_verdict(alert_id: str, acteur: str, verdict: str, *,
                         note: str = "", liste: str = "") -> dict:
    """Ferme (ou met en attente) une alerte et APPREND de la decision.

    true_positive   -> les indicateurs deviennent « confirmes » ici, et
                       peuvent rejoindre la liste de surveillance ;
    false_positive  -> « faux positif connu » : la prochaine alerte portant le
                       meme indicateur sera classee bien plus bas ;
    benign          -> idem, sans le jugement de faux positif ;
    needs_info      -> l'alerte reste ouverte.
    `liste` : « allow » ou « watch » pour inscrire aussi les indicateurs.
    """
    if verdict not in VERDICTS_ALERTE:
        raise GesteRefuse("unknown_verdict")
    if liste not in ("", "allow", "watch"):
        raise GesteRefuse("unknown_list")
    s = get_store()
    doc = _charger(alert_id)

    externes = [e for e in doc.get("enrichment") or []
                if not e.get("error")]
    valeurs = set()
    for e in externes:
        if verdict in _VERS_IOC:
            s.set_verdict(e["value"], e["type"], e["tlp"], _VERS_IOC[verdict],
                          acteur, note)
            valeurs.add(e["value"])
        if liste:
            s.set_listing(e["value"], e["type"], e["tlp"], liste, acteur, note)
            valeurs.add(e["value"])
        if verdict in _VERS_IOC:
            e["verdict"] = _VERS_IOC[verdict]
        if liste:
            e["allowlisted"] = liste == "allow"
            e["watch"] = liste == "watch"

    doc["analyst_verdict"] = verdict
    if note:
        doc.setdefault("notes", []).append(
            {"at": _maintenant(), "actor": acteur, "text": " ".join(note.split())[:2000]})
    if verdict == "needs_info":
        doc["status"] = "in_progress"
        doc["owner"] = doc.get("owner") or acteur
    else:
        doc["status"] = "closed"
        doc["closed_at"] = _maintenant()
        doc["closed_by"] = acteur
    evenement(doc, acteur, "verdict", verdict)
    s.save_alert(doc)
    s.audit(acteur, "alert.verdict", alert_id, verdict)
    propagees = _propager(valeurs, alert_id) if valeurs else 0
    await sinks.emettre("verdict", doc)
    return {"alert": doc, "reprioritized": propagees}


async def decider_action(action_id: str, acteur: str, approuver: bool) -> dict:
    """Approuve ou refuse une action de reponse proposee. L'execution n'a lieu
    qu'apres approbation explicite, et laisse une trace d'audit."""
    s = get_store()
    action = s.get_action(action_id)
    if action is None:
        raise GesteRefuse("not_found")
    if action["status"] != "proposed":
        raise GesteRefuse(f"already_{action['status']}")
    if not approuver:
        s.decide_action(action_id, "rejected", acteur)
        s.audit(acteur, "action.reject", action_id)
        return s.get_action(action_id)

    resultat = await sinks.executer_action(action, acteur)
    s.decide_action(action_id, "executed" if resultat.get("ok") else "failed",
                    acteur, result=resultat)
    s.audit(acteur, "action.approve", action_id,
            "executed" if resultat.get("ok") else "failed")
    doc = s.get_alert(action["alert_id"])
    if doc is not None:
        evenement(doc, acteur, "action",
                  f"{action['kind']} -> {'ok' if resultat.get('ok') else 'echec'}")
        s.save_alert(doc)
    return s.get_action(action_id)
