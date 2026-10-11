"""Exports interoperables — REQ-F-08.

Le bundle STIX est la sortie destinee a quitter l'outil pour entrer dans
une plateforme tierce. Deux proprietes comptent donc plus que les autres :
sa structure doit etre valide, et la CLASSIFICATION doit voyager avec les
donnees. Un indicateur transmis sans son marquage perd la restriction de
diffusion qui l'accompagnait — le destinataire n'a alors aucun moyen de
savoir qu'il ne doit pas le rediffuser.

Ces exports n'avaient aucun test : leur bon fonctionnement n'etait
constate qu'a la main.
"""
from __future__ import annotations

import datetime
import json
from datetime import timezone

from config import IOCType, SourceLevel
from core.models import IOC, SourceResult, Status
from core.tlp import TLPLevel
from dashboard import exports
from tools import correlator

# Identifiants officiels des marquages TLP, publies par le FIRST et repris
# tels quels par STIX 2.1. Les recopier ici est volontaire : si le code les
# modifiait, le test doit tomber.
MARQUAGES = {
    "TLP:CLEAR": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "TLP:RED":   "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


def _analyse(tlp: TLPLevel = TLPLevel.GREEN):
    ioc = IOC(value="185.220.101.45", type=IOCType.IP, tlp=tlp)
    return correlator.correlate(ioc, [
        SourceResult(source="feodo", level=SourceLevel.LOCAL_FEED,
                     status=Status.OK, score=0.9,
                     observed_at=datetime.datetime.now(timezone.utc),
                     evidence=["Feodo : serveur de commande actif."]),
        SourceResult(source="virustotal", level=SourceLevel.QUOTA_API,
                     status=Status.OK, score=0.7,
                     observed_at=datetime.datetime.now(timezone.utc),
                     evidence=["VirusTotal : 40 moteurs sur 70."]),
    ])


def test_le_bundle_stix_est_structurellement_valide():
    doc = json.loads(exports.vers_stix([_analyse()]))

    assert doc["type"] == "bundle"
    assert doc["id"].startswith("bundle--")
    types = [o["type"] for o in doc["objects"]]
    assert "indicator" in types and "sighting" in types
    for o in doc["objects"]:
        assert o.get("spec_version") == "2.1" or o["type"] == "bundle"
        assert o["id"].startswith(o["type"] + "--")


def test_la_classification_voyage_avec_les_donnees():
    """Defaut constate : seul l'indicateur portait son marquage.

    L'observation — « nous avons vu ceci » — partait sans restriction
    declaree, alors qu'elle est aussi sensible que l'indicateur qu'elle
    designe : elle revele qu'une organisation s'y interesse.
    """
    for niveau in (TLPLevel.CLEAR, TLPLevel.GREEN):
        doc = json.loads(exports.vers_stix([_analyse(niveau)]))
        attendu = MARQUAGES[niveau.value]

        for genre in ("indicator", "sighting"):
            objet = next(o for o in doc["objects"] if o["type"] == genre)
            assert objet.get("object_marking_refs") == [attendu], (
                f"{genre} sans marquage {niveau.value} : la restriction de "
                "diffusion ne suivrait pas les donnees")


def test_les_exports_tabulaires_restent_exploitables():
    analyses = [_analyse()]

    brut = json.loads(exports.vers_json(analyses))
    assert brut.get("format", "").startswith("octupus-")
    assert brut["analyses"][0]["ioc"] == "185.220.101.45"

    csv_texte = exports.vers_csv(analyses)
    lignes = [l for l in csv_texte.splitlines() if l.strip()]
    assert "indicator" in lignes[0], "l'en-tete doit nommer les colonnes"
    assert "185.220.101.45" in lignes[1]
