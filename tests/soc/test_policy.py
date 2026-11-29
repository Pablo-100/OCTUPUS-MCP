"""Politique : priorite, decision, reponse. Fonctions pures, donc exactes."""
from __future__ import annotations

import pytest

from soc import policy


def entree(valeur="45.9.148.9", score=90.0, confiance=1.0, **kw):
    return {"value": valeur, "type": "ip", "tlp": "TLP:GREEN", "score": score,
            "confidence": confiance, "band": "malveillant_confirme",
            "evidence": ["VirusTotal : 70/72"], **kw}


def alerte(niveau=10, **kw):
    return {"rule": {"level": niveau, "groups": []}, "asset": {}, **kw}


def test_la_priorite_est_la_formule_publiee():
    r = policy.evaluer(alerte(10), [entree(score=90, confiance=1.0)])
    # 0,75 x 90 + 0,25 x (10/15 x 100) = 67,5 + 16,67
    assert r["priority"] == pytest.approx(84.2, abs=0.05)
    assert r["decision"] == "escalate"


def test_determinisme():
    e, a = [entree()], alerte()
    assert all(policy.evaluer(a, e) == policy.evaluer(a, e) for _ in range(20))


def test_une_confiance_faible_pese_moins():
    fort = policy.evaluer(alerte(5), [entree(score=80, confiance=1.0)])["priority"]
    faible = policy.evaluer(alerte(5), [entree(score=80, confiance=0.0)])["priority"]
    assert faible < fort


def test_chaque_point_a_sa_raison():
    r = policy.evaluer(alerte(10), [entree()])
    codes = {x["code"] for x in r["reasons"]}
    assert {"ioc_score", "formula"} <= codes
    assert all(x["en"] and x["fr"] for x in r["reasons"])


def test_liste_blanche_annule_l_indicateur():
    r = policy.evaluer(alerte(5), [entree(allowlisted=True)])
    assert r["priority"] < 10
    assert any(x["code"] == "allowlisted" for x in r["reasons"])


def test_un_faux_positif_connu_fait_chuter_la_priorite():
    avant = policy.evaluer(alerte(10), [entree()])["priority"]
    apres = policy.evaluer(alerte(10), [entree(verdict="false_positive")])
    assert apres["priority"] < avant - 30
    assert apres["decision"] != "escalate"


def test_un_indicateur_deja_confirme_escalade_meme_avec_peu_de_signal():
    r = policy.evaluer(alerte(3),
                       [entree(score=10, confiance=0.5, verdict="confirmed")])
    assert r["decision"] == "escalate"


def test_une_liste_curee_ne_se_dilue_pas_dans_une_confiance_faible():
    """Un C2 actif confirme par Feodo, vu par peu de sources (confiance basse),
    escalade quand meme : meme principe que le plancher du correlateur."""
    sans = policy.evaluer(alerte(12), [entree(score=75, confiance=0.3)])
    avec = policy.evaluer(alerte(12), [entree(score=75, confiance=0.3,
                                              authoritative=True)])
    assert sans["decision"] == "investigate"
    assert avec["decision"] == "escalate" and avec["priority"] >= 75
    assert any(x["code"] == "curated_list" for x in avec["reasons"])


def test_un_hash_de_malware_connu_escalade_meme_sous_une_regle_peu_grave():
    r = policy.evaluer(alerte(4), [entree(score=92, confiance=0.3,
                                          authoritative=True)])
    assert r["decision"] == "escalate"


def test_la_liste_blanche_et_le_faux_positif_connu_l_emportent_sur_la_liste_curee():
    for marque in ({"allowlisted": True}, {"verdict": "false_positive"}):
        r = policy.evaluer(alerte(12), [entree(score=75, confiance=0.3,
                                               authoritative=True, **marque)])
        assert r["decision"] != "escalate", marque


def test_la_liste_de_surveillance_escalade():
    r = policy.evaluer(alerte(3), [entree(score=5, watch=True)])
    assert r["decision"] == "escalate"


def test_bruit_ecarte_quand_tout_concorde():
    r = policy.evaluer(alerte(3), [entree(score=2, confiance=0.9)])
    assert r["decision"] == "likely_false_positive"


def test_une_empreinte_inconnue_n_est_pas_une_preuve_d_innocuite():
    """Cas vu a l'ecran : un executable deguise en PDF classe 20/100."""
    h = entree(valeur="ab" * 32, score=0, confiance=0.4)
    h["type"] = "sha256"
    r = policy.evaluer(alerte(12), [h])
    assert r["priority"] == pytest.approx(64.0)
    assert r["decision"] == "investigate"
    assert any(x["code"] == "unknown_hash" for x in r["reasons"])


def test_une_empreinte_inconnue_n_ecarte_jamais_une_alerte():
    h = entree(valeur="ab" * 32, score=0, confiance=0.9)
    h["type"] = "sha256"
    assert policy.evaluer(alerte(2), [h])["decision"] != "likely_false_positive"


def test_une_empreinte_connue_benigne_ou_en_liste_blanche_garde_son_poids():
    for marque in ({"allowlisted": True}, {"verdict": "benign"}):
        h = entree(valeur="ab" * 32, score=0, confiance=0.9, **marque)
        h["type"] = "sha256"
        r = policy.evaluer(alerte(2), [h])
        assert not any(x["code"] == "unknown_hash" for x in r["reasons"]), marque


def test_une_adresse_propre_reste_une_preuve():
    """Seules les empreintes sont concernees : une IP que des sources etablies
    disent propre l'est (c'est ce qui permet d'ecarter le bruit)."""
    r = policy.evaluer(alerte(3), [entree(score=0, confiance=0.9)])
    assert r["decision"] == "likely_false_positive"


def test_une_regle_grave_n_est_jamais_ecartee_d_office():
    r = policy.evaluer(alerte(10), [entree(score=2, confiance=0.9)])
    assert r["decision"] != "likely_false_positive"


def test_un_verdict_degrade_n_est_jamais_ecarte():
    r = policy.evaluer(alerte(3), [entree(score=2, confiance=0.9, degraded=True)])
    assert r["decision"] != "likely_false_positive"
    assert any(x["code"] == "degraded" for x in r["reasons"])


def test_une_confiance_insuffisante_n_ecarte_pas():
    r = policy.evaluer(alerte(3), [entree(score=2, confiance=0.2)])
    assert r["decision"] != "likely_false_positive"


def test_sans_indicateur_externe_seule_la_regle_compte():
    r = policy.evaluer(alerte(15), [])
    assert r["priority"] == pytest.approx(80.0)
    assert any(x["code"] == "no_external" for x in r["reasons"])


def test_actif_critique_et_recurrence(monkeypatch):
    monkeypatch.setenv("SOC_CRITICAL_ASSETS", "dc01,10.0.0.5")
    base = policy.evaluer(alerte(5), [entree(score=40, confiance=1.0)])["priority"]
    crit = policy.evaluer(alerte(5, asset={"name": "DC01.corp"}),
                          [entree(score=40, confiance=1.0)])["priority"]
    rep = policy.evaluer(alerte(5, occurrences=4),
                         [entree(score=40, confiance=1.0)])["priority"]
    assert crit == pytest.approx(base + 10, abs=0.1)
    assert rep == pytest.approx(base + 6, abs=0.1)


def test_une_regle_critique_escalade_sans_attendre_un_score():
    """Modification de masse (rancongiciel) : regle 14, aucun indicateur."""
    r = policy.evaluer(alerte(14), [])
    assert r["priority"] < policy.SEUIL_ESCALADE and r["decision"] == "escalate"
    assert any(x["code"] == "critical_rule" for x in r["reasons"])
    assert policy.evaluer(alerte(13), [])["decision"] != "escalate"


def test_la_priorite_est_bornee():
    r = policy.evaluer(alerte(15, occurrences=50, asset={"name": "x"}),
                       [entree(score=100)])
    assert r["priority"] <= 100


def test_une_erreur_d_enrichissement_ne_fait_pas_planter():
    r = policy.evaluer(alerte(8), [{"value": "x", "type": "ip", "error": "invalid"}])
    assert r["decision"] in policy.DECISIONS


# -- TLP ---------------------------------------------------------------
def test_tlp_par_defaut_vert():
    assert policy.tlp_pour(alerte()).value == "TLP:GREEN"


def test_un_groupe_sensible_impose_amber(monkeypatch):
    monkeypatch.setenv("SOC_SENSITIVE_RULE_GROUPS", "pci,hr")
    a = alerte()
    a["rule"]["groups"] = ["HR", "authentication"]
    assert policy.tlp_pour(a).value == "TLP:AMBER"


def test_le_tlp_demande_ne_peut_etre_abaisse_par_la_politique(monkeypatch):
    monkeypatch.setenv("SOC_DEFAULT_TLP", "CLEAR")
    assert policy.tlp_pour(alerte(tlp="TLP:RED")).value == "TLP:RED"


# -- reponse -------------------------------------------------------------
def _ev(decision="escalate"):
    return {"decision": decision}


def test_on_propose_un_blocage_pour_une_ip_publique_confirmee():
    props = policy.proposer_actions(alerte(), _ev(),
                                    [entree(score=95, confiance=0.9)])
    assert props and props[0]["kind"] == "block_ip"
    assert props[0]["target"] == "45.9.148.9"


def test_une_liste_curee_suffit_pour_proposer_le_blocage():
    """Cas vu a l'ecran : C2 Feodo actif, score 76, confiance 40 %."""
    e = entree(score=76, confiance=0.4, authoritative=True)
    props = policy.proposer_actions(alerte(12), _ev(), [e])
    assert [p["target"] for p in props] == ["45.9.148.9"]


def test_jamais_de_blocage_d_un_faux_positif_connu():
    e = entree(score=95, authoritative=True, verdict="false_positive")
    assert policy.proposer_actions(alerte(), _ev(), [e]) == []


def test_rien_n_est_propose_hors_escalade():
    assert policy.proposer_actions(alerte(), _ev("investigate"), [entree()]) == []


@pytest.mark.parametrize("ip", ["8.8.8.8", "10.0.0.7", "127.0.0.1",
                                "169.254.169.254"])
def test_jamais_de_blocage_d_une_adresse_de_liste_blanche_ou_interne(ip):
    assert policy.proposer_actions(alerte(), _ev(), [entree(valeur=ip)]) == []


def test_pas_de_blocage_sur_signal_faible_ou_peu_fiable():
    assert policy.proposer_actions(alerte(), _ev(), [entree(score=70)]) == []
    assert policy.proposer_actions(alerte(), _ev(), [entree(confiance=0.3)]) == []


def test_pas_de_blocage_d_un_domaine_majeur():
    e = entree(valeur="google.com")
    e["type"] = "domain"
    assert policy.proposer_actions(alerte(), _ev(), [e]) == []


def test_pas_de_blocage_d_un_indicateur_de_liste_blanche():
    assert policy.proposer_actions(alerte(), _ev(),
                                   [entree(allowlisted=True)]) == []
