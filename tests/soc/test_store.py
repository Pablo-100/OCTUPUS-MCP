"""Memoire du SOC : ce qui est chiffre, ce qui est retrouve, ce qui est purge."""
from __future__ import annotations

import hashlib
import sqlite3
import time

import pytest

from soc import settings, store


@pytest.fixture
def s():
    return store.get_store()


def _brut(requete, *params):
    with sqlite3.connect(str(settings.db_path())) as c:
        return c.execute(requete, params).fetchall()


def _alerte(titre="Titre", tlp="TLP:GREEN", **kw):
    return {"source": "api", "title": titre, "tlp": tlp, "status": "new",
            "rule": {"level": 5}, "indicators": [], **kw}


def test_une_alerte_classifiee_amber_est_chiffree_au_repos(s):
    s.create_alert(_alerte("SECRET-TITRE-AMBER", "TLP:AMBER"))
    s.create_alert(_alerte("TITRE-VISIBLE-GREEN", "TLP:GREEN"))
    docs = [r[0] for r in _brut("SELECT doc FROM alerts")]
    assert not any("SECRET-TITRE-AMBER" in d for d in docs)
    assert any("TITRE-VISIBLE-GREEN" in d for d in docs)
    # ... mais reste lisible par l'application.
    assert {a["title"] for a in s.list_alerts()} == {"SECRET-TITRE-AMBER",
                                                       "TITRE-VISIBLE-GREEN"}


def test_un_niveau_illisible_est_traite_comme_red(s):
    s.create_alert(_alerte("MYSTERE", "pourpre"))
    assert "MYSTERE" not in _brut("SELECT doc FROM alerts")[0][0]


def test_un_indicateur_restreint_n_est_jamais_ecrit_en_clair(s):
    s.remember_ioc("45.9.148.77", "ip", "TLP:AMBER", score=50)
    s.remember_ioc("45.9.148.78", "ip", "TLP:GREEN", score=50)
    lignes = _brut("SELECT hash, doc FROM iocs")
    assert not any("45.9.148.77" in d for _, d in lignes)
    assert any("45.9.148.78" in d for _, d in lignes)
    # Et le condensat n'est pas un SHA-256 nu, retrouvable par force brute.
    assert hashlib.sha256(b"45.9.148.77").hexdigest() not in [h for h, _ in lignes]
    assert s.get_ioc("45.9.148.77")["last_score"] == 50


def test_le_condensat_ne_depend_pas_de_la_casse():
    assert store.ioc_hash("Evil.Example.NET") == store.ioc_hash("evil.example.net")


def test_le_niveau_le_plus_strict_est_conserve(s):
    s.remember_ioc("45.9.148.9", "ip", "TLP:AMBER")
    s.remember_ioc("45.9.148.9", "ip", "TLP:CLEAR")
    assert s.get_ioc("45.9.148.9")["tlp"] == "TLP:AMBER"
    assert "45.9.148.9" not in _brut("SELECT doc FROM iocs")[0][0]


def test_verdict_et_listes(s):
    s.set_verdict("45.9.148.9", "ip", "TLP:GREEN", "false_positive", "alice", "scanner interne")
    m = s.get_ioc("45.9.148.9")
    assert m["verdict"] == "false_positive" and m["verdict_by"] == "alice"
    assert m["seen_count"] == 0            # se prononcer n'est pas observer
    s.set_listing("45.9.148.9", "ip", "TLP:GREEN", "allow", "alice")
    assert [d["value"] for d in s.list_listing("allow")] == ["45.9.148.9"]
    s.set_listing("45.9.148.9", "ip", "TLP:GREEN", "", "alice")
    assert s.list_listing("allow") == []
    with pytest.raises(ValueError):
        s.set_verdict("45.9.148.9", "ip", "TLP:GREEN", "peut-etre", "alice")


def test_observer_incremente_et_garde_le_verdict(s):
    s.set_verdict("45.9.148.9", "ip", "TLP:GREEN", "confirmed", "bob")
    s.remember_ioc("45.9.148.9", "ip", "TLP:GREEN", score=90)
    s.remember_ioc("45.9.148.9", "ip", "TLP:GREEN", score=92)
    m = s.get_ioc("45.9.148.9")
    assert m["seen_count"] == 2 and m["verdict"] == "confirmed"
    assert m["last_score"] == 92


def test_une_alerte_externe_connue_est_retrouvee(s):
    s.create_alert(_alerte(external_id="abc"))
    assert s.find_by_external("api", "abc")["title"] == "Titre"
    assert s.find_by_external("api", "inconnu") is None
    with pytest.raises(sqlite3.IntegrityError):
        s.create_alert(_alerte(external_id="abc"))


def test_alertes_partageant_un_indicateur(s):
    a = s.create_alert(_alerte("A"))
    b = s.create_alert(_alerte("B"))
    s.link_iocs(a, ["45.9.148.9"])
    s.link_iocs(b, ["45.9.148.9", "evil.example.net"])
    autres = s.alerts_sharing_ioc("45.9.148.9", exclude=a)
    assert [d["id"] for d in autres] == [b]


def test_la_file_est_triee_par_priorite(s):
    for titre, p in (("bas", 10), ("haut", 90), ("milieu", 50)):
        s.create_alert(_alerte(titre, priority=p, status="triaged"))
    assert [a["title"] for a in s.list_alerts()] == ["haut", "milieu", "bas"]
    assert [a["title"] for a in s.list_alerts(min_priority=40)] == ["haut", "milieu"]


def test_la_purge_garde_ce_qui_est_ouvert_ou_juge(s):
    vieux = time.time() - 200 * 86400
    ferme = s.create_alert(_alerte("ferme", status="closed"))
    ouvert = s.create_alert(_alerte("ouvert", status="triaged"))
    for ident in (ferme, ouvert):
        s._exec("UPDATE alerts SET received_at=? WHERE id=?", (vieux, ident))
    s.remember_ioc("45.9.148.1", "ip", "TLP:GREEN")
    s.set_verdict("45.9.148.2", "ip", "TLP:GREEN", "confirmed", "x")
    s._exec("UPDATE iocs SET last_seen=?", (vieux,))
    s.purge()
    assert s.get_alert(ferme) is None
    assert s.get_alert(ouvert) is not None
    assert s.get_ioc("45.9.148.1") is None
    assert s.get_ioc("45.9.148.2") is not None      # un verdict est de la connaissance


def test_l_audit_ne_contient_que_des_identifiants(s):
    s.audit("alice", "alert.verdict", "abc123", "false_positive")
    ligne = s.audit_tail(1)[0]
    assert ligne["actor"] == "alice" and ligne["target"] == "abc123"


def test_deux_bases_distinctes_ne_se_melangent_pas(tmp_path, monkeypatch, s):
    s.create_alert(_alerte("dans-la-premiere"))
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "autre.db"))
    assert store.get_store().list_alerts() == []
