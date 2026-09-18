"""Analyse locale de fichier — REQ-S-01, la garantie centrale du projet.

Le contenu du fichier ne quitte JAMAIS le poste. Ces tests le verifient a
trois niveaux : les empreintes sont justes, la sortie ne contient aucun
octet du fichier, et le module ne comporte aucune fonction capable
d'envoyer quoi que ce soit.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tools import file_analyzer


@pytest.fixture
def fichier_temporaire(tmp_path: Path) -> Path:
    chemin = tmp_path / "echantillon.bin"
    chemin.write_bytes(b"contenu confidentiel de test" * 100)
    return chemin


def test_empreintes_correctes(fichier_temporaire):
    contenu = fichier_temporaire.read_bytes()
    fp = file_analyzer.fingerprint(str(fichier_temporaire))
    assert fp.md5 == hashlib.md5(contenu).hexdigest()
    assert fp.sha1 == hashlib.sha1(contenu).hexdigest()
    assert fp.sha256 == hashlib.sha256(contenu).hexdigest()


def test_aucun_contenu_dans_la_sortie(fichier_temporaire):
    """REQ-S-01 : la sortie ne doit contenir aucun octet du fichier."""
    fp = file_analyzer.fingerprint(str(fichier_temporaire))
    serialise = str(fp.to_dict())
    assert "contenu confidentiel" not in serialise
    assert fp.content_transmitted is False
    assert fp.to_dict()["content_transmitted"] is False


def test_module_sans_fonction_de_televersement():
    """Il ne s'agit pas d'une option desactivee : la fonction n'existe pas."""
    source = Path(file_analyzer.__file__).read_text(encoding="utf-8")
    for interdit in ("upload", "files=", "post(", "put("):
        assert interdit not in source.lower(), (
            f"{interdit!r} present dans file_analyzer : "
            "un envoi de contenu serait possible."
        )


def test_fichier_vide_refuse(tmp_path):
    vide = tmp_path / "vide.bin"
    vide.write_bytes(b"")
    with pytest.raises(file_analyzer.FileAnalysisError, match="vide"):
        file_analyzer.fingerprint(str(vide))


def test_traversee_de_repertoire_refusee():
    with pytest.raises(file_analyzer.FileAnalysisError):
        file_analyzer.fingerprint("../../etc/passwd")


def test_octet_nul_dans_le_chemin_refuse():
    with pytest.raises(file_analyzer.FileAnalysisError, match="nul"):
        file_analyzer.fingerprint("fichier\x00.txt")


def test_extension_trompeuse_signalee(tmp_path):
    """Un PE deguise en PDF doit etre signale."""
    piege = tmp_path / "facture.pdf"
    piege.write_bytes(b"MZ\x90\x00" + b"\x00" * 2000)
    fp = file_analyzer.fingerprint(str(piege))
    assert fp.extension_mismatch is True
    assert any("trompeuse" in w.lower() for w in fp.warnings)


def test_divergence_de_verdict_entre_empreintes():
    """REQ-S-06 : une divergence peut signer une attaque par collision."""
    message = file_analyzer.check_hash_divergence(
        "a" * 32, "b" * 40, "c" * 64,
        {"md5": 0.0, "sha256": 0.95},
    )
    assert message and "DIVERGENCE" in message
    assert "collision" in message.lower()

    assert file_analyzer.check_hash_divergence(
        "a" * 32, "b" * 40, "c" * 64, {"md5": 0.9, "sha256": 0.95}
    ) is None


