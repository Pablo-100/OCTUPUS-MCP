"""Validation des indicateurs — formes acceptees et formes refusees.

La regle generale : refuser explicitement plutot que deviner. Une analyse
menee sur une valeur mal interpretee est pire qu'un refus, parce qu'elle
produit un verdict d'apparence normale sur le mauvais objet.
"""
from __future__ import annotations

import pytest

from config import IOCType
from core import validators
from core.validators import ValidationError


def test_validation_ip_valide():
    assert validators.validate_ip("8.8.8.8") == "8.8.8.8"
    assert validators.validate_ip(" 1.1.1.1 ") == "1.1.1.1"


def test_defang_reconnu():
    """La notation defanged est courante dans les rapports d'incident."""
    assert validators.validate_ip("8.8.8[.]8") == "8.8.8.8"
    assert validators.validate_domain("evil[.]com") == "evil.com"


def test_validation_hash_par_longueur():
    assert validators.validate_hash("d" * 32)[1] == IOCType.HASH_MD5
    assert validators.validate_hash("d" * 40)[1] == IOCType.HASH_SHA1
    assert validators.validate_hash("d" * 64)[1] == IOCType.HASH_SHA256
    with pytest.raises(ValidationError):
        validators.validate_hash("d" * 50)
    with pytest.raises(ValidationError):
        validators.validate_hash("z" * 64)      # non hexadecimal


def test_domaine_rejette_une_ip():
    with pytest.raises(ValidationError, match="adresse IP"):
        validators.validate_domain("8.8.8.8")


def test_allowlist_infrastructures_connues():
    assert validators.is_allowlisted_ip("8.8.8.8")
    assert validators.is_allowlisted_ip("1.1.1.1")
    assert not validators.is_allowlisted_ip("45.33.32.156")
    assert validators.is_allowlisted_domain("google.com")
    assert validators.is_allowlisted_domain("mail.google.com")
    assert not validators.is_allowlisted_domain("evil.com")
