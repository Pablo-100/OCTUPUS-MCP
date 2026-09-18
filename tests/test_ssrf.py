"""Garde SSRF et validation d'entree — REQ-S-05.

Ces tests s'executent hors ligne et ne consomment aucun quota.
"""
from __future__ import annotations

import pytest

from core import validators
from core.validators import SSRFBlocked, ValidationError


# ---------------------------------------------------------------------
# Entrees malformees — doivent etre refusees proprement, sans exception
# non geree (jeu de tests obligatoire du cahier des charges)
# ---------------------------------------------------------------------
@pytest.mark.parametrize("value", [
    "",
    "   ",
    None,
    12345,
    "A" * 10_000,
    "ligne1\nligne2",          # injection de saut de ligne
    "valeur\x00nulle",
])
def test_entrees_structurellement_invalides(value):
    """Refusees des la normalisation : forme inacceptable."""
    with pytest.raises(ValidationError):
        validators.normalize(value)


@pytest.mark.parametrize("value", [
    "../../etc/passwd",
    "..\\..\\windows\\system32\\config\\sam",
    "pas un ioc du tout",
    "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "'; DROP TABLE cache_entries; --",
])
def test_entrees_semantiquement_invalides(value):
    """Structurellement acceptables, mais ne designent aucun IOC connu.

    Le refus intervient a la construction de l'IOC : le type ne peut pas
    etre determine, et deviner serait pire que refuser.
    """
    from tools import ioc_detector
    with pytest.raises(ValidationError):
        ioc_detector.build(value)


def test_chaine_de_dix_mille_caracteres():
    with pytest.raises(ValidationError, match="trop long"):
        validators.normalize("a" * 10_000)


# ---------------------------------------------------------------------
# SSRF : cibles internes refusees AVANT toute requete
# ---------------------------------------------------------------------
@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/admin",
    "http://127.0.0.1/",
    "https://localhost/secret",
    "http://169.254.169.254/latest/meta-data/",   # metadonnees cloud
    "http://169.254.169.254/computeMetadata/v1/",
    "http://10.0.0.1/",
    "http://192.168.1.1/",
    "http://172.16.0.5/",
    "http://[::1]/",
    "http://0.0.0.0/",
])
def test_ssrf_cibles_internes_bloquees(url):
    with pytest.raises(SSRFBlocked):
        validators.validate_url(url)


def test_ssrf_metadonnees_cloud_message_explicite():
    with pytest.raises(SSRFBlocked) as exc:
        validators.validate_url("http://169.254.169.254/latest/meta-data/")
    assert "lien-local" in str(exc.value) or "metadonnees" in str(exc.value)


@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "ftp://example.com/x",
    "gopher://example.com/",
    "javascript:alert(1)",
    "data:text/html,<script>",
])
def test_ssrf_schemas_non_autorises(url):
    with pytest.raises((SSRFBlocked, ValidationError)):
        validators.validate_url(url)


def test_ssrf_ipv4_encapsulee_dans_ipv6():
    """::ffff:127.0.0.1 doit etre refuse comme 127.0.0.1."""
    with pytest.raises(SSRFBlocked):
        validators.validate_url("http://[::ffff:127.0.0.1]/")


def test_assert_public_ip_refuse_les_plages_privees():
    for value in ("127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.1.1", "::1"):
        with pytest.raises(SSRFBlocked):
            validators.assert_public_ip(value)


def test_assert_public_ip_accepte_une_adresse_routable():
    assert validators.assert_public_ip("8.8.8.8") == "8.8.8.8"


def test_redirection_vers_adresse_interne_refusee():
    """Le contournement SSRF classique : rediriger vers l'interieur."""
    with pytest.raises(SSRFBlocked):
        validators.validate_redirect(
            "http://127.0.0.1:8080/admin", origin="https://example.com/start"
        )


def test_redirection_relative_vers_interne_refusee():
    with pytest.raises((SSRFBlocked, ValidationError)):
        validators.validate_redirect("/admin", origin="http://localhost/")
