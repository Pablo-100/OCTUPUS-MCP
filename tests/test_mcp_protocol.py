"""Conformite au protocole MCP — le serveur est-il reellement utilisable ?

Tous les autres tests appellent server.dispatch() directement. Ce module
fait autre chose : il LANCE server.py comme un vrai sous-processus et lui
parle en JSON-RPC sur l'entree/sortie standard, exactement comme le fait
Claude Desktop.

C'est la seule verification qui prouve que le serveur demarre, annonce ses
outils et repond. Sans elle, une erreur d'usage du SDK ne se revelerait
qu'au branchement, c'est-a-dire au pire moment.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent

# Ces tests lancent server.py en sous-processus, qui interroge reellement
# les sources : ils SORTENT sur le reseau, contrairement aux 212 autres.
# Marques pour pouvoir executer la suite en mode strictement hors ligne :
#     pytest -m "not network"
pytestmark = [pytest.mark.asyncio, pytest.mark.network]


async def _session():
    """Ouvre une session MCP sur un server.py fraichement lance."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = dict(os.environ)
    env["NARRATOR_ENABLED"] = "false"   # pas d'appel tiers pendant les tests
    env["PYTHONIOENCODING"] = "utf-8"

    params = StdioServerParameters(
        command=sys.executable,
        args=[str(RACINE / "server.py")],
        env=env,
        cwd=str(RACINE),
    )
    return stdio_client(params), ClientSession


async def test_le_serveur_demarre_et_repond():
    """Poignee de main complete : initialize puis reponse."""
    from mcp import ClientSession
    from mcp.client.stdio import stdio_client

    transport, Session = await _session()
    async with transport as (read, write):
        async with Session(read, write) as session:
            resultat = await session.initialize()
            # mcp 2.x expose server_info en snake_case
            assert resultat.server_info.name == "threat-intel"
            assert resultat.server_info.version == "1.0.0"


async def test_les_neuf_outils_sont_annonces():
    from mcp.client.stdio import stdio_client

    transport, Session = await _session()
    async with transport as (read, write):
        async with Session(read, write) as session:
            await session.initialize()
            outils = await session.list_tools()

    noms = sorted(t.name for t in outils.tools)
    assert len(noms) == 9, f"9 outils attendus, {len(noms)} annonces : {noms}"
    assert noms == sorted([
        "threat_intel_analyze_file",
        "threat_intel_analyze_pcap",
        "threat_intel_bulk_analyze",
        "threat_intel_check_domain",
        "threat_intel_check_hash",
        "threat_intel_check_ip",
        "threat_intel_check_url",
        "threat_intel_generate_report",
        "threat_intel_static_analysis",
    ])


async def test_chaque_outil_expose_un_schema_valide():
    """Un schema mal forme empeche le client d'appeler l'outil."""
    from mcp.client.stdio import stdio_client

    transport, Session = await _session()
    async with transport as (read, write):
        async with Session(read, write) as session:
            await session.initialize()
            outils = (await session.list_tools()).tools

    for outil in outils:
        assert outil.description, f"{outil.name} sans description"
        schema = outil.input_schema          # snake_case en mcp 2.x
        assert schema.get("type") == "object", f"{outil.name} : schema non objet"
        assert "properties" in schema, f"{outil.name} : sans properties"
        for champ, spec in schema["properties"].items():
            assert "description" in spec, (
                f"{outil.name}.{champ} : sans description — le client ne saura "
                "pas quoi y mettre"
            )
        for requis in schema.get("required", []):
            assert requis in schema["properties"], (
                f"{outil.name} : champ requis {requis!r} absent des properties"
            )


async def test_le_champ_tlp_est_contraint():
    """Le client doit voir les quatre niveaux, pas une chaine libre."""
    from mcp.client.stdio import stdio_client

    transport, Session = await _session()
    async with transport as (read, write):
        async with Session(read, write) as session:
            await session.initialize()
            outils = (await session.list_tools()).tools

    for outil in outils:
        tlp = outil.input_schema["properties"].get("tlp")
        if tlp is None:
            continue                          # generate_report n'en a pas
        assert tlp.get("enum") == ["CLEAR", "GREEN", "AMBER", "RED"], (
            f"{outil.name} : niveaux TLP non contraints"
        )
        assert tlp.get("default") == "CLEAR"


async def test_appel_reel_dun_outil():
    """Bout en bout : appel d'outil via le protocole, reponse exploitable."""
    from mcp.client.stdio import stdio_client

    transport, Session = await _session()
    async with transport as (read, write):
        async with Session(read, write) as session:
            await session.initialize()
            reponse = await session.call_tool(
                "threat_intel_check_ip",
                {"ip": "8.8.8.8", "verbose": False},
            )

    assert reponse.content, "reponse vide"
    charge = json.loads(reponse.content[0].text)
    assert "verdict" in charge, f"cle 'verdict' absente : {list(charge)}"
    assert charge["verdict"]["ioc"] == "8.8.8.8"
    assert charge["verdict"]["score"] < 20      # known-good


async def test_erreur_rendue_proprement():
    """Une entree invalide doit produire une reponse, jamais un plantage."""
    from mcp.client.stdio import stdio_client

    transport, Session = await _session()
    async with transport as (read, write):
        async with Session(read, write) as session:
            await session.initialize()
            reponse = await session.call_tool(
                "threat_intel_check_ip", {"ip": "pas-une-adresse"}
            )

    charge = json.loads(reponse.content[0].text)
    assert "error" in charge
    assert "detail" in charge


async def test_ssrf_refuse_via_le_protocole():
    """La garde SSRF tient aussi quand l'appel vient du client MCP."""
    from mcp.client.stdio import stdio_client

    transport, Session = await _session()
    async with transport as (read, write):
        async with Session(read, write) as session:
            await session.initialize()
            reponse = await session.call_tool(
                "threat_intel_check_url",
                {"url": "http://169.254.169.254/latest/meta-data/"},
            )

    charge = json.loads(reponse.content[0].text)
    assert charge.get("requirement") == "REQ-S-05"
    assert "SSRF" in charge["error"]


async def test_outil_inconnu_ne_fait_pas_tomber_le_serveur():
    from mcp.client.stdio import stdio_client

    transport, Session = await _session()
    async with transport as (read, write):
        async with Session(read, write) as session:
            await session.initialize()
            reponse = await session.call_tool("threat_intel_inexistant", {})
            # mcp 2.x rend une reponse marquee en erreur, pas une exception
            assert reponse.is_error is True
            assert "unknown tool" in reponse.content[0].text.lower()

            # Le serveur doit toujours repondre apres coup
            suite = await session.call_tool(
                "threat_intel_check_ip", {"ip": "1.1.1.1", "verbose": False})
            assert suite.content
