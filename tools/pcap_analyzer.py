"""Extraction d'IOC depuis une capture reseau — outil MCP n.6.

La capture est lue LOCALEMENT. Seuls les indicateurs extraits — adresses,
domaines, URLs — sont ensuite soumis aux sources de renseignement. Le
fichier de capture lui-meme ne quitte jamais le poste (REQ-S-01), ce qui
importe particulierement ici : une capture contient des donnees de
session, parfois des identifiants en clair.

scapy est utilise en priorite (pur Python, pas de dependance externe) ;
pyshark sert de repli lorsque tshark est installe et que le format resiste.
"""
from __future__ import annotations

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import config
from core import validators
from tools.file_analyzer import FileAnalysisError, _human, _safe_path

log = logging.getLogger("threat_intel.pcap")

# Ports dont l'apparition merite d'etre signalee dans un trafic sortant
_NOTABLE_PORTS = {
    23: "Telnet en clair", 445: "SMB sortant", 3389: "RDP sortant",
    4444: "port Metasploit courant", 1337: "port de porte derobee courant",
    6667: "IRC — canal de commande historique", 6697: "IRC/TLS",
    8080: "proxy HTTP alternatif", 8443: "HTTPS alternatif",
    9001: "Tor (ORPort)", 9050: "Tor (SOCKS)", 9051: "Tor (control)",
    50050: "Cobalt Strike (port par defaut)",
    1080: "proxy SOCKS", 31337: "port de porte derobee historique",
}
_COMMON_PORTS = {80, 443, 53, 123, 22, 25, 587, 993, 995, 110, 143, 21}


@dataclass
class PcapExtraction:
    """Ce qu'une capture a livre, avant toute interrogation de source."""
    path: str
    size_bytes: int
    packet_count: int = 0
    duration_s: float = 0.0
    destination_ips: list[str] = field(default_factory=list)
    dns_queries: list[str] = field(default_factory=list)
    http_hosts: list[str] = field(default_factory=list)
    http_urls: list[str] = field(default_factory=list)
    tls_sni: list[str] = field(default_factory=list)
    notable_ports: list[dict] = field(default_factory=list)
    top_talkers: list[dict] = field(default_factory=list)
    parser: str = "scapy"
    warnings: list[str] = field(default_factory=list)

    def all_iocs(self) -> dict[str, list[str]]:
        domains = sorted(set(self.dns_queries) | set(self.http_hosts) | set(self.tls_sni))
        return {
            "ips": self.destination_ips,
            "domains": domains,
            "urls": self.http_urls,
        }

    def to_dict(self) -> dict:
        return {
            "file": Path(self.path).name,
            "size": _human(self.size_bytes),
            "parser": self.parser,
            "packets": self.packet_count,
            "capture_duration_s": round(self.duration_s, 1),
            "destination_ips": self.destination_ips,
            "dns_queries": self.dns_queries,
            "http_hosts": self.http_hosts,
            "http_urls": self.http_urls[:50],
            "tls_sni": self.tls_sni,
            "notable_ports": self.notable_ports,
            "top_talkers": self.top_talkers,
            "warnings": self.warnings,
            "content_transmitted": False,
            "privacy_note": (
                "La capture a ete lue localement. Seuls les indicateurs extraits "
                "sont soumis aux sources ; le fichier ne quitte pas le poste."
            ),
        }


def _check_pcap(path_str: str) -> Path:
    path = _safe_path(path_str)
    # Aucun refus sur la taille : PcapReader est un lecteur incremental,
    # la memoire est bornee par max_packets et non par le fichier. Une
    # capture de plusieurs gigaoctets se lit donc normalement ; seul le
    # nombre de paquets examines est borne, et le rapport le dit.
    with open(path, "rb") as fh:
        magic = fh.read(4)
    known = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
             b"\x0a\x0d\x0d\x0a", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    if magic not in known:
        raise FileAnalysisError(
            "Ce fichier n'est pas une capture PCAP ou PCAPNG "
            f"(signature {magic.hex()})."
        )
    return path


def extract(path_str: str, *, max_packets: int = 200_000) -> PcapExtraction:
    """Lit une capture et en extrait les indicateurs exploitables."""
    path = _check_pcap(path_str)
    result = PcapExtraction(path=str(path), size_bytes=path.stat().st_size)

    try:
        _extract_scapy(path, result, max_packets)
    except ImportError:
        result.warnings.append("scapy indisponible — tentative avec pyshark.")
        try:
            _extract_pyshark(path, result, max_packets)
        except ImportError as exc:
            raise FileAnalysisError(
                "Ni scapy ni pyshark ne sont installes. "
                "Installer avec : pip install scapy"
            ) from exc
    return result


def _extract_scapy(path: Path, out: PcapExtraction, max_packets: int) -> None:
    from scapy.all import DNS, DNSQR, IP, IPv6, PcapReader, Raw, TCP, UDP  # type: ignore

    out.parser = "scapy"
    dest_ips: Counter = Counter()
    domains: set[str] = set()
    http_hosts: set[str] = set()
    http_urls: set[str] = set()
    sni: set[str] = set()
    ports: Counter = Counter()
    pairs: Counter = Counter()
    first_ts = last_ts = None
    count = 0

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            count += 1
            if count > max_packets:
                out.warnings.append(
                    f"Capture tronquee a {max_packets} paquets pour borner le cout."
                )
                break

            ts = float(getattr(pkt, "time", 0) or 0)
            if ts:
                first_ts = ts if first_ts is None else min(first_ts, ts)
                last_ts = ts if last_ts is None else max(last_ts, ts)

            dst = None
            if IP in pkt:
                dst = pkt[IP].dst
                pairs[(pkt[IP].src, dst)] += 1
            elif IPv6 in pkt:
                dst = pkt[IPv6].dst
                pairs[(pkt[IPv6].src, dst)] += 1
            if dst:
                try:
                    validators.assert_public_ip(dst)
                    dest_ips[dst] += 1
                except validators.ValidationError:
                    pass  # trafic interne : pas un indicateur

            if UDP in pkt or TCP in pkt:
                layer = pkt[UDP] if UDP in pkt else pkt[TCP]
                dport = int(getattr(layer, "dport", 0) or 0)
                if dport and dport not in _COMMON_PORTS:
                    ports[dport] += 1

            if DNS in pkt and pkt[DNS].qd is not None:
                try:
                    qname = pkt[DNSQR].qname
                    name = (qname.decode() if isinstance(qname, bytes) else str(qname))
                    name = name.rstrip(".").lower()
                    if name and "." in name:
                        domains.add(name)
                except Exception:
                    pass

            if Raw in pkt:
                payload = bytes(pkt[Raw].load)[:2048]
                _scan_payload(payload, http_hosts, http_urls, sni)

    out.packet_count = count
    out.duration_s = (last_ts - first_ts) if (first_ts and last_ts) else 0.0
    _finalize(out, dest_ips, domains, http_hosts, http_urls, sni, ports, pairs)


def _scan_payload(payload: bytes, hosts: set, urls: set, sni: set) -> None:
    """Repere les en-tetes HTTP en clair et les noms TLS dans une charge."""
    try:
        text = payload.decode("utf-8", errors="ignore")
    except Exception:
        return

    lowered = text.lower()
    if "host:" in lowered:
        for line in text.split("\r\n"):
            if line.lower().startswith("host:"):
                host = line.split(":", 1)[1].strip().split(":")[0].lower()
                if host and "." in host:
                    hosts.add(host)
                    first = text.split("\r\n")[0]
                    parts = first.split(" ")
                    if len(parts) >= 2 and parts[0] in (
                        "GET", "POST", "PUT", "HEAD", "DELETE", "PATCH"
                    ):
                        urls.add(f"http://{host}{parts[1]}"[:2000])


def _extract_pyshark(path: Path, out: PcapExtraction, max_packets: int) -> None:
    import pyshark  # type: ignore

    out.parser = "pyshark"
    dest_ips: Counter = Counter()
    domains: set[str] = set()
    http_hosts: set[str] = set()
    http_urls: set[str] = set()
    sni: set[str] = set()
    ports: Counter = Counter()
    pairs: Counter = Counter()
    count = 0

    capture = pyshark.FileCapture(str(path), keep_packets=False)
    try:
        for pkt in capture:
            count += 1
            if count > max_packets:
                break
            try:
                if hasattr(pkt, "ip"):
                    dst = pkt.ip.dst
                    pairs[(pkt.ip.src, dst)] += 1
                    try:
                        validators.assert_public_ip(dst)
                        dest_ips[dst] += 1
                    except validators.ValidationError:
                        pass
                if hasattr(pkt, "dns") and hasattr(pkt.dns, "qry_name"):
                    domains.add(str(pkt.dns.qry_name).rstrip(".").lower())
                if hasattr(pkt, "http"):
                    host = getattr(pkt.http, "host", None)
                    if host:
                        http_hosts.add(str(host).lower())
                        uri = getattr(pkt.http, "request_uri", "")
                        if uri:
                            http_urls.add(f"http://{host}{uri}"[:2000])
                if hasattr(pkt, "tls"):
                    name = getattr(pkt.tls, "handshake_extensions_server_name", None)
                    if name:
                        sni.add(str(name).lower())
                for layer in ("tcp", "udp"):
                    if hasattr(pkt, layer):
                        dport = int(getattr(getattr(pkt, layer), "dstport", 0) or 0)
                        if dport and dport not in _COMMON_PORTS:
                            ports[dport] += 1
            except Exception:
                continue
    finally:
        try:
            capture.close()
        except Exception:
            pass

    out.packet_count = count
    _finalize(out, dest_ips, domains, http_hosts, http_urls, sni, ports, pairs)


def _finalize(out: PcapExtraction, dest_ips: Counter, domains: set,
              hosts: set, urls: set, sni: set, ports: Counter,
              pairs: Counter) -> None:
    out.destination_ips = [ip for ip, _ in dest_ips.most_common(200)]
    out.dns_queries = sorted(d for d in domains if _valid_domain(d))[:200]
    out.http_hosts = sorted(h for h in hosts if _valid_domain(h))[:100]
    out.http_urls = sorted(urls)[:200]
    out.tls_sni = sorted(s for s in sni if _valid_domain(s))[:100]
    out.notable_ports = [
        {"port": p, "packets": n,
         "note": _NOTABLE_PORTS.get(p, "port inhabituel")}
        for p, n in ports.most_common(20)
        if p in _NOTABLE_PORTS or n >= 5
    ]
    out.top_talkers = [
        {"src": s, "dst": d, "packets": n} for (s, d), n in pairs.most_common(10)
    ]


def _valid_domain(name: str) -> bool:
    try:
        validators.validate_domain(name)
        return True
    except validators.ValidationError:
        return False
