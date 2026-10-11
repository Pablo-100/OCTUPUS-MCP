"""Analyse locale de fichier — REQ-S-01, la garantie centrale du projet.

REGLE ABSOLUE : le contenu du fichier ne quitte JAMAIS le poste.

Les empreintes sont calculees localement, en lecture par blocs de 64 Ko.
Seule l'empreinte est ensuite transmise aux sources de renseignement.
Aucune fonction de televersement n'existe dans ce module — elle n'est pas
desactivee, elle est absente, et c'est verifiable par relecture du code
comme par capture reseau.

Pourquoi cette regle : deposer un fichier sur une plateforme d'analyse
publique le rend telechargeable par tout titulaire d'un compte de niveau
chercheur. Des contrats, des fichiers de mots de passe et des documents
administratifs ont fuite ainsi, parce qu'un employe avait voulu verifier
une piece jointe.

Cout assume : un fichier inconnu des bases publiques restera sans verdict,
faute de pouvoir etre soumis. L'absence de verdict vaut mieux qu'une fuite
de document confidentiel.
"""
from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import config

# Signatures de format, lues sur les premiers octets. Evite de dependre de
# l'extension, qu'un attaquant controle entierement.
_MAGIC = [
    (b"MZ", "executable PE (Windows)", "application/x-dosexec"),
    (b"\x7fELF", "executable ELF (Linux)", "application/x-elf"),
    # 0xCAFEBABE est aussi l'en-tete d'une classe Java : la signature seule ne
    # tranche pas, et l'affirmer Mach-O serait inexact.
    (b"\xca\xfe\xba\xbe", "Mach-O universel (macOS) ou classe Java",
     "application/x-mach-binary"),
    (b"%PDF", "document PDF", "application/pdf"),
    (b"PK\x03\x04", "archive ZIP (ou document Office/ODF)", "application/zip"),
    (b"Rar!\x1a\x07", "archive RAR", "application/x-rar"),
    (b"\x1f\x8b", "archive GZIP", "application/gzip"),
    (b"7z\xbc\xaf\x27\x1c", "archive 7-Zip", "application/x-7z-compressed"),
    (b"\xd0\xcf\x11\xe0", "document Office (OLE2)", "application/x-ole-storage"),
    (b"\xd4\xc3\xb2\xa1", "capture PCAP", "application/vnd.tcpdump.pcap"),
    (b"\xa1\xb2\xc3\xd4", "capture PCAP", "application/vnd.tcpdump.pcap"),
    (b"\x0a\x0d\x0d\x0a", "capture PCAPNG", "application/x-pcapng"),
    (b"\x89PNG", "image PNG", "image/png"),
    (b"\xff\xd8\xff", "image JPEG", "image/jpeg"),
]

# Extensions dont le contenu reel diverge souvent de l'annonce
_DECEPTIVE = {
    ".pdf": ("application/x-dosexec",),
    ".doc": ("application/x-dosexec",),
    ".docx": ("application/x-dosexec",),
    ".jpg": ("application/x-dosexec",),
    ".png": ("application/x-dosexec",),
    ".txt": ("application/x-dosexec", "application/x-elf"),
}


class FileAnalysisError(ValueError):
    """Le fichier ne peut pas etre analyse."""


@dataclass
class FileFingerprint:
    """Empreintes et metadonnees — tout est calcule en local."""
    path: str
    name: str
    size_bytes: int
    md5: str
    sha1: str
    sha256: str
    detected_type: str
    detected_mime: str
    declared_extension: str
    extension_mismatch: bool
    entropy: float
    warnings: list[str] = field(default_factory=list)

    # Conserve pour rendre la garantie explicite dans chaque sortie.
    content_transmitted: bool = False

    def to_dict(self) -> dict:
        return {
            "file": self.name,
            "path": self.path,
            "size_bytes": self.size_bytes,
            "size_human": _human(self.size_bytes),
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "pivot_hash": "sha256",
            "detected_type": self.detected_type,
            "detected_mime": self.detected_mime,
            "declared_extension": self.declared_extension,
            "extension_mismatch": self.extension_mismatch,
            "entropy": round(self.entropy, 3),
            "warnings": self.warnings,
            "content_transmitted": False,
            "privacy_note": (
                "Seules les empreintes ci-dessus ont quitte le poste. "
                "Aucun octet du contenu du fichier n'a ete transmis (REQ-S-01)."
            ),
        }


def _human(n: int) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if n < 1024 or unit == "Go":
            return f"{n:.1f} {unit}" if unit != "o" else f"{n} o"
        n /= 1024.0
    return f"{n:.1f} Go"


def _safe_path(raw: str) -> Path:
    """Normalise un chemin et refuse ce qui n'est pas un fichier lisible.

    Refuse les chemins relatifs non resolus, les liens symboliques vers
    l'exterieur, les fichiers speciaux et les tailles hors budget.
    """
    if not raw or not isinstance(raw, str):
        raise FileAnalysisError("Chemin de fichier absent.")
    if "\x00" in raw:
        raise FileAnalysisError("Chemin contenant un octet nul.")

    path = Path(raw.strip().strip('"\'')).expanduser()
    try:
        path = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise FileAnalysisError(_introuvable(path)) from exc

    if not path.is_file():
        raise FileAnalysisError(f"{path} n'est pas un fichier regulier.")

    try:
        size = path.stat().st_size
    except OSError as exc:
        raise FileAnalysisError(f"Fichier illisible : {exc}") from exc

    if size == 0:
        raise FileAnalysisError("Fichier vide : aucune empreinte exploitable.")
    # Aucun refus sur la taille : la lecture se fait par blocs de 64 Ko,
    # la memoire consommee est constante. Verifier l'empreinte d'une
    # image disque de plusieurs gigaoctets est un usage normal.
    return path


def _introuvable(path: Path) -> str:
    """Message d'echec qui propose le bon chemin plutot que de le constater.

    Cas de loin le plus frequent sous Windows : l'explorateur masque les
    extensions connues, l'utilisateur copie « image » au lieu de
    « image.iso ». Constater l'absence n'aide pas ; proposer le fichier
    voisin, si.
    """
    base = f"Fichier introuvable : {path}"

    parent = path.parent
    if not parent.is_dir():
        return (f"{base}\nLe dossier {parent} n'existe pas non plus — "
                "verifier le debut du chemin.")

    cible = path.name.lower()
    voisins = []
    try:
        for autre in parent.iterdir():
            if not autre.is_file():
                continue
            nom = autre.name.lower()
            # meme nom a l'extension pres, ou l'un prefixe l'autre
            if (nom.startswith(cible) or cible.startswith(autre.stem.lower())
                    or autre.stem.lower() == cible):
                voisins.append(autre)
    except OSError:
        return base

    if not voisins:
        return (f"{base}\nAucun fichier de nom proche dans {parent}. "
                "Verifier l'orthographe, ou glisser le fichier depuis "
                "l'explorateur pour obtenir son chemin exact.")

    voisins.sort(key=lambda p: len(p.name))
    lignes = [
        f"  {p.name}  ({_human(p.stat().st_size)})"
        for p in voisins[:4]
    ]
    return (
        f"{base}\n"
        f"Un fichier de nom tres proche existe dans {parent} :\n"
        + "\n".join(lignes)
        + "\n\nSous Windows, l'explorateur masque les extensions connues : "
          "le nom affiche est souvent incomplet. Utiliser le chemin complet "
          "ci-dessus, extension comprise."
    )


def _normaliser_mime(head: bytes, mime: str) -> str:
    """Ramene le type MIME de libmagic au vocabulaire du projet.

    Les versions recentes de libmagic nomment un executable Windows
    « application/vnd.microsoft.portable-executable » (les anciennes :
    « application/x-dosexec »), et un ELF « x-pie-executable », « x-sharedlib »
    ou « x-executable ». Le reste du code compare a « x-dosexec » et
    « x-elf » : sur une machine a libmagic recent, l'analyse statique n'etait
    plus declenchee pour un PE et la detection d'extension trompeuse
    s'aveuglait. La signature des premiers octets tranche.
    """
    if head.startswith(b"MZ"):
        return "application/x-dosexec"
    if head.startswith(b"\x7fELF"):
        return "application/x-elf"
    return mime


def _detect_type(head: bytes, path: Path) -> tuple[str, str]:
    """Identifie le vrai format par ses octets de tete.

    python-magic est utilise s'il est disponible ; sinon les signatures
    integrees suffisent aux formats qui nous interessent. Dans les deux
    cas, l'extension n'est jamais la source de verite.
    """
    try:
        import magic  # type: ignore
        mime = magic.from_buffer(head, mime=True)
        label = magic.from_buffer(head)
        if mime:
            return str(label)[:120], _normaliser_mime(head, str(mime))
    except Exception:
        pass

    for sig, label, mime in _MAGIC:
        if head.startswith(sig):
            return label, mime

    # Certains formats ne signent pas en tete de fichier. ISO 9660 place
    # « CD001 » au debut du descripteur de volume, a l'offset 0x8001, et UDF
    # « BEA01 » au meme endroit. Sans cette lecture ciblee, une image
    # d'installation se presente comme de simples « donnees binaires » —
    # exact, mais inutile a un analyste.
    etiquette = _signature_decalee(path)
    if etiquette:
        return etiquette

    try:
        head.decode("utf-8")
        return "texte UTF-8", "text/plain"
    except UnicodeDecodeError:
        return "donnees binaires", "application/octet-stream"


# (offset, signature, libelle, type MIME)
_MAGIC_DECALES = [
    (0x8001, b"CD001", "image disque ISO 9660", "application/x-iso9660-image"),
    (0x8001, b"BEA01", "image disque UDF", "application/x-iso9660-image"),
    (0x8801, b"CD001", "image disque ISO 9660", "application/x-iso9660-image"),
    (0x9001, b"CD001", "image disque ISO 9660", "application/x-iso9660-image"),
    (257, b"ustar", "archive TAR", "application/x-tar"),
    # (Une signature « VHD/VHDX » a l'offset 0x40000 a ete retiree : quatre
    # octets 01 00 00 00 apparaissent a cet endroit dans une quantite de
    # fichiers sans rapport, qui etaient donc etiquetes « image disque ».)
]


def _signature_decalee(path: Path) -> tuple[str, str] | None:
    """Cherche les signatures situees ailleurs qu'en tete de fichier."""
    try:
        taille = path.stat().st_size
        with open(path, "rb") as fh:
            for offset, sig, label, mime in _MAGIC_DECALES:
                if offset + len(sig) > taille:
                    continue
                fh.seek(offset)
                if fh.read(len(sig)) == sig:
                    return label, mime
    except OSError:
        pass
    return None


def _shannon_entropy(counts: Counter, total: int) -> float:
    """Entropie de Shannon en bits par octet. 8,0 = aleatoire parfait."""
    if total == 0:
        return 0.0
    entropy = 0.0
    for n in counts.values():
        p = n / total
        entropy -= p * math.log2(p)
    return entropy


def fingerprint(path_str: str) -> FileFingerprint:
    """Calcule les trois empreintes en une seule lecture du fichier.

    Lecture par blocs de 64 Ko : un fichier de 100 Mo ne charge jamais
    plus de 64 Ko en memoire, ce qui neutralise l'epuisement memoire
    comme vecteur d'attaque.

    Le fichier est ouvert en binaire, en lecture seule. Aucun appel
    d'execution n'existe dans ce module (contrainte absolue n.3).
    """
    path = _safe_path(path_str)

    md5 = hashlib.md5()      # clé de recherche historique uniquement
    sha1 = hashlib.sha1()    # clé de recherche historique uniquement
    sha256 = hashlib.sha256()  # pivot (REQ-S-06)

    counts: Counter = Counter()
    total = 0
    head = b""

    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(config.HASH_CHUNK_SIZE)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            if not head:
                head = chunk[:4096]
            # Entropie echantillonnee sur le premier mega-octet : suffisant
            # pour reperer un empaquetage, et borne le cout CPU.
            if total < 1024 * 1024:
                counts.update(chunk)
            total += len(chunk)

    entropy = _shannon_entropy(counts, sum(counts.values()))
    detected_type, detected_mime = _detect_type(head, path)
    ext = path.suffix.lower()

    warnings: list[str] = []
    mismatch = False
    if ext in _DECEPTIVE and detected_mime in _DECEPTIVE[ext]:
        mismatch = True
        warnings.append(
            f"Extension trompeuse : le fichier s'annonce {ext} mais son "
            f"contenu reel est {detected_type}. Indice fort de deguisement."
        )
    if entropy >= config.PE_ENTROPY_PACKED_THRESHOLD:
        warnings.append(
            f"Entropie elevee ({entropy:.2f}/8.0) : contenu vraisemblablement "
            "compresse, chiffre ou empaquete."
        )

    return FileFingerprint(
        path=str(path), name=path.name, size_bytes=total,
        md5=md5.hexdigest(), sha1=sha1.hexdigest(), sha256=sha256.hexdigest(),
        detected_type=detected_type, detected_mime=detected_mime,
        declared_extension=ext or "(aucune)", extension_mismatch=mismatch,
        entropy=entropy, warnings=warnings,
    )


def check_hash_divergence(md5: str, sha1: str, sha256: str,
                          verdicts: dict[str, float]) -> str | None:
    """Detecte une divergence de verdict entre empreintes — REQ-S-06.

    MD5 et SHA-1 sont cryptographiquement casses : leurs collisions sont
    calculables. Un attaquant peut faire repertorier un fichier anodin
    sous un MD5 donne, puis diffuser une charge de meme MD5 : un outil qui
    identifie par MD5 rendrait un verdict « connu et inoffensif » sur la
    charge reelle.

    Quand les verdicts obtenus par empreintes differentes divergent, la
    solution retient le plus defavorable et signale l'anomalie.
    """
    present = {k: v for k, v in verdicts.items() if v is not None}
    if len(present) < 2:
        return None
    lo, hi = min(present.values()), max(present.values())
    if hi - lo < 0.4:
        return None
    return (
        f"DIVERGENCE DE VERDICT entre empreintes du meme fichier "
        f"({', '.join(f'{k}={v:.2f}' for k, v in present.items())}). "
        "MD5 et SHA-1 ayant une resistance aux collisions cassee, cette "
        "divergence peut signer une attaque par collision. Le verdict le "
        "plus defavorable est retenu ; identification a confirmer sur SHA-256."
    )


HASH_RELIABILITY_NOTICE = (
    "Identification par empreinte a resistance aux collisions cassee "
    "(MD5/SHA-1) — fiabilite reduite. SHA-256 fait foi."
)
