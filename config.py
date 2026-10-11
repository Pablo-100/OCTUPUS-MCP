"""Configuration centrale du serveur MCP de Threat Intelligence.

Toute valeur numerique intervenant dans le score est definie ici, et nulle
part ailleurs : c'est ce qui rend le calcul auditable (REQ-S-08).
Aucun secret n'est ecrit dans ce fichier — les cles proviennent
exclusivement de l'environnement (REQ-S-02).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from dotenv import load_dotenv

# ---------------------------------------------------------------------
# Chemins
# ---------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

# Le .env est lu en premier : THREAT_INTEL_STATE_DIR peut y etre pose.
load_dotenv(BASE_DIR / ".env")

# Tout ce que le programme ECRIT (cache, quotas, rapports, journaux) vit sous
# STATE_DIR. Par defaut c'est le dossier du projet ; THREAT_INTEL_STATE_DIR
# permet de le deplacer. Les tests s'en servent pour ne jamais toucher au
# cache ni au journal reels de l'analyste, et un deploiement partage peut y
# mettre un dossier propre a chaque utilisateur.
STATE_DIR = Path(os.getenv("THREAT_INTEL_STATE_DIR") or BASE_DIR).resolve()
CACHE_DIR = STATE_DIR / "cache"
REPORTS_DIR = STATE_DIR / "reports"
LOGS_DIR = STATE_DIR / "logs"
LOGO_PATH = BASE_DIR / "image" / "octupus-mark.png"

for _d in (DATA_DIR, CACHE_DIR, REPORTS_DIR, LOGS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

CACHE_DB_PATH = CACHE_DIR / "threat_cache.db"

# Feeds locaux (niveau 1), remplis par scripts/bootstrap.py
FEED_FILES = {
    "mitre_attack": DATA_DIR / "mitre_attack.json",
    "feodo": DATA_DIR / "feodo_blocklist.csv",
    "spamhaus_drop": DATA_DIR / "spamhaus_drop.txt",
    "urlhaus": DATA_DIR / "urlhaus_recent.csv",
    "malwarebazaar": DATA_DIR / "malwarebazaar_recent.csv",
    "exploitdb": DATA_DIR / "exploitdb.csv",
    "geolite2": DATA_DIR / "GeoLite2-City.mmdb",
}


# ---------------------------------------------------------------------
# Types d'IOC
# ---------------------------------------------------------------------
class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH_MD5 = "md5"
    HASH_SHA1 = "sha1"
    HASH_SHA256 = "sha256"
    FILE = "file"
    UNKNOWN = "unknown"

    @property
    def is_hash(self) -> bool:
        return self in (IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256)


# ---------------------------------------------------------------------
# Cache — TTL differencie
# Un verdict sur un malware reste valide des mois ; une reputation
# d'adresse IP peut changer en quelques heures.
# ---------------------------------------------------------------------
CACHE_TTL_SECONDS = {
    IOCType.IP: 6 * 3600,
    IOCType.DOMAIN: 24 * 3600,
    IOCType.URL: 24 * 3600,
    IOCType.HASH_MD5: 30 * 86400,
    IOCType.HASH_SHA1: 30 * 86400,
    IOCType.HASH_SHA256: 30 * 86400,
}
DEFAULT_CACHE_TTL = 24 * 3600
SCRAPE_CACHE_TTL = 24 * 3600      # regle de scraping n.5 : 24 h minimum

# Duree de vie d'un « inconnu de nos bases ».
#
# Un verdict POSITIF sur un malware reste vrai des semaines. Un verdict
# NEGATIF, non : un echantillon frais est presque toujours inconnu des
# moteurs pendant quelques heures, puis detecte. Memoriser ce « inconnu »
# 30 jours (le TTL d'une empreinte) faisait passer pour sain, tout un mois,
# un fichier que les bases connaissaient deja le lendemain. Le silence
# expire donc beaucoup plus vite que l'accusation.
NEGATIVE_CACHE_TTL_SECONDS = {
    IOCType.IP: 1 * 3600,
    IOCType.DOMAIN: 2 * 3600,
    IOCType.URL: 2 * 3600,
    IOCType.HASH_MD5: 6 * 3600,
    IOCType.HASH_SHA1: 6 * 3600,
    IOCType.HASH_SHA256: 6 * 3600,
}
DEFAULT_NEGATIVE_CACHE_TTL = 2 * 3600
CACHE_RETENTION_DAYS = 90         # REQ-S-07 : purge automatique


# ---------------------------------------------------------------------
# Scoring deterministe — REQ-S-08
#
#   Score_brut = 100 x (somme wi.si.fi) / (somme wi)
#   fi = 0.5 ** (delta_t_jours / demi_vie)
#
# Le denominateur ne porte que sur les sources ayant REPONDU : une source
# muette ne doit pas diluer le score des autres.
# ---------------------------------------------------------------------
SOURCE_WEIGHTS = {
    "virustotal": 25,
    "feodo": 20,
    "urlhaus": 20,
    "malwarebazaar": 20,
    "spamhaus": 20,
    "abuseipdb": 20,
    "otx": 15,
    "threatfox": 10,
    "phishtank": 10,
    "cisa_kev": 10,
    "dnsbl": 12,
    # Age d'enregistrement : un signal reel, jamais probant seul.
    # Millions de domaines legitimes crees chaque mois.
    "rdap": 10,
    # Seul signal RELATIONNEL du projet : une resolution vers une
    # adresse repertoriee est un fait dur, independant de toute liste
    # ou le domaine figurerait. Ce poids est CONDITIONNEL aux quatre
    # garde-fous documentes dans tools/apis/passivedns.py ; sans l'un
    # d'eux il retomberait a 7.
    "passivedns": 12,
    "talos": 8,
    "ipvoid": 8,
    "hybrid_analysis": 8,
    "anyrun": 8,
    "joesandbox": 8,
    "cape_sandbox": 8,
    "openphish": 10,
    "malshare": 7,
    "urlvoid": 7,
    "mxtoolbox": 7,
    "cybercrimetracker": 7,
    "malpedia": 7,
    "shodan": 5,
    "shodan_internetdb": 5,
    # --- GreyNoise : poids EXPLICITE, et non le defaut ---
    #
    # Ce 5 etait jusqu'ici subi, pas decide : GreyNoise ne figurait pas
    # dans cette table et retombait en silence sur DEFAULT_SOURCE_WEIGHT.
    # Un poids que personne n'a choisi viole REQ-S-08, qui exige que le
    # jury puisse refaire le calcul a la main — encore faut-il que chaque
    # terme ait une origine.
    #
    # Le poids est faible a dessein : GreyNoise ne sert pas a accuser
    # mais a DISCULPER. Un scanner de masse benin est une explication,
    # pas une charge. Sa vraie contribution passe par
    # GREYNOISE_BENIGN_ADJUSTMENT (-15 points), un ajustement ADDITIF
    # applique APRES agregation — voir tools/correlator.py. Ce n'est
    # volontairement pas un poids negatif, qui aurait destabilise le
    # denominateur de la moyenne ponderee.
    "greynoise": 5,
    "nvd": 5,
}
DEFAULT_SOURCE_WEIGHT = 5

# Demi-vies de fraicheur, en jours. 0 = AUCUNE decroissance.
#
# Une adresse change de main en quelques jours, un domaine en quelques
# semaines : une observation ancienne y perd sa valeur. Une EMPREINTE, non.
# Un fichier detecte par 70 moteurs il y a un an est exactement aussi
# malveillant aujourd'hui. Avec l'ancienne demi-vie de 90 jours, VirusTotal
# a 70/72 et MalwareBazaar donnaient 75 a 90 jours, 17 a six mois et 4 a un
# an : un malware connu et documente tombait au rang de « benin ». La
# decroissance temporelle ne s'applique donc qu'a ce qui peut changer de
# nature — jamais au contenu d'un fichier.
FRESHNESS_HALF_LIFE_DAYS = {
    IOCType.IP: 3,
    IOCType.DOMAIN: 7,
    IOCType.URL: 7,
    IOCType.HASH_MD5: 0,
    IOCType.HASH_SHA1: 0,
    IOCType.HASH_SHA256: 0,
}
DEFAULT_HALF_LIFE_DAYS = 7

# GreyNoise : correctif applique APRES l'agregation.
#
# Note de conception : le cahier des charges note ce correctif "-15" dans le
# tableau des poids. Un poids negatif injecte dans une moyenne ponderee rend
# le denominateur instable (il peut tendre vers zero, voire devenir negatif)
# et le score cesse d'etre borne. Le "-15" est donc applique litteralement,
# mais sous forme d'ajustement additif en points sur le score agrege : le
# bornage [0, 100] est preserve et le calcul reste auditable.
# Voir tools/correlator.py.
GREYNOISE_BENIGN_ADJUSTMENT = -15

# --- Asymetrie des sources a couverture etroite ---
#
# Une liste curee ne repertorie qu'une tranche etroite de la malveillance :
# Feodo ne connait que des serveurs de commande et controle, Spamhaus que
# des plages entierement compromises. Quand une telle source repond
# « absent de ma liste », cela ne prouve PAS la benignite — cela signifie
# seulement que l'indicateur ne releve pas de sa specialite.
#
# Leur silence ne pese donc qu'une fraction de leur poids au denominateur.
# Sans ce correctif, trois listes curees muettes suffiraient a diluer le
# verdict d'une quatrieme qui, elle, a identifie la menace.
# --- Sources dont la fraicheur est EXACTE, non supposee ---
#
# Le moteur traite une reponse non datee comme actuelle. Pour la plupart
# des sources c'est une hypothese ; pour celles-ci c'est un fait, et il
# merite d'etre declare plutot que subi :
#
#   dnsbl     une requete DNS en direct : la reponse EST l'etat courant
#             de la liste, il n'y a pas d'observation anterieure a dater.
#   malpedia  documentation d'une famille de malware. Elle ne se perime
#             pas : la description d'Emotet d'il y a six mois vaut celle
#             d'aujourd'hui.
#
# Toute autre source non datee releve de l'inconnu, traite par
# TEMPORAL_COVERAGE_FLOOR ci-dessous.
FRESHNESS_EXACT_SOURCES = {"dnsbl", "malpedia", "rdap"}

# --- Couverture temporelle : plancher du facteur de confiance ---
#
# Quand une partie du faisceau ne date pas ses observations, le verdict
# reste ce qu'il est — l'incertitude porte sur la DATE, pas sur la
# malveillance. La confondre avec une presomption de benignite serait une
# faute : un verdict de bac a sable non date resterait un comportement
# observe.
#
# Elle porte donc sur la CONFIANCE, le chiffre qui dit justement a quel
# point un verdict est solide :
#
#     facteur = PLANCHER + (1 - PLANCHER) x part_du_poids_datee
#
# Un faisceau entierement date vaut 1,0 ; entierement non date, 0,60.
# Le plancher n'est pas zero : ne pas connaitre la date d'une observation
# ne la rend pas fausse.
TEMPORAL_COVERAGE_FLOOR = 0.60

NARROW_COVERAGE_SOURCES = {
    "feodo", "spamhaus", "urlhaus", "malwarebazaar", "threatfox",
    "cybercrimetracker", "phishtank", "cisa_kev", "malpedia",
    "openphish", "malshare", "cape_sandbox", "anyrun", "joesandbox",
    # Un domaine ancien ne prouve rien : le silence de RDAP ne doit
    # pas peser plein au denominateur.
    "rdap",
    # Passive DNS ne parle que lorsqu'un domaine a resolu vers une adresse
    # REPERTORIEE. « Aucune correlation » n'est pas « domaine sain » : la
    # plupart des domaines hostiles n'ont encore resolu vers rien de liste.
    "passivedns",
}

# --- Un fournisseur, une voix ---
#
# Shodan InternetDB est derive des memes scans que l'API Shodan : compter
# les deux, c'est compter deux fois la meme observation. Quand deux noms de
# source designent le meme fournisseur, seul le verdict le plus informe
# entre dans le calcul (voir tools/correlator._deduplicate).
SOURCE_PROVIDERS = {
    "shodan_internetdb": "shodan",
    "shodan": "shodan",
}
NARROW_MISS_WEIGHT_FACTOR = 0.25

# --- Sources probantes ---
#
# A l'inverse, le verdict POSITIF de ces memes listes est probant : elles
# sont verifiees manuellement et leur taux de faux positifs est tres
# faible. Un serveur repertorie comme C2 actif ne redevient pas benin
# parce que d'autres sources l'ignorent. Un plancher est donc applique.
AUTHORITATIVE_SOURCES = {
    "feodo", "urlhaus", "malwarebazaar", "spamhaus", "cybercrimetracker",
}
AUTHORITATIVE_HIT_THRESHOLD = 0.9    # verdict source requis
AUTHORITATIVE_FRESHNESS_MIN = 0.5    # observation encore recente
AUTHORITATIVE_SCORE_FLOOR = 75       # plancher sur le score final

# Plafond applique aux infrastructures connues (anti faux positifs)
ALLOWLIST_SCORE_CAP = 10

# --- Liste blanche a DEUX niveaux ---
#
# 1. DURE : les resolveurs publics (8.8.8.8, 1.1.1.1...). Ils n'hebergent
#    pas de commande et controle ; le plafond l'emporte sur tout, y compris
#    sur une source probante.
#
# 2. SOUPLE : les plages d'infrastructure PARTAGEE (CDN, grands cloud). Elles
#    servent a eviter les faux positifs — des milliers de sites legitimes y
#    cohabitent — mais elles hebergent aussi une part enorme du phishing et
#    des C2 derriere proxy. Le plafond s'y applique, SAUF si une liste curee
#    (Feodo, URLhaus, Spamhaus...) designe formellement l'adresse : une
#    plage Cloudflare listee par Feodo n'est plus « un CDN anodin ». Avec
#    l'ancienne liste unique, 1,25 million d'adresses voyaient leur score
#    ecrase a 10 quelle que soit la preuve (10 contre 93 pour la meme
#    adresse hors de la plage).
ALLOWLIST_IPS = {
    "8.8.8.8", "8.8.4.4",
    "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
}
ALLOWLIST_NETWORKS = [
    "8.8.8.0/24", "8.8.4.0/24",
    "1.1.1.0/24", "1.0.0.0/24",
]
SHARED_INFRA_NETWORKS = [
    "104.16.0.0/13",      # Cloudflare
    "172.64.0.0/13",      # Cloudflare
    "142.250.0.0/15",     # Google
    "13.107.0.0/16",      # Microsoft
]
# Domaine exact : liste blanche dure. Sous-domaine (docs.google.com,
# sites.google.com...) : souple, car ces plateformes hebergent du contenu
# tiers dont une part est malveillante.
ALLOWLIST_DOMAINS = {
    "google.com", "www.google.com", "cloudflare.com", "microsoft.com",
    "amazon.com", "apple.com", "github.com", "wikipedia.org",
}

# Seuils de classification : (min, max, code, action recommandee)
SCORE_BANDS = [
    (0, 19, "benin", "Aucune action"),
    (20, 39, "suspect_faible", "Surveillance passive"),
    (40, 59, "suspect", "Investigation complementaire"),
    (60, 79, "probablement_malveillant", "Blocage recommande, validation analyste"),
    (80, 100, "malveillant_confirme", "Blocage immediat et recherche de compromission"),
]


# ---------------------------------------------------------------------
# Niveaux d'interrogation — contrainte absolue n.9
# Cache -> Feeds -> Scraping -> API sans cle -> API avec cle -> API a quota
# ---------------------------------------------------------------------
class SourceLevel(int, Enum):
    CACHE = 0
    LOCAL_FEED = 1
    SCRAPING = 2
    FREE_API = 3
    KEYED_API = 4
    QUOTA_API = 5


# Arret anticipe : on cesse de descendre en niveaux des que la couverture
# ponderee atteint ce seuil avec assez de sources concordantes.
EARLY_STOP_COVERAGE = 0.55
EARLY_STOP_MIN_SOURCES = 3


# ---------------------------------------------------------------------
# Quotas par source
# ---------------------------------------------------------------------
@dataclass(frozen=True)
class RateLimit:
    """Contrainte de debit d'une source."""
    per_minute: int | None = None
    per_day: int | None = None
    min_interval_s: float = 0.0


RATE_LIMITS = {
    # VirusTotal : 4 requetes par minute sur le palier gratuit. La
    # fenetre glissante ci-dessus le garantit deja a elle seule. Le
    # quart d'heure d'intervalle qui s'y ajoutait revenait a
    # s'interdire toute rafale : la DEUXIEME analyse d'affilee
    # attendait quinze secondes alors que le quota de la minute
    # etait intact, et la cible de dix secondes par indicateur
    # tombait pour cette seule raison. Une seconde de politesse
    # suffit ; au-dela, c'est la fenetre qui decide.
    "virustotal": RateLimit(per_minute=4, per_day=500, min_interval_s=1.0),
    "abuseipdb": RateLimit(per_day=1000, min_interval_s=0.2),
    "shodan": RateLimit(per_minute=60, min_interval_s=1.0),
    "otx": RateLimit(min_interval_s=0.1),
    "greynoise": RateLimit(min_interval_s=0.2),
    "nvd": RateLimit(per_minute=5, min_interval_s=6.0),
    # Scraping : regle n.3 — 2 a 3 secondes entre deux requetes
    "dnsbl": RateLimit(min_interval_s=0.3),
    "talos": RateLimit(min_interval_s=3.0),
    "ipvoid": RateLimit(min_interval_s=3.0),
    "urlvoid": RateLimit(min_interval_s=3.0),
    "mxtoolbox": RateLimit(min_interval_s=3.0),
    "cybercrimetracker": RateLimit(min_interval_s=2.5),
    "hybrid_analysis": RateLimit(min_interval_s=3.0),
    "malpedia": RateLimit(min_interval_s=2.5),
    "anyrun": RateLimit(min_interval_s=3.0),
    "joesandbox": RateLimit(min_interval_s=3.0),
    # Instances publiques offertes : on se tient loin de leurs limites.
    "cape_sandbox": RateLimit(per_minute=10, min_interval_s=3.0),
    "malshare": RateLimit(per_day=2000, min_interval_s=1.0),
    # Le flux OpenPhish n'est telecharge qu'une fois par heure.
    "openphish": RateLimit(min_interval_s=5.0),
    # Les conditions RDAP des registres prevoient un etranglement et
    # interdisent l'interrogation en masse. Une requete par indicateur,
    # espacee de trois secondes, y repond sans ambiguite.
    "rdap": RateLimit(per_minute=20, min_interval_s=3.0),
    # Quota inconnu : l'API publique de Mnemonic n'en annonce aucun
    # dans ses en-tetes. On se tient loin de toute limite plausible
    # plutot que de la decouvrir en la heurtant.
    "passivedns": RateLimit(per_minute=10, min_interval_s=4.0),
    # Redaction externe : mesure sur le palier gratuit d'apinex.bond,
    # deux requetes rapprochees sur trois repartent en HTTP 429. Le
    # defaut de 0,5 s gaspillait donc une analyse sur deux. La narration
    # est de toute facon a l'echelle humaine : une analyse, un appel.
    "narrator": RateLimit(per_minute=6, min_interval_s=6.0),
}
DEFAULT_RATE_LIMIT = RateLimit(min_interval_s=0.5)


# ---------------------------------------------------------------------
# Reseau
# ---------------------------------------------------------------------
HTTP_TIMEOUT_S = 12
HTTP_MAX_REDIRECTS = 3       # revalides un par un (REQ-S-05)
VERIFY_TLS = True            # contrainte absolue n.2 — jamais False

SCRAPER_CONTACT = os.getenv("SCRAPER_CONTACT_EMAIL", "contact@example.edu")
USER_AGENT = (f"MCP-ThreatIntel/1.0 (academic project TEK-UP; "
              f"contact: {SCRAPER_CONTACT})")

# REQ-S-05 : plages interdites, verifiees AVANT toute requete
SSRF_BLOCKED_NETWORKS = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
]
SSRF_BLOCKED_NETWORKS_V6 = [
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "::/128",
    "ff00::/8",
]
ALLOWED_URL_SCHEMES = {"http", "https"}

# --- Resolveurs pour les listes noires DNS ---
#
# Essayes dans cet ordre, on garde la premiere reponse exploitable.
# Pourquoi ne pas se contenter du resolveur systeme :
#   * un reseau derriere un portail captif ne sert pas ces zones ;
#   * Spamhaus REFUSE les gros resolveurs publics (127.255.255.254) ;
#   * Quad9 repond correctement, d'ou sa place en tete.
# None = resolveur du systeme.
DNSBL_RESOLVERS = [
    ("9.9.9.9", "149.112.112.112"),   # Quad9
    None,                              # resolveur du systeme
    ("208.67.222.222", "208.67.220.220"),  # OpenDNS
]

# Deux plafonds distincts, parce que les deux operations n'ont pas du tout
# le meme profil :
#
#   HACHAGE — lecture en flux par blocs de 64 Ko. La memoire consommee ne
#   depend PAS de la taille du fichier. Un plafond bas ici n'apporte aucune
#   securite et empeche des usages legitimes : verifier l'empreinte d'une
#   image ISO de 3 Go est exactement ce qu'un analyste fait.
#
#   ANALYSE APPROFONDIE — extraction de chaines, parsing PE. Celle-ci
#   charge reellement des donnees en memoire, donc son plafond reste bas.
#
# AUCUN REFUS FONDE SUR LA TAILLE.
#
# Les valeurs ci-dessous sont des FENETRES DE LECTURE, pas des seuils de
# rejet. Un fichier plus gros est traite quand meme ; seule la portion
# examinee est bornee, et le rapport dit laquelle.
#
# Pourquoi aucun plafond : le hachage lit par blocs de 64 Ko et consomme
# une memoire constante ; l'analyse statique ne lit qu'une fenetre en
# tete ; PcapReader est incremental. Refuser un fichier de 3 Go ne
# protegeait donc de rien, et empechait l'usage le plus courant — une
# image disque, un dump memoire, une capture longue.
#
# La fenetre de dissection est genereuse par defaut et reglable : c'est
# elle, et elle seule, qui determine la memoire consommee.
DEEP_SCAN_WINDOW_BYTES = int(
    os.getenv("DEEP_SCAN_WINDOW_MB", "64")) * 1024 * 1024

# Au-dela de ce volume, le hachage prend un temps sensible : on le
# signale dans le rapport au lieu de laisser croire a un blocage.
HASH_SLOW_HINT_BYTES = 2 * 1024 * 1024 * 1024         # 2 Go

# Au-dela, on previent que le calcul va prendre du temps
LARGE_FILE_WARN_BYTES = 512 * 1024 * 1024

HASH_CHUNK_SIZE = 64 * 1024        # blocs de 64 Ko (REQ-S-01)
MAX_SANITIZED_TEXT_LEN = 500       # troncature du texte tiers

# Entropie au-dela de laquelle une section PE est jugee empaquetee
PE_ENTROPY_PACKED_THRESHOLD = 7.2


# ---------------------------------------------------------------------
# Cles API — lues uniquement depuis l'environnement (REQ-S-02)
# ---------------------------------------------------------------------
@dataclass
class APIKeys:
    virustotal: str | None = field(
        default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY") or None)
    abuseipdb: str | None = field(
        default_factory=lambda: os.getenv("ABUSEIPDB_API_KEY") or None)
    shodan: str | None = field(
        default_factory=lambda: os.getenv("SHODAN_API_KEY") or None)
    otx: str | None = field(
        default_factory=lambda: os.getenv("OTX_API_KEY") or None)
    greynoise: str | None = field(
        default_factory=lambda: os.getenv("GREYNOISE_API_KEY") or None)
    malshare: str | None = field(
        default_factory=lambda: os.getenv("MALSHARE_API_KEY") or None)
    maxmind_account: str | None = field(
        default_factory=lambda: os.getenv("MAXMIND_ACCOUNT_ID") or None)
    maxmind_license: str | None = field(
        default_factory=lambda: os.getenv("MAXMIND_LICENSE_KEY") or None)
    anthropic: str | None = field(
        default_factory=lambda: os.getenv("ANTHROPIC_API_KEY") or None)
    # Cles qui etaient lues a la volee par os.getenv dans les connecteurs :
    # elles echappaient donc a redact() et a l'inventaire des cles.
    abusech: str | None = field(
        default_factory=lambda: os.getenv("ABUSECH_AUTH_KEY") or None)
    phishtank: str | None = field(
        default_factory=lambda: os.getenv("PHISHTANK_APP_KEY") or None)
    hybrid_analysis: str | None = field(
        default_factory=lambda: os.getenv("HYBRID_ANALYSIS_API_KEY") or None)

    def available(self) -> dict[str, bool]:
        """Quelles sources a cle sont utilisables. Ne revele aucune valeur."""
        return {
            "virustotal": bool(self.virustotal),
            "abuseipdb": bool(self.abuseipdb),
            "shodan": bool(self.shodan),
            "otx": bool(self.otx),
            "greynoise": bool(self.greynoise),
            "malshare": bool(self.malshare),
            "maxmind": bool(self.maxmind_account and self.maxmind_license),
            "abusech": bool(self.abusech),
            "hybrid_analysis": bool(self.hybrid_analysis),
            "phishtank": bool(self.phishtank),
        }


API_KEYS = APIKeys()


def redact(text: str) -> str:
    """Retire toute cle API connue d'une chaine avant journalisation.

    Aucune cle, meme partielle, ne doit apparaitre dans un log ou un
    message d'erreur (REQ-S-02).
    """
    if not text:
        return text
    # Tout champ de APIKeys, plus la cle du narrateur, relue a chaud : il peut
    # etre reconfigure sans redemarrage.
    for value in (*vars(API_KEYS).values(), os.getenv("NARRATOR_API_KEY")):
        if isinstance(value, str) and len(value) >= 8:
            text = text.replace(value, "***REDACTED***")
    return text


def band_for_score(score: float) -> tuple[str, str]:
    """Retourne (code de bande, action recommandee) pour un score 0-100."""
    s = max(0, min(100, int(round(score))))
    for lo, hi, code, action in SCORE_BANDS:
        if lo <= s <= hi:
            return code, action
    return "inconnu", "Indetermine"
