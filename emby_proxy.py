#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Emby Proxy  -  intermediaire securise entre les utilisateurs et Emby
=====================================================================

Les utilisateurs se connectent au proxy au lieu du serveur Emby :

  - VIGNETTES EN CACHE : les images (affiches, fonds, logos, avatars...)
    sont gardees sur disque. Une fois vue, une vignette n'est plus jamais
    redemandee a Emby tant qu'elle n'a pas change (Emby met une empreinte
    "tag=" dans l'adresse de chaque image : nouvelle image = nouvelle adresse).
    Si Emby est lent ou arrete, les vignettes deja vues restent affichees.
  - SECURITE :
      * blocage des pages et appels d'administration depuis Internet ;
      * bannissement temporaire apres plusieurs mots de passe faux ;
      * limitation du nombre de requetes par adresse IP ;
      * listes d'adresses autorisees / interdites ;
      * HTTPS possible directement (certificat + clef) ;
      * en-tetes de securite ajoutes, adresse reelle d'Emby jamais exposee.
  - ACTIVITE DES UTILISATEURS (page d'etat, reseau local) : qui est connecte,
    avec quelle application, depuis quelle adresse ; ou il navigue (accueil,
    bibliotheques, fiches, recherches) ; ce qu'il regarde (position, pause,
    lecture directe ou transcodage) ; favoris, vus, telechargements,
    suppressions, connexions, mots de passe faux. Journal sur disque.
  - TOUT LE RESTE passe tel quel : lecture video (avec reprise / Range),
    WebSocket des applications Emby, envoi de fichiers...

Lancement :
    python emby_proxy.py                     service (console, Docker)
    pythonw emby_proxy.py --gui              petite fenetre de suivi (Windows)
    python emby_proxy.py --config autre.ini  autre fichier de reglages

Page d'etat (port a part, reseau local + mot de passe) : http://<proxy>:8098/
"""

import argparse
import asyncio
import bisect
import base64
import configparser
import gzip
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import posixpath
import re
import secrets
import shutil
import ssl
import sys
import threading
import time
import webbrowser
import zlib
from collections import deque
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

from aiohttp import ClientSession, ClientTimeout, TCPConnector, WSMsgType, web
from aiohttp import ClientError, WSServerHandshakeError

from emby_proxy_lang import js_table, tr


def _accept_duplicate_content_type():
    """L'appli Emby for Android TV (Shield, TV Sony...) envoie DEUX en-tetes
    Content-Type identiques sur ses requetes JSON (demande de lecture
    PlaybackInfo, capacites de l'appareil) : defaut connu de sa bibliotheque
    reseau. Emby l'accepte ; aiohttp, lui, rejette la requete (400 "Duplicate
    'Content-Type' header") avant meme qu'elle n'arrive au proxy : ecran noir a
    la lecture, et rien dans les journaux.
    Le proxy lit donc les requetes avec l'analyseur Python d'aiohttp, ou
    Content-Type peut etre repete (un seul est transmis a Emby). Les en-tetes
    qui servent aux attaques par requetes cachees (Content-Length,
    Transfer-Encoding, Host) restent refuses en double.
    -> True si c'est en place."""
    try:
        from aiohttp import http_parser, web_protocol
        single = getattr(http_parser, "SINGLETON_HEADERS", None)
        if single is None:
            return True                       # version sans ce controle
        http_parser.SINGLETON_HEADERS = frozenset(single) - {"content-type"}
        web_protocol.HttpRequestParser = http_parser.HttpRequestParserPy
        return True
    except Exception:                         # aiohttp reorganise : dit au demarrage
        return False


DUP_CONTENT_TYPE_OK = _accept_duplicate_content_type()
from emby_proxy_lang import normalize as lang_normalize

__version__ = "2.7.0"

APP_DIR = (Path(sys.executable).resolve().parent if getattr(sys, "frozen", False)
           else Path(__file__).resolve().parent)
DEFAULT_CONFIG = APP_DIR / "emby_proxy.ini"

log = logging.getLogger("emby_proxy")

# =====================================================================
#  REGLAGES
# =====================================================================
PRIVATE_NETS = ("127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, "
                "169.254.0.0/16, ::1/128, fc00::/7, fe80::/10")

DEFAULTS = {
    "proxy": {
        "listen_host": "0.0.0.0",
        "listen_port": "8097",
        "upstream": "http://127.0.0.1:8096",
        "tls_cert": "",
        "tls_key": "",
        "forward_client_ip": "true",
        "landing_page": "true",
    },
    "cache": {
        "dir": "image_cache",
        "max_size_mb": "2048",
        "max_item_mb": "20",
        "ttl_tagged_days": "365",
        "ttl_untagged_hours": "24",
        "serve_stale_on_error": "true",
    },
    "security": {
        "allowed_networks": "",
        "denied_networks": "",
        "local_networks": PRIVATE_NETS,
        "block_admin_from_internet": "true",
        "admin_from_internet": "",
        "ban_scanners": "true",
        "blocklist_known_attackers": "true",
        "blocklist_recent_attacks": "true",
        "blocklist_datacenters": "true",
        "blocklist_urls": "",
        "blocklist_exceptions": "",
        "require_login": "true",
        "device_validation": "false",
        "device_self_enroll": "false",
        "device_validation_local": "false",
        "device_validation_days": "180",
        "login_max_failures": "5",
        "login_window_minutes": "15",
        "ban_minutes": "60",
        "rate_per_second": "100",
        "rate_burst": "400",
        "max_downloads_per_user": "2",
        "download_quota_period": "MONTHLY",
        "download_quota_count": "0",
        "download_quota_gb": "0",
        "trusted_proxies": "",
        "require_relay": "true",
    },
    "log": {
        "file": "emby_proxy.log",
        "level": "INFO",
    },
    "emby": {
        "api_key": "",
    },
    "status": {
        "password": "",
        "allow_internet": "false",
        "session_hours": "12",
        "totp_secret": "",
        "port": "8098",
        "host": "",
        "language": "fr",
    },
    "alerts": {
        "enabled": "false",
        "smtp_host": "",
        "smtp_port": "587",
        "smtp_security": "STARTTLS",
        "smtp_user": "",
        "smtp_password": "",
        "from_addr": "",
        "to_addrs": "",
        "batch_minutes": "2",
        "on_ban": "true",
        "on_login_internet": "false",
        "on_status_fail": "true",
        "on_config": "true",
        "on_delete": "true",
        "on_emby_down": "true",
        "on_quota": "true",
    },
    "quotas": {
        "enabled": "false",
        "file": "emby_quota.ini",
        "db_file": "emby_quota.db",
        "message_delivery": "API",
    },
    "activity": {
        "enabled": "true",
        "idle_minutes": "15",
        "keep_hours": "48",
        "log_file": "emby_activity.log",
        "log_max_mb": "20",
        "log_days": "30",
        "record_searches": "true",
        "security_log_file": "emby_security.log",
    },
}

# Variables d'environnement prioritaires (pratique sous Docker).
ENV_OVERRIDES = {
    "EMBY_PROXY_UPSTREAM": ("proxy", "upstream"),
    "EMBY_PROXY_PORT": ("proxy", "listen_port"),
    "EMBY_PROXY_HOST": ("proxy", "listen_host"),
    "EMBY_PROXY_CACHE_DIR": ("cache", "dir"),
    "EMBY_PROXY_CACHE_MB": ("cache", "max_size_mb"),
    "EMBY_PROXY_TLS_CERT": ("proxy", "tls_cert"),
    "EMBY_PROXY_TLS_KEY": ("proxy", "tls_key"),
    "EMBY_PROXY_LOG_FILE": ("log", "file"),
    "EMBY_PROXY_API_KEY": ("emby", "api_key"),
    "EMBY_PROXY_ACTIVITY_LOG": ("activity", "log_file"),
    "EMBY_PROXY_SECURITY_LOG": ("activity", "security_log_file"),
    "EMBY_PROXY_STATUS_PASSWORD": ("status", "password"),
    "EMBY_PROXY_STATUS_PORT": ("status", "port"),
}


# =====================================================================
#  SECRETS CHIFFRES DANS LE FICHIER DE REGLAGES
# =====================================================================
# Cle API Emby et mot de passe du compte mail : jamais en clair dans
# emby_proxy.ini. (Le mot de passe de la page d'administration, lui, reste
# lisible dans le fichier : c'est la qu'on le retrouve pour se connecter.)
#   Windows : DPAPI, portee "machine" : lisible sur ce PC seulement, par le
#             service (compte Systeme) comme par l'utilisateur ;
#   ailleurs : Fernet (AES) avec la cle emby_proxy_secret.key, creee a cote
#   du fichier de reglages (module cryptography).
# Format ecrit : enc:dpapi:<base64> ou enc:fernet:<jeton>.
SECRET_KEYS = {("emby", "api_key"), ("alerts", "smtp_password")}


def _dpapi(data, encrypt):
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(data, len(data))
    src, dst = BLOB(len(data), buf), BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if encrypt \
        else ctypes.windll.crypt32.CryptUnprotectData
    # 0x1 = sans fenetre ; 0x4 = portee machine (service + utilisateur)
    flags = 0x1 | (0x4 if encrypt else 0)
    ok = fn(ctypes.byref(src), None, None, None, None, flags, ctypes.byref(dst))
    if not ok:
        raise OSError("DPAPI : %s" % ctypes.FormatError())
    try:
        return ctypes.string_at(dst.pbData, dst.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(dst.pbData)


def _fernet(cfg_dir):
    from cryptography.fernet import Fernet     # pip install cryptography
    kf = Path(cfg_dir) / "emby_proxy_secret.key"
    if not kf.exists():
        kf.write_bytes(Fernet.generate_key())
        try:
            os.chmod(kf, 0o600)
        except OSError:
            pass
    return Fernet(kf.read_bytes().strip())


def protect(plain, cfg_dir):
    """Texte clair -> valeur chiffree a ecrire dans le fichier."""
    if not plain:
        return ""
    if os.name == "nt":
        return "enc:dpapi:" + base64.b64encode(_dpapi(plain.encode("utf-8"), True)).decode()
    return "enc:fernet:" + _fernet(cfg_dir).encrypt(plain.encode("utf-8")).decode()


def unprotect(stored, cfg_dir):
    """Valeur du fichier -> texte clair. Une valeur non chiffree (ancienne
    version, variable d'environnement) est rendue telle quelle."""
    stored = (stored or "").strip()
    if not stored.startswith("enc:"):
        return stored
    kind, _, data = stored[4:].partition(":")
    if kind == "dpapi":
        if os.name != "nt":
            raise ValueError("chiffre sous Windows (DPAPI) : illisible sur ce systeme")
        return _dpapi(base64.b64decode(data), False).decode("utf-8")
    if kind == "fernet":
        kf = Path(cfg_dir) / "emby_proxy_secret.key"
        if not kf.exists():
            raise ValueError("cle emby_proxy_secret.key absente")
        return _fernet(cfg_dir).decrypt(data.encode()).decode("utf-8")
    raise ValueError("format de chiffrement inconnu")


# -- double authentification (TOTP, RFC 6238 : 6 chiffres, 30 s, SHA-1) -----
def totp_code(secret_b32, counter):
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, int(counter).to_bytes(8, "big"), hashlib.sha1).digest()
    o = mac[-1] & 15
    return "%06d" % ((int.from_bytes(mac[o:o + 4], "big") & 0x7FFFFFFF) % 1000000)


def totp_verify(secret_b32, code, now=None, after=-1):
    """-> compteur du code accepte (a retenir : un code ne sert qu'une fois),
    ou None. Tolere une periode d'ecart d'horloge de chaque cote."""
    code = re.sub(r"\s", "", str(code or ""))
    if not secret_b32 or not re.fullmatch(r"\d{6}", code):
        return None
    t = int((now if now is not None else time.time()) // 30)
    for c in (t, t - 1, t + 1):
        try:
            good = totp_code(secret_b32, c)
        except (ValueError, TypeError):
            return None
        if c > after and hmac.compare_digest(good, code):
            return c
    return None


def totp_qr_svg(uri):
    """QR code a scanner (SVG) ; "" si la bibliotheque n'est pas la : la cle
    reste alors a taper a la main dans l'appli."""
    try:
        import io
        import segno
        buf = io.BytesIO()
        segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=3,
                                        xmldecl=False, svgns=True, nl=False,
                                        dark="#000", light="#fff")
        return buf.getvalue().decode("utf-8")
    except Exception:
        return ""


def write_secret(path, section, key, plain):
    """Ecrit un secret chiffre (repli en clair, signale, si impossible)."""
    try:
        update_ini(path, section, key, protect(plain, Path(path).parent))
        return True
    except Exception as exc:
        log.warning("chiffrement impossible (%s) : %s.%s ecrit en clair", exc,
                    section, key)
        update_ini(path, section, key, plain)
        return False


def reveal_status_password(path):
    """Version precedente : le mot de passe de la page etait chiffre, donc
    illisible dans le fichier. On le remet en clair. -> True si fait."""
    path = Path(path)
    if not path.exists():
        return False
    cp = configparser.ConfigParser()
    try:
        cp.read_string(read_ini_text(path))
    except configparser.Error:
        return False
    v = cp["status"].get("password", "").strip() if cp.has_section("status") else ""
    if not v.startswith("enc:"):
        return False
    try:
        update_ini(path, "status", "password", unprotect(v, path.parent))
        return True
    except Exception as exc:
        log.warning("mot de passe de la page illisible (%s) : un nouveau sera cree", exc)
        update_ini(path, "status", "password", "")
        return False


def secret_state(path, section, key):
    """Etat d'un secret dans le fichier, pour l'afficher : chiffre ou non."""
    cp = configparser.ConfigParser()
    try:
        cp.read_string(read_ini_text(path))
        v = cp[section].get(key, "").strip() if cp.has_section(section) else ""
    except Exception:
        return "illisible"
    if not v:
        return "vide"
    if v.startswith("enc:dpapi:"):
        return "chiffree (Windows DPAPI)"
    if v.startswith("enc:fernet:"):
        return "chiffree (emby_proxy_secret.key)"
    return "EN CLAIR"


def migrate_plain_secrets(path):
    """Chiffre les secrets encore en clair dans le fichier (anciennes versions,
    ou saisis a la main). -> liste des cles chiffrees."""
    path = Path(path)
    if not path.exists():
        return []
    cp = configparser.ConfigParser()
    try:
        cp.read_string(read_ini_text(path))
    except configparser.Error:
        return []
    done = []
    for sec, key in sorted(SECRET_KEYS):
        if cp.has_section(sec):
            v = cp[sec].get(key, "").strip()
            if v and not v.startswith("enc:") and write_secret(path, sec, key, v):
                done.append("%s.%s" % (sec, key))
    return done


# Listes publiques d'adresses a bloquer (mises a jour en continu, sur GitHub) :
# (nom, cle du reglage, libelle, adresse)
BUILTIN_BLOCKLISTS = (
    ("known_attackers", "blocklist_known_attackers",
     "Réseaux malveillants connus (FireHOL niveau 1 : Spamhaus DROP, DShield, abuse.ch…)",
     "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"),
    ("recent_attacks", "blocklist_recent_attacks",
     "Adresses qui ont attaqué ces dernières 48 h (FireHOL niveau 2 : blocklist.de, "
     "DShield, GreenSnow)",
     "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset"),
    ("datacenters", "blocklist_datacenters",
     "Hébergeurs et serveurs loués (DigitalOcean, Google Cloud, AWS, Azure, OVH…)",
     "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt"),
)


def _nets(txt):
    out = []
    for part in re.split(r"[,\s;]+", txt or ""):
        if part:
            out.append(ipaddress.ip_network(part, strict=False))
    return out


def normalize_upstream(url):
    """Adresse d'Emby propre : schema http(s), sans / ni /web ni /emby final.
    -> "" si l'adresse n'est pas utilisable."""
    url = (url or "").strip().rstrip("/")
    if not url:
        return ""
    if re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I):
        if not re.match(r"^https?://", url, re.I):
            return ""                    # ftp://, file://... : refuse
    else:
        url = "http://" + url
    url = re.sub(r"/(?:web(?:/index\.html)?|emby)$", "", url, flags=re.I).rstrip("/")
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:               # crochets IPv6 invalides...
        return ""
    if parts.scheme.lower() not in ("http", "https") or not host \
            or parts.query or parts.fragment or parts.username:
        return ""
    if ":" in host:                  # IPv6
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return ""
    elif not re.match(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                      r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$", host) \
            or host.lower() in ("http", "https"):
        return ""
    if not re.match(r"^[A-Za-z0-9/_.~-]*$", parts.path):
        return ""
    try:
        parts.port                   # port invalide -> ValueError
    except ValueError:
        return ""
    return url


def read_ini_text(path):
    """Texte du fichier de reglages, quel que soit l'enregistrement du Bloc-notes
    (UTF-8 avec ou sans BOM, ou ANSI Windows)."""
    raw = Path(path).read_bytes()
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def migrate_file_names(path):
    """Noms de fichiers passes en anglais (2.2.2) : l'ancien dossier du cache
    des vignettes (cache_images) devient image_cache, sans rien perdre.
    -> liste des changements faits."""
    path = Path(path)
    done = []
    if os.environ.get("EMBY_PROXY_CACHE_DIR"):
        return done                      # dossier impose (Docker) : on n'y touche pas
    cp = configparser.ConfigParser()
    try:
        if path.exists():
            cp.read_string(read_ini_text(path))
    except (configparser.Error, OSError, UnicodeError):
        return done
    current = cp.get("cache", "dir", fallback="").strip()
    if current not in ("", "cache_images"):
        return done                      # dossier choisi par l'utilisateur
    old, new = path.parent / "cache_images", path.parent / "image_cache"
    try:
        if old.is_dir() and not new.exists():
            os.replace(old, new)
            done.append("cache_images -> image_cache")
        if current == "cache_images" and (new.exists() or not old.exists()):
            update_ini(path, "cache", "dir", "image_cache")
    except OSError:
        pass
    return done


def update_ini(path, section, key, value):
    """Change une valeur du fichier de reglages en gardant ses commentaires."""
    path = Path(path)
    text = read_ini_text(path) if path.exists() else ""
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines)
                  if ln.strip().lower() == "[%s]" % section), None)
    if start is None:
        lines += ["", "[%s]" % section, "%s = %s" % (key, value)]
    else:
        end = next((i for i in range(start + 1, len(lines))
                    if lines[i].strip().startswith("[")), len(lines))
        for i in range(start + 1, end):
            if re.match(r"^\s*%s\s*[=:]" % re.escape(key), lines[i], re.I):
                lines[i] = "%s = %s" % (key, value)
                break
        else:
            lines.insert(start + 1, "%s = %s" % (key, value))
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, path)


class Settings:
    """Reglages lus dans le fichier .ini, completes par l'environnement."""

    def __init__(self, path=None, overrides=None):
        cp = configparser.ConfigParser()
        cp.read_dict(DEFAULTS)
        self.path = Path(path) if path else DEFAULT_CONFIG
        self.config_warnings = []   # reglages mal places, sections inconnues
        if self.path.exists():
            cp.read_string(read_ini_text(self.path), source=str(self.path))
            self._check_file()
        else:
            self.config_warnings.append(
                "fichier de reglages %s introuvable : valeurs par defaut" % self.path)
        for twin in (self.path.with_name(self.path.name + ".txt"),
                     self.path.with_suffix(".txt")):
            if twin.exists():           # piege classique du Bloc-notes
                self.config_warnings.append(
                    "le fichier %s existe : le Bloc-notes a ajoute .txt en "
                    "enregistrant. Le proxy lit %s, pas celui-ci : supprime l'ancien "
                    "et renomme %s en %s" % (twin.name, self.path.name, twin.name,
                                              self.path.name))
        self.env_locked = set()     # reglages imposes par l'environnement
        for env, (sec, key) in ENV_OVERRIDES.items():
            if os.environ.get(env):
                cp[sec][key] = os.environ[env]
                self.env_locked.add((sec, key))
        for (sec, key), val in (overrides or {}).items():
            cp[sec][key] = str(val)
        p, c, s = cp["proxy"], cp["cache"], cp["security"]
        base = self.path.parent

        self.listen_host = p.get("listen_host")
        self.forward_ip = p.getboolean("forward_client_ip")
        self.landing_page = p.getboolean("landing_page")
        self.listen_port = p.getint("listen_port")
        self.upstream = normalize_upstream(p.get("upstream")) or "http://127.0.0.1:8096"
        self.tls_cert = self._path(base, p.get("tls_cert"))
        self.tls_key = self._path(base, p.get("tls_key"))

        self.cache_dir = self._path(base, c.get("dir")) or base / "image_cache"
        self.cache_max = int(c.getfloat("max_size_mb") * 1024 * 1024)
        self.item_max = int(c.getfloat("max_item_mb") * 1024 * 1024)
        self.ttl_tagged = c.getfloat("ttl_tagged_days") * 86400
        self.ttl_untagged = c.getfloat("ttl_untagged_hours") * 3600
        self.serve_stale = c.getboolean("serve_stale_on_error")

        self.allowed = _nets(s.get("allowed_networks"))
        self.denied = _nets(s.get("denied_networks"))
        self.local = _nets(s.get("local_networks"))
        # administration d'Emby depuis Internet : NONE (interdite), VIEW (lecture
        # seule) ou FULL (autorisee) ; anciens fichiers : block_admin_from_internet
        mode = (s.get("admin_from_internet") or "").strip().upper()
        if mode not in ADMIN_MODES:
            mode = "NONE" if s.getboolean("block_admin_from_internet") else "FULL"
        self.admin_mode = mode
        self.block_admin = mode == "NONE"
        self.ban_scanners = s.getboolean("ban_scanners")
        self.require_login = s.getboolean("require_login")
        self.device_validation = s.getboolean("device_validation")
        self.device_self_enroll = s.getboolean("device_self_enroll")
        self.device_validation_local = s.getboolean("device_validation_local")
        self.device_validation_days = max(1, s.getint("device_validation_days"))
        self.login_max = s.getint("login_max_failures")
        self.login_window = s.getfloat("login_window_minutes") * 60
        self.ban_seconds = s.getfloat("ban_minutes") * 60
        self.rate = s.getfloat("rate_per_second")
        self.burst = s.getfloat("rate_burst")
        self.max_downloads = max(0, s.getint("max_downloads_per_user"))
        per = s.get("download_quota_period").strip().lower()
        self.dl_period = per if per in ("daily", "weekly", "monthly") else "monthly"
        self.dl_count = max(0, s.getint("download_quota_count"))
        self.dl_gb = max(0.0, s.getfloat("download_quota_gb"))
        self.trusted = _nets(s.get("trusted_proxies"))
        self.require_relay = s.getboolean("require_relay")
        # listes d'adresses a bloquer : nom -> adresse de la liste
        self.blocklist_sel = {}
        for name, key, _label, url in BUILTIN_BLOCKLISTS:
            if s.getboolean(key):
                self.blocklist_sel[name] = url
        for url in re.split(r"[,\s;]+", s.get("blocklist_urls") or ""):
            if url.lower().startswith(("https://", "http://")):
                self.blocklist_sel["perso:" + url[:300]] = url[:300]
        self.blocklist_exceptions = _nets(s.get("blocklist_exceptions"))

        self.log_file = self._path(base, cp["log"].get("file"))
        self.log_level = cp["log"].get("level", "INFO").upper()

        self.secret_errors = []
        self.api_key = self._secret(cp, "emby", "api_key")
        a = cp["activity"]
        self.activity_enabled = a.getboolean("enabled")
        self.activity_idle_minutes = a.getfloat("idle_minutes")
        self.activity_keep_hours = a.getfloat("keep_hours")
        self.activity_log = self._path(base, a.get("log_file"))
        self.activity_log_max = int(a.getfloat("log_max_mb") * 1024 * 1024)
        self.log_days = a.getfloat("log_days")
        self.record_searches = a.getboolean("record_searches")
        self.security_log = self._path(base, a.get("security_log_file"))

        al = cp["alerts"]
        self.alerts = {k: al.get(k, "").strip() for k in DEFAULTS["alerts"]}
        self.alerts["smtp_password"] = self._secret(cp, "alerts", "smtp_password")
        qs = cp["quotas"]
        self.quotas_enabled = qs.getboolean("enabled")
        self.quota_delivery = (qs.get("message_delivery") or "API").strip().upper()
        if self.quota_delivery not in ("API", "DIRECT"):
            self.quota_delivery = "API"
        self.quotas_file = self._path(base, qs.get("file")) or base / "emby_quota.ini"
        self.quotas_db = self._path(base, qs.get("db_file")) or base / "emby_quota.db"

        st = cp["status"]
        self.status_password = self._secret(cp, "status", "password")
        self.status_internet = st.getboolean("allow_internet")
        self.session_hours = st.getfloat("session_hours")
        self.totp_secret = self._secret(cp, "status", "totp_secret").strip().upper()
        self.language = lang_normalize(st.get("language"))
        self.status_port = st.getint("port")
        self.status_host = st.get("host", "").strip() or self.listen_host

    def _secret(self, cp, sec, key):
        try:
            return unprotect(cp[sec].get(key, ""), self.path.parent)
        except Exception as exc:
            self.secret_errors.append("%s.%s" % (sec, key))
            self.config_warnings.append(
                "%s.%s illisible (%s) : ressaisis-le dans la page d'administration, "
                "onglet Configuration" % (sec, key, exc))
            return ""

    def _check_file(self):
        """Signale les lignes ignorees : cle inconnue ou dans la mauvaise
        section (ex. : l'adresse d'Emby ecrite sous [emby] au lieu de [proxy])."""
        raw = configparser.ConfigParser()
        try:
            raw.read_string(read_ini_text(self.path))
        except configparser.Error as exc:
            self.config_warnings.append("fichier %s illisible : %s" % (self.path, exc))
            return
        where = {}
        for sec, keys in DEFAULTS.items():
            for k in keys:
                where.setdefault(k, sec)
        for sec in raw.sections():
            if sec not in DEFAULTS:
                self.config_warnings.append("section [%s] inconnue, ignoree" % sec)
                continue
            for k in raw[sec]:
                if k in DEFAULTS[sec]:
                    continue
                hint = ""
                if k in where:
                    hint = " : elle doit etre dans la section [%s]" % where[k]
                elif k in ("url", "emby_url", "server", "serveur", "adresse", "ip"):
                    hint = " : l'adresse d'Emby se regle par upstream = ... dans [proxy]"
                self.config_warnings.append("ligne \"%s\" de la section [%s] "
                                            "ignoree%s" % (k, sec, hint))

    @staticmethod
    def _path(base, value):
        value = (value or "").strip()
        if not value:
            return None
        q = Path(value)
        return q if q.is_absolute() else base / q


def write_example_config(path):
    """Cree un fichier de reglages commente au premier lancement."""
    text = """# Emby Proxy - reglages
# Toute ligne peut etre supprimee : la valeur par defaut s'applique.

[proxy]
# Adresse et port sur lesquels les utilisateurs se connectent.
listen_host = 0.0.0.0
listen_port = 8097
# Transmettre a Emby l'adresse reelle des visiteurs. false : Emby voit tout le
# monde comme sur le reseau local (plus de limite de debit "a distance").
forward_client_ip = true
# Page d'accueil du proxy (test de connexion) avant Emby, dans un navigateur.
landing_page = true
# Adresse du vrai serveur Emby (jamais montree aux utilisateurs).
upstream = http://127.0.0.1:8096
# HTTPS direct : chemins du certificat et de la clef (PEM). Vide = HTTP.
tls_cert =
tls_key =

[cache]
# Dossier des vignettes gardees sur disque.
dir = image_cache
# Taille maximale du cache ; les vignettes les moins vues partent d'abord.
max_size_mb = 2048
# Une image plus grosse que ceci n'est pas gardee.
max_item_mb = 20
# Duree de vie d'une image dont l'adresse contient l'empreinte Emby (tag=).
ttl_tagged_days = 365
# Duree de vie d'une image sans empreinte (peut changer sans prevenir).
ttl_untagged_hours = 24
# Emby injoignable : servir quand meme une vignette perimee.
serve_stale_on_error = true

[security]
# Si rempli, SEULES ces adresses peuvent utiliser le proxy.
#   ex. : allowed_networks = 192.168.1.0/24, 82.64.10.20/32
allowed_networks =
# Adresses toujours refusees.
denied_networks =
# Reseau local : administration autorisee, page d'etat du proxy visible.
local_networks = %s
# Refuser l'administration d'Emby (tableau de bord, redemarrage, cles API,
# plugins...) depuis toute adresse hors du reseau local.
block_admin_from_internet = true
# Administration d'Emby depuis Internet : NONE = interdite (tableau de bord
# refuse), VIEW = lecture seule (visible, aucune modification), FULL = autorisee.
admin_from_internet = NONE
# Bannir aussitot une adresse d'Internet qui cherche des failles (.env,
# wp-config, .git, .php...) : ces fichiers n'existent jamais sur Emby.
ban_scanners = true
# Listes publiques d'adresses a bloquer, telechargees sur GitHub et mises a
# jour toutes les 6 h (gardees sur disque dans le dossier blocklists).
# Reseaux malveillants connus (FireHOL niveau 1 : Spamhaus DROP, DShield...) :
blocklist_known_attackers = true
# Adresses qui ont attaque ces dernieres 48 h (FireHOL niveau 2) :
blocklist_recent_attacks = true
# Hebergeurs et serveurs loues (d'ou viennent presque tous les robots ; bloque
# aussi un VPN payant ou le Relais prive iCloud de Safari) :
blocklist_datacenters = true
# Autres listes (adresses https:// separees par des espaces) :
blocklist_urls =
# Adresses jamais bloquees par les listes (ex. un VPN que tu utilises) :
blocklist_exceptions =
# Depuis Internet, refuser toute requete d'un visiteur non connecte a Emby
# (sauf ce qui sert a se connecter : page de connexion, interface web...).
require_login = true
# Double authentification des comptes Emby. A la premiere connexion, la page
# du proxy affiche un QR code a scanner avec Google Authenticator. Ensuite, un
# appareil inconnu doit donner le code a 6 chiffres ; un appareil valide n'est
# plus interroge pendant device_validation_days jours (180 = 6 mois).
# device_validation_local : l'exiger aussi sur le reseau local.
device_validation = false
device_validation_local = false
device_validation_days = 180
# Mots de passe faux : bannissement de l'adresse IP.
login_max_failures = 5
login_window_minutes = 15
ban_minutes = 60
# Limite de requetes par adresse IP (une page d'accueil Emby charge
# facilement 100 vignettes d'un coup : garder une marge large).
rate_per_second = 100
rate_burst = 400
# Films qu'un meme compte peut telecharger en meme temps (0 = sans limite).
# La lecture n'est pas concernee.
max_downloads_per_user = 2
# Quota de telechargement par compte, sur une periode : DAILY (jour), WEEKLY
# (semaine) ou MONTHLY (mois). Nombre de films et/ou volume en Go ; 0 = sans
# limite. La lecture n'est pas concernee.
download_quota_period = MONTHLY
download_quota_count = 0
download_quota_gb = 0
# Relais HTTPS (proxy inverse) place devant ce proxy : ses adresses ici.
# L'adresse reelle du visiteur est alors lue dans X-Forwarded-For.
# Preconfigure pour un relais installe sur la meme machine (127.0.0.1).
# Relais sur une autre machine : ajoute son adresse, par exemple
# 127.0.0.1/32, 192.168.1.123/32 (onglet Configuration, partie Securite).
trusted_proxies = 127.0.0.1/32
# Avec un relais declare ci-dessus : refuser les connexions venues
# d'Internet qui arrivent directement sur le proxy sans passer par le relais
# (elles contourneraient son HTTPS). Le reseau local reste accepte.
require_relay = true

[log]
file = emby_proxy.log
level = INFO

[emby]
# Cle API Emby (Tableau de bord > Avance > Cles API). Facultative : sans elle,
# le nom d'un film que l'utilisateur n'a pas ouvert avant (lecture lancee
# depuis l'accueil...) est demande a Emby avec le jeton de cet utilisateur.
api_key =

[status]
# Mot de passe de la page d'etat (/__proxy/). Vide au premier lancement :
# un mot de passe est alors cree et ecrit ici.
password =
# Page d'etat accessible aussi depuis Internet (deconseille).
allow_internet = false
# Duree d'une connexion a la page d'etat.
session_hours = 12
# Double authentification de la page d'etat (code a 6 chiffres d'une appli
# comme Google Authenticator) : s'active dans la page, onglet Configuration.
# Telephone perdu : vider cette ligne et redemarrer le proxy la desactive.
totp_secret =
# Port de la page d'etat, SEPARE de celui des utilisateurs : une faille dans
# l'interface web d'Emby ne peut pas atteindre la page d'administration.
# Ne jamais rediriger ce port vers Internet. 0 = meme port que le proxy
# (deconseille).
port = 8098
# Langue de la page d'administration et des mails : fr ou en (bouton FR / EN
# de la page).
language = fr
# Adresse d'ecoute de la page d'etat (vide = la meme que le proxy ;
# 127.0.0.1 = accessible seulement depuis cette machine).
host =

[alerts]
# Alertes par mail (reglables dans la page d'administration, onglet
# Configuration). Le mot de passe du compte mail y est chiffre.
enabled = false
smtp_host =
smtp_port = 587
smtp_security = STARTTLS
smtp_user =
smtp_password =
from_addr =
to_addrs =
batch_minutes = 2

[quotas]
# Quotas de lecture par utilisateur (onglet Quotas de la page
# d'administration). Leurs reglages sont dans le fichier ci-dessous.
enabled = false
file = emby_quota.ini
db_file = emby_quota.db
# Envoi des messages de quota : API (par Emby) ou DIRECT (le proxy les ecrit
# lui-meme dans la connexion en direct de l'appli ; sinon par l'API).
message_delivery = API

[activity]
# Suivi de ce que font les utilisateurs (page d'etat, onglet Activite).
enabled = true
# Sans requete depuis ce delai, l'utilisateur est affiche inactif.
idle_minutes = 15
# Duree pendant laquelle un utilisateur parti reste dans la liste.
keep_hours = 48
# Journal de toute l'activite (une ligne JSON par action), vide = aucun.
log_file = emby_activity.log
log_max_mb = 20
# Les lignes plus anciennes sont effacees des journaux (activite, securite).
log_days = 30
# false = les recherches tapees par les utilisateurs ne sont pas enregistrees.
record_searches = true
# Journal des connexions, mots de passe faux, bannissements et refus.
security_log_file = emby_security.log
""" % PRIVATE_NETS
    Path(path).write_text(text, encoding="utf-8")


def ensure_status_password(path, cfg):
    """Pas de mot de passe pour la page d'etat : on en cree un et on l'ecrit
    dans le fichier de reglages (section [status])."""
    if cfg.status_password:
        return False
    if getattr(cfg, "secret_errors", None) and "status.password" in cfg.secret_errors:
        pass                    # illisible : on en cree un nouveau, signale
    pwd = secrets.token_urlsafe(12)
    cfg.status_password = pwd
    try:
        update_ini(path, "status", "password", pwd)
    except OSError as exc:
        log.warning("mot de passe de la page d'etat non enregistre : %s", exc)
    return True


# =====================================================================
#  REGLAGES MODIFIABLES DEPUIS LA PAGE D'ADMINISTRATION
# =====================================================================
# type : url, secret, text, int, float, bool, nets, choice
# live : True = applique tout de suite ; False = au redemarrage du proxy
ALERT_KINDS_LIST = (
    ("on_ban", "adresse bannie (mots de passe faux)"),
    ("on_login_internet", "connexion réussie depuis Internet"),
    ("on_status_fail", "mot de passe faux sur la page d'administration"),
    ("on_config", "configuration du proxy modifiée"),
    ("on_delete", "film ou épisode supprimé depuis Emby"),
    ("on_emby_down", "Emby ne répond plus / répond de nouveau"),
    ("on_quota", "quota atteint (lecture coupée, compte désactivé)"),
)
CONFIG_SCHEMA = [
    {"id": "emby", "title": "Serveur Emby", "fields": [
        {"sec": "proxy", "key": "upstream", "type": "url", "live": True,
         "label": "Adresse du serveur Emby",
         "help": "Vue depuis la machine du proxy, ex. http://192.168.1.234:8096. "
                 "Les utilisateurs ne la voient jamais."},
        {"sec": "emby", "key": "api_key", "type": "secret", "live": True,
         "label": "Clé API Emby (facultative)",
         "help": "Emby : Tableau de bord › Avancé › Clés API. Sert à afficher le nom "
                 "de tous les films dans l'activité."},
    ]},
    {"id": "proxy", "title": "Proxy", "fields": [
        {"sec": "proxy", "key": "listen_port", "type": "int", "min": 1, "max": 65535,
         "live": False, "label": "Port des utilisateurs",
         "help": "Port sur lequel les applications Emby se connectent (8097)."},
        {"sec": "proxy", "key": "listen_host", "type": "text", "live": False,
         "label": "Adresse d'écoute",
         "help": "0.0.0.0 = toutes les cartes réseau ; 127.0.0.1 = seulement un "
                 "relais HTTPS sur cette machine."},
        {"sec": "proxy", "key": "tls_cert", "type": "text", "live": False,
         "label": "Certificat HTTPS (fichier PEM)",
         "help": "Vide si le HTTPS est fait par un relais (proxy inverse) devant."},
        {"sec": "proxy", "key": "tls_key", "type": "text", "live": False,
         "label": "Clé du certificat (fichier PEM)", "help": ""},
        {"sec": "proxy", "key": "landing_page", "type": "bool", "live": True,
         "label": "Page d'accueil du proxy avant Emby (navigateurs)",
         "help": "Dans un navigateur, l'adresse du serveur affiche d'abord une page "
                 "du proxy : connexion via Emby Proxy, test de connexion à Emby, puis "
                 "bouton « Continuer vers Emby ». Les applis Emby ne la voient pas."},
        {"sec": "proxy", "key": "forward_client_ip", "type": "bool", "live": True,
         "label": "Transmettre à Emby l'adresse réelle des visiteurs",
         "help": "Décoché : Emby voit tout le monde comme sur le réseau local (adresse "
                 "du proxy). Il n'applique plus sa limite de débit « à distance », ni "
                 "l'option « autoriser l'accès à distance » de ses utilisateurs. Le "
                 "proxy garde, lui, toute sa sécurité (bannissements, refus)."},
    ]},
    {"id": "cache", "title": "Cache des vignettes", "fields": [
        {"sec": "cache", "key": "max_size_mb", "type": "float", "min": 10,
         "max": 10_000_000, "live": True, "label": "Taille maximale du cache (Mo)",
         "help": "Au-delà, les vignettes les moins vues sont effacées."},
        {"sec": "cache", "key": "max_item_mb", "type": "float", "min": 0.1, "max": 500,
         "live": True, "label": "Taille maximale d'une image gardée (Mo)", "help": ""},
        {"sec": "cache", "key": "ttl_tagged_days", "type": "float", "min": 0,
         "max": 3650, "live": True, "label": "Durée de vie d'une image avec empreinte (jours)",
         "help": "Emby change l'adresse d'une image quand elle change : durée longue "
                 "sans risque."},
        {"sec": "cache", "key": "ttl_untagged_hours", "type": "float", "min": 0,
         "max": 8760, "live": True, "label": "Durée de vie d'une image sans empreinte (heures)",
         "help": ""},
        {"sec": "cache", "key": "serve_stale_on_error", "type": "bool", "live": True,
         "label": "Emby en panne : afficher quand même les vignettes déjà vues", "help": ""},
        {"sec": "cache", "key": "dir", "type": "text", "live": False,
         "label": "Dossier du cache", "help": ""},
    ]},
    {"id": "security", "title": "Sécurité", "fields": [
        {"sec": "security", "key": "local_networks", "type": "nets", "live": True,
         "label": "Réseau local",
         "help": "Adresses autorisées pour l'administration (Emby et cette page). "
                 "Ex. 192.168.1.0/24, 127.0.0.1/32"},
        {"sec": "security", "key": "allowed_networks", "type": "nets", "live": True,
         "label": "Seules adresses autorisées (vide = toutes)", "help": ""},
        {"sec": "security", "key": "denied_networks", "type": "nets", "live": True,
         "label": "Adresses toujours refusées", "help": ""},
        {"sec": "security", "key": "blocklist_known_attackers", "type": "bool", "live": True,
         "label": "Bloquer les réseaux malveillants connus (FireHOL niveau 1 : Spamhaus "
                  "DROP, DShield, abuse.ch…)", "help": ""},
        {"sec": "security", "key": "blocklist_recent_attacks", "type": "bool", "live": True,
         "label": "Bloquer les adresses qui ont attaqué ces dernières 48 h (FireHOL "
                  "niveau 2 : blocklist.de, DShield, GreenSnow)", "help": ""},
        {"sec": "security", "key": "blocklist_datacenters", "type": "bool", "live": True,
         "label": "Bloquer les hébergeurs et serveurs loués (DigitalOcean, Google Cloud, "
                  "AWS, Azure, OVH…)",
         "help": "D'où viennent presque tous les robots. Bloque aussi un VPN payant ou "
                 "Safari avec le Relais privé iCloud : ajoute alors l'adresse aux "
                 "exceptions ci-dessous."},
        {"sec": "security", "key": "blocklist_urls", "type": "urls", "live": True,
         "label": "Autres listes d'adresses à bloquer (adresses des listes)",
         "help": "Une liste par adresse https://, séparées par des espaces ; une "
                 "adresse IP ou un réseau par ligne dans la liste."},
        {"sec": "security", "key": "blocklist_exceptions", "type": "nets", "live": True,
         "label": "Adresses jamais bloquées par les listes",
         "help": "ex. l'adresse d'un VPN que tu utilises ; le réseau local n'est "
                 "jamais bloqué."},
        {"sec": "security", "key": "trusted_proxies", "type": "nets", "live": True,
         "label": "Relais HTTPS de confiance (proxy inverse devant ce proxy)",
         "help": "Adresse du relais vue par le proxy, ex. 127.0.0.1/32, 192.168.1.123/32"},
        {"sec": "security", "key": "require_relay", "type": "bool", "live": True,
         "label": "Refuser les connexions d'Internet qui ne passent pas par le relais",
         "help": "Sinon elles contourneraient son HTTPS. Le réseau local reste accepté."},
        {"sec": "security", "key": "admin_from_internet", "type": "choice",
         "choices": ["NONE", "VIEW", "FULL"], "live": True,
         "choice_labels": ["Interdite", "Lecture seule (tableau de bord visible)",
                           "Autorisée (lecture et modifications)"],
         "label": "Administration d'Emby depuis Internet",
         "help": "Interdite : tout le tableau de bord d'Emby est refusé depuis Internet "
                 "(réglages, utilisateurs, lectures en cours, journaux…) ; un compte "
                 "administrateur peut quand même regarder. Lecture seule : le tableau "
                 "de bord s'affiche, aucune modification. Le réseau local n'est "
                 "jamais limité."},
        {"sec": "security", "key": "require_login", "type": "bool", "live": True,
         "label": "Depuis Internet, connexion Emby obligatoire pour tout le reste",
         "help": "Sans connexion Emby valable, un visiteur d'Internet n'a accès qu'à ce "
                 "qui sert à se connecter (page de connexion, interface web, infos "
                 "publiques du serveur). Tout le reste est refusé ; une adresse qui "
                 "accumule les refus sans se connecter est bannie. Le réseau local "
                 "n'est pas concerné."},
        {"sec": "security", "key": "ban_scanners", "type": "bool", "live": True,
         "label": "Bannir aussitôt les robots qui cherchent des failles",
         "help": "Une adresse d'Internet qui demande .env, wp-config, .git, .php… "
                 "(fichiers qui n'existent jamais sur Emby) est bannie dès sa "
                 "première tentative, pour la durée de bannissement ci-dessous."},
        {"sec": "security", "key": "login_max_failures", "type": "int", "min": 1,
         "max": 100, "live": True, "label": "Mots de passe faux avant bannissement",
         "help": ""},
        {"sec": "security", "key": "login_window_minutes", "type": "float", "min": 1,
         "max": 1440, "live": True, "label": "… sur une durée de (minutes)", "help": ""},
        {"sec": "security", "key": "ban_minutes", "type": "float", "min": 1,
         "max": 525600, "live": True, "label": "Durée du bannissement (minutes)",
         "help": "Pour les mots de passe faux. Les robots sont bannis "
                 "définitivement (seul le bouton Débannir les libère)."},
        {"sec": "security", "key": "rate_per_second", "type": "float", "min": 0,
         "max": 100000, "live": True, "label": "Requêtes par seconde par adresse (0 = sans limite)",
         "help": "Une page d'accueil Emby charge facilement 100 vignettes d'un coup."},
        {"sec": "security", "key": "rate_burst", "type": "float", "min": 1,
         "max": 100000, "live": True, "label": "Pointe autorisée (requêtes)", "help": ""},
    ]},
    {"id": "devtrust", "title": "Double authentification des comptes Emby", "fields": [
        {"sec": "security", "key": "device_validation", "type": "bool", "live": True,
         "label": "Exiger un code à 6 chiffres depuis un appareil inconnu",
         "help": "À sa première connexion, l'utilisateur voit sur la page du proxy un QR "
                 "code à scanner avec Google Authenticator. Ensuite, depuis un appareil "
                 "inconnu, le code à 6 chiffres est exigé : sur la page du proxy dans un "
                 "navigateur, ou collé à la fin du mot de passe dans une appli (télé, "
                 "téléphone). Les appareils déjà enregistrés dans Emby au moment de "
                 "l'activation restent autorisés. Nécessite la clé API Emby. Suivi : "
                 "onglet Sécurité."},
        {"sec": "security", "key": "device_validation_days", "type": "int", "min": 1,
         "max": 3650, "live": True,
         "label": "Un appareil validé n'est plus interrogé pendant (jours)",
         "help": "180 = 6 mois. Passé ce délai, le code est redemandé une fois."},
        {"sec": "security", "key": "device_validation_local", "type": "bool",
         "live": True, "label": "Exiger aussi le code sur le réseau local",
         "help": "Décoché : un appareil qui se connecte depuis le réseau de la maison "
                 "est validé d'office."},
    ]},
    {"id": "downloads", "title": "Téléchargements", "fields": [
        {"sec": "security", "key": "max_downloads_per_user", "type": "int", "min": 0,
         "max": 1000, "live": True,
         "label": "Téléchargements simultanés par compte (0 = sans limite)",
         "help": "Nombre de films qu'un même compte peut télécharger en même temps "
                 "(bouton Télécharger d'Emby, téléchargements des applis). Au-delà, "
                 "le téléchargement suivant est refusé jusqu'à la fin d'un autre. "
                 "La lecture n'est pas concernée."},
        {"sec": "security", "key": "download_quota_period", "type": "choice",
         "choices": ["DAILY", "WEEKLY", "MONTHLY"], "live": True,
         "choice_labels": ["par jour", "par semaine (du lundi au dimanche)",
                           "par mois"],
         "label": "Quota de téléchargement : période",
         "help": "Le compteur de chaque compte repart de zéro au début de chaque "
                 "période. Suivi : onglet Sécurité, « Téléchargements de la période »."},
        {"sec": "security", "key": "download_quota_count", "type": "int", "min": 0,
         "max": 100000, "live": True,
         "label": "Quota : nombre de films par période (0 = sans limite)",
         "help": "Un film téléchargé plusieurs fois, ou repris après une coupure, "
                 "ne compte qu'une fois dans la période."},
        {"sec": "security", "key": "download_quota_gb", "type": "float", "min": 0,
         "max": 1000000, "live": True,
         "label": "Quota : volume en Go par période (0 = sans limite)",
         "help": "Volume réellement envoyé. Une fois le volume atteint, les "
                 "téléchargements suivants sont refusés ; celui qui est en cours "
                 "se termine. Les deux quotas peuvent être utilisés ensemble."},
    ]},
    {"id": "activity", "title": "Activité et journaux", "fields": [
        {"sec": "activity", "key": "enabled", "type": "bool", "live": False,
         "label": "Suivre l'activité des utilisateurs", "help": ""},
        {"sec": "activity", "key": "record_searches", "type": "bool", "live": True,
         "label": "Enregistrer les recherches tapées", "help": ""},
        {"sec": "activity", "key": "idle_minutes", "type": "float", "min": 1,
         "max": 1440, "live": True, "label": "Inactif après (minutes)", "help": ""},
        {"sec": "activity", "key": "keep_hours", "type": "float", "min": 1,
         "max": 8760, "live": True, "label": "Garder un utilisateur parti (heures)",
         "help": ""},
        {"sec": "activity", "key": "log_days", "type": "float", "min": 0, "max": 3650,
         "live": True, "label": "Effacer les journaux après (jours, 0 = jamais)",
         "help": ""},
        {"sec": "activity", "key": "log_file", "type": "text", "live": False,
         "label": "Journal d'activité (fichier, vide = aucun)", "help": ""},
        {"sec": "activity", "key": "security_log_file", "type": "text", "live": False,
         "label": "Journal de sécurité (fichier)", "help": ""},
    ]},
    {"id": "status", "title": "Page d'administration", "fields": [
        {"sec": "status", "key": "port", "type": "int", "min": 1, "max": 65535,
         "live": False, "label": "Port de cette page",
         "help": "À part du port des utilisateurs. Ne jamais le rediriger sur la box."},
        {"sec": "status", "key": "host", "type": "text", "live": False,
         "label": "Adresse d'écoute de cette page",
         "help": "Vide = la même que le proxy ; 127.0.0.1 = seulement depuis cette machine."},
        {"sec": "status", "key": "session_hours", "type": "float", "min": 0.1,
         "max": 720, "live": True, "label": "Durée d'une connexion (heures)", "help": ""},
        {"sec": "status", "key": "allow_internet", "type": "bool", "live": True,
         "label": "Accessible depuis Internet (déconseillé)", "help": ""},
    ]},
    {"id": "alerts", "title": "Alertes par mail",
     "action": {"label": "Envoyer un mail de test", "endpoint": "alerts/test"},
     "fields": [
        {"sec": "alerts", "key": "enabled", "type": "bool", "live": True,
         "label": "Envoyer des alertes par mail", "help": ""},
        {"sec": "alerts", "key": "smtp_host", "type": "text", "live": True,
         "label": "Serveur d'envoi (SMTP)",
         "help": "ex. smtp.gmail.com, smtp-mail.outlook.com, smtp.free.fr, smtp.orange.fr"},
        {"sec": "alerts", "key": "smtp_port", "type": "int", "min": 1, "max": 65535,
         "live": True, "label": "Port", "help": "587 (STARTTLS) ou 465 (SSL)"},
        {"sec": "alerts", "key": "smtp_security", "type": "choice",
         "choices": ["STARTTLS", "SSL", "AUCUNE"], "live": True,
         "label": "Chiffrement", "help": ""},
        {"sec": "alerts", "key": "smtp_user", "type": "text", "live": True,
         "label": "Identifiant du compte mail", "help": ""},
        {"sec": "alerts", "key": "smtp_password", "type": "secret", "live": True,
         "label": "Mot de passe du compte mail",
         "help": "Chiffré dans le fichier. Gmail / Outlook : mot de passe d'application."},
        {"sec": "alerts", "key": "from_addr", "type": "email", "live": True,
         "label": "Expéditeur", "help": "Vide = l'identifiant du compte"},
        {"sec": "alerts", "key": "to_addrs", "type": "emails", "live": True,
         "label": "Destinataires", "help": "Séparés par des virgules"},
        {"sec": "alerts", "key": "batch_minutes", "type": "float", "min": 0.1,
         "max": 1440, "live": True, "label": "Regrouper les alertes sur (minutes)",
         "help": "Un seul mail pour toutes les alertes de cette durée ; 30 mails par "
                 "heure au plus."},
     ] + [{"sec": "alerts", "key": k, "type": "bool", "live": True,
           "label": "Alerte : " + lbl, "help": ""} for k, lbl in ALERT_KINDS_LIST]},
    {"id": "quotas", "title": "Quotas de lecture", "fields": [
        {"sec": "quotas", "key": "enabled", "type": "bool", "live": True,
         "label": "Activer les quotas de lecture par utilisateur",
         "help": "Réglages et suivi : onglet Quotas. Nécessite la clé API Emby."},
        {"sec": "quotas", "key": "message_delivery", "type": "choice",
         "choices": ["API", "DIRECT"], "live": True,
         "label": "Envoi des messages et coupures de quota",
         "help": "API : Emby s'en charge. DIRECT : le proxy écrit lui-même dans la "
                 "connexion en direct (WebSocket) de l'appli les messages "
                 "d'information, les avertissements avant la coupure et l'arrêt du "
                 "film, sans passer par l'API d'Emby ; un appareil qui n'est pas "
                 "connecté par le proxy les reçoit quand même par l'API."},
        {"sec": "quotas", "key": "file", "type": "text", "live": False,
         "label": "Fichier des réglages de quotas", "help": ""},
        {"sec": "quotas", "key": "db_file", "type": "text", "live": False,
         "label": "Base des compteurs", "help": ""},
    ]},
    {"id": "log", "title": "Journal technique", "fields": [
        {"sec": "log", "key": "file", "type": "text", "live": False,
         "label": "Fichier", "help": ""},
        {"sec": "log", "key": "level", "type": "choice",
         "choices": ["DEBUG", "INFO", "WARNING", "ERROR"], "live": False,
         "label": "Niveau de détail", "help": ""},
    ]},
]
SCHEMA_FIELDS = {"%s.%s" % (f["sec"], f["key"]): f
                 for grp in CONFIG_SCHEMA for f in grp["fields"]}
# attributs de Settings recopies a chaud apres un enregistrement
LIVE_ATTRS = ("upstream", "api_key", "cache_max", "item_max", "ttl_tagged",
              "ttl_untagged", "serve_stale", "allowed", "denied", "local",
              "block_admin", "admin_mode", "login_max", "login_window", "ban_seconds", "rate",
              "burst", "max_downloads", "dl_period", "dl_count", "dl_gb", "trusted", "require_relay", "activity_idle_minutes",
              "activity_keep_hours", "log_days", "record_searches",
              "status_internet", "session_hours", "alerts", "quotas_enabled",
              "language", "forward_ip", "landing_page", "quota_delivery",
              "ban_scanners", "require_login", "device_validation",
              "device_validation_days", "device_validation_local", "blocklist_sel", "blocklist_exceptions")
RESTART_ATTRS = ("listen_port", "listen_host", "tls_cert", "tls_key", "cache_dir",
                 "activity_enabled", "activity_log", "security_log", "status_port",
                 "status_host", "log_file", "log_level", "quotas_file", "quotas_db")


def raw_values(path):
    """Valeurs du fichier, telles qu'ecrites (avec les valeurs par defaut)."""
    cp = configparser.ConfigParser()
    cp.read_dict(DEFAULTS)
    if Path(path).exists():
        cp.read_string(read_ini_text(path))
    return {k: cp[f["sec"]].get(f["key"], "") for k, f in SCHEMA_FIELDS.items()}


def validate_field(f, value):
    """-> (valeur a ecrire, erreur ou "")."""
    v = str(value if value is not None else "").strip()
    t = f["type"]
    if "\n" in v or "\r" in v or len(v) > 500:
        return None, "valeur trop longue ou sur plusieurs lignes"
    if t == "bool":
        return ("true" if str(value).lower() in ("1", "true", "on", "yes", "oui")
                else "false"), ""
    if t in ("int", "float"):
        try:
            n = int(v) if t == "int" else float(v.replace(",", "."))
        except ValueError:
            return None, "nombre attendu"
        if not (f.get("min", -1e18) <= n <= f.get("max", 1e18)):
            return None, "entre %s et %s" % (f.get("min"), f.get("max"))
        return (str(n) if t == "int" else ("%g" % n)), ""
    if t == "url":
        u = normalize_upstream(v)
        return (u, "") if u else (None, "adresse invalide, ex. http://192.168.1.234:8096")
    if t == "nets":
        try:
            nets = _nets(v)
        except ValueError:
            return None, "liste d'adresses invalide, ex. 192.168.1.0/24, 127.0.0.1/32"
        return ", ".join(str(n) for n in nets), ""
    if t == "urls":
        urls = [x for x in re.split(r"[,\s]+", v) if x]
        bad = [x for x in urls if not re.match(r"^https?://[^\s;#]+$", x, re.I)]
        return (" ".join(urls), "") if not bad else (
            None, "adresse de liste invalide (https://...) : " + bad[0][:60])
    if t == "choice":
        return (v.upper(), "") if v.upper() in f["choices"] else (None, "choix invalide")
    if t == "email":
        return (v, "") if (not v or _EMAIL_RE.match(v)) else (None, "adresse mail invalide")
    if t == "emails":
        lst = [x.strip() for x in re.split(r"[,;]", v) if x.strip()]
        bad = [x for x in lst if not _EMAIL_RE.match(x)]
        return (", ".join(lst), "") if not bad else (None, "adresse invalide : " + bad[0])
    if t == "secret":
        return (v, "") if not re.search(r"[\s;#]", v) else (None, "caracteres interdits")
    if re.search(r"[;#]", v):
        return None, "caracteres ; et # interdits"
    return v, ""


def port_free(host, port):
    """Le port est-il libre ? (avant de l'accepter, pour ne pas casser le proxy)"""
    import socket as _s
    fam = _s.AF_INET6 if ":" in (host or "") else _s.AF_INET
    sock = _s.socket(fam, _s.SOCK_STREAM)
    try:
        if os.name != "nt":
            # comme le serveur lui-meme : les connexions qui finissent juste de
            # se fermer (TIME_WAIT) n'empechent pas de reprendre le port
            sock.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
        sock.bind((host or "0.0.0.0", int(port)))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def lan_address():
    """Adresse de cette machine sur le reseau local (pour afficher les liens)."""
    import socket as _s
    sock = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))         # aucun paquet n'est envoye
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


# =====================================================================
#  CACHE DISQUE DES VIGNETTES
# =====================================================================
# /Items/123/Images/Primary, /emby/Users/x/Images/Primary/0, /Persons/Nom/Images/...
IMAGE_RE = re.compile(r"^/[A-Za-z]+/[^/]+/Images/[A-Za-z]+(?:/\d+)?/?$", re.I)
_PREFIX_RE = re.compile(r"^/(?:emby|mediabrowser)(?=/|$)", re.I)


def norm_path(path):
    """Forme canonique d'une adresse, telle qu'Emby la comprendra : barres
    doublees ou inversees, segments "." et "..", ";parametres", espaces en
    fin de segment et prefixes /emby ou /mediabrowser retires. Toutes les
    regles de securite et de suivi portent sur cette forme : on ne peut pas
    les contourner en ecrivant //emby/System/... ou /mediabrowser/...."""
    p = path or "/"
    # adresse encodee plusieurs fois (%252e%252e = ..) : decodee jusqu'a ce
    # qu'elle ne change plus, pour que les controles voient sa vraie forme
    for _ in range(4):
        q = unquote(p)
        if q == p:
            break
        p = q
    p = p.replace("\\", "/")
    segs = [seg.split(";", 1)[0].strip() for seg in p.split("/")]
    p = posixpath.normpath("/" + "/".join(x for x in segs if x))
    if p.startswith("//"):
        p = "/" + p.lstrip("/")
    while True:
        q = _PREFIX_RE.sub("", p, count=1) or "/"
        if q == p:
            return p
        p = q
# Parametres qui identifient l'utilisateur, pas l'image : hors de la clef.
_AUTH_PARAMS = {"api_key", "apikey", "x-emby-token", "x-mediabrowser-token",
                "x-emby-authorization", "x-emby-client", "x-emby-device-name",
                "x-emby-device-id", "x-emby-client-version", "x-emby-language"}


def cache_key(path, query_string):
    """Clef stable d'une image : chemin sans /emby, parametres tries, sans
    jeton d'acces. Deux utilisateurs qui voient la meme affiche partagent
    donc la meme entree."""
    p = path.lower()
    if p.startswith("/emby/"):
        p = p[5:]
    params = sorted((k.lower(), v) for k, v in parse_qsl(query_string,
                                                         keep_blank_values=True)
                    if k.lower() not in _AUTH_PARAMS)
    return p.rstrip("/") + "?" + urlencode(params)


def is_tagged(query_string):
    return any(k.lower() == "tag" and v for k, v in parse_qsl(query_string))


class DiskCache:
    """Fichiers <sha256>.bin + <sha256>.json, repartis en sous-dossiers.
    Index en memoire (taille, dernier acces) pour l'eviction LRU."""

    def __init__(self, root, max_bytes):
        self.root = Path(root)
        self.max_bytes = max_bytes
        self.index = {}             # hash -> [taille, dernier acces]
        self.total = 0
        self._lock = threading.Lock()
        self.root.mkdir(parents=True, exist_ok=True)
        self._load()

    def _paths(self, h):
        d = self.root / h[:2] / h[2:4]
        return d / (h + ".bin"), d / (h + ".json")

    @staticmethod
    def hash(key):
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def _load(self):
        for meta in self.root.glob("*/*/*.json"):
            h = meta.stem
            body = meta.with_suffix(".bin")
            try:
                st = body.stat()
            except OSError:
                meta.unlink(missing_ok=True)
                continue
            self.index[h] = [st.st_size, st.st_mtime]
            self.total += st.st_size
        for tmp in self.root.glob("*/*/*.tmp"):     # ecritures interrompues
            tmp.unlink(missing_ok=True)

    def get(self, key):
        """-> (meta, octets) ou None. Lecture disque : appeler hors boucle."""
        h = self.hash(key)
        if h not in self.index:
            return None
        body_p, meta_p = self._paths(h)
        try:
            meta = json.loads(meta_p.read_text(encoding="utf-8"))
            body = body_p.read_bytes()
        except (OSError, ValueError):
            self._drop(h)
            return None
        now = time.time()
        with self._lock:
            if h in self.index:
                self.index[h][1] = now
        try:
            os.utime(body_p, (now, now))        # survit a un redemarrage
        except OSError:
            pass
        return meta, body

    def put(self, key, body, meta):
        h = self.hash(key)
        body_p, meta_p = self._paths(h)
        body_p.parent.mkdir(parents=True, exist_ok=True)
        tmp_b = body_p.with_suffix(".bin.tmp")
        tmp_m = meta_p.with_suffix(".json.tmp")
        tmp_b.write_bytes(body)
        tmp_m.write_text(json.dumps(meta), encoding="utf-8")
        os.replace(tmp_b, body_p)
        os.replace(tmp_m, meta_p)
        with self._lock:
            old = self.index.get(h)
            if old:
                self.total -= old[0]
            self.index[h] = [len(body), time.time()]
            self.total += len(body)
        self._evict()

    def _drop(self, h):
        with self._lock:
            old = self.index.pop(h, None)
            if old:
                self.total -= old[0]
        for q in self._paths(h):
            try:
                q.unlink()
            except OSError:
                pass

    def _evict(self):
        if self.total <= self.max_bytes:
            return
        with self._lock:
            order = sorted(self.index.items(), key=lambda kv: kv[1][1])
        target = int(self.max_bytes * 0.9)      # marge : pas d'eviction a chaque ajout
        for h, _ in order:
            if self.total <= target:
                break
            self._drop(h)

    def clear(self):
        for h in list(self.index):
            self._drop(h)

    def stats(self):
        return {"entries": len(self.index), "bytes": self.total,
                "max_bytes": self.max_bytes}


# =====================================================================
#  SECURITE
# =====================================================================
# Administration d'Emby : refusee hors du reseau local.
ADMIN_MODES = ("NONE", "VIEW", "FULL")
ADMIN_NOTICE = {
    "NONE": "Depuis Internet, l'administration d'Emby est INTERDITE : on peut "
            "regarder normalement, le tableau de bord n'est accessible que depuis "
            "le réseau local.",
    "VIEW": "Depuis Internet, l'administration d'Emby est en LECTURE SEULE : le "
            "tableau de bord s'affiche, mais aucune modification n'est possible.",
}
# Tableau de bord d'Emby : donnees qu'il lit (refusees aux comptes
# administrateurs en mode "interdite" ; les applis ordinaires ne les lisent
# pas sans filtre).
DASH_RE = re.compile(r"^/(?:Sessions/?$|Users/?$|Users/Query"
                     r"|web/configurationpages|News/|Dashboard/)", re.I)
# Modifications reservees a l'administration (comptes administrateurs).
ADMIN_WRITE_RE = re.compile(r"^/(?:Users/[^/]+/?$|Items/[^/]+/?$|Items/[^/]+/Refresh"
                            r"|Items/[^/]+/(?:ContentType|MetadataEditor)|Items/RemoteSearch"
                            r"|Library/|Collections)", re.I)
ADMIN_RE = re.compile(
    r"^/(?:"
    r"System/(?:Configuration|Restart|Shutdown|Logs|ActivityLog)|"
    # WakeOnLanInfo : demande par les applis Android TV (reveil du serveur)
    # Devices/CameraUploads : envoi des photos depuis l'appli du telephone
    r"Startup|Plugins|Packages|ScheduledTasks|Environment|Auth/Keys|"
    r"Devices(?!/CameraUploads)|"
    r"Library/(?:VirtualFolders|Refresh|Media/Updated)|Notifications/Admin|"
    r"LiveTv/(?:TunerHosts|ListingProviders)|Users/New|Users/[^/]+/Policy|"
    # (Branding/Configuration n'y est pas : texte de la page de connexion,
    # public, demande par les applis iPhone / Android avant meme le login)
    r"Encoding|Backup"
    r")(?![A-Za-z0-9])", re.I)
# Recherches de failles des robots d'Internet : fichiers qui n'existent jamais
# sur Emby (configuration d'autres logiciels, sauvegardes, scripts PHP...).
SCANNER_RE = re.compile(
    r"(?:^|/)\.(?:env|git|svn|hg|bzr|aws|ssh|docker|vscode|idea|htaccess|htpasswd|config|"
    r"ds_store|npmrc|travis|circleci|well-known/acme-challenge/\.\.)(?:$|[/.~])"
    r"|(?:^|/)wp-(?:admin|login|config|content|includes|json|cron)"
    # fichiers de cles de services en ligne (Google, Firebase, AWS...)
    r"|(?:^|/)(?:[\w.-]*credentials?[\w.-]*|firebase[\w.-]*|[\w.-]*adminsdk[\w.-]*|"
    r"(?:google|gcp|gcloud|aws|service[-_]?account)[\w.-]*|key(?:file)?)\.json$"
    r"|\.(?:php\d?|phtml|asp|aspx|ashx|jsp|jspx|cgi|bak|old|orig|save|swp|sql|"
    r"sqlite|tgz|rar|7z|pem|key|env)$"
    r"|(?:^|/)(?:phpmyadmin|myadmin|pma|cgi-bin|actuator|boaform|hnap1|xmlrpc|"
    r"solr|telescope|_profiler|server-status|owa|autodiscover|"
    r"vendor/(?:composer|phpunit)|storage/logs|web\.config|"
    r"(?:credentials|secrets|dump|backup)\.(?:json|txt|xml|zip|tar|gz))(?:$|/)",
    re.I)
# Ce qu'un visiteur d'Internet pas encore connecte peut demander : de quoi
# afficher la page de connexion et se connecter. Rien d'autre.
PUBLIC_RE = re.compile(
    r"^/(?:$|web(?:/.*)?$|favicon\.ico$|robots\.txt$"
    r"|System/Info/Public/?$|System/Ping/?$"
    r"|Users/Public/?$|Users/AuthenticateByName/?$|Users/[^/]+/Authenticate/?$"
    r"|Users/[^/]+/Images/[A-Za-z]+(?:/\d+)?/?$"       # avatars de la page de connexion
    r"|__gate(?:/api)?/?$"                              # double authentification
    r"|__client/status/?$"                              # appli Emby Proxy (cle verifiee)
    r"|Branding/(?:Configuration|Css(?:\.css)?)/?$)", re.I)
# dans les parametres : API REST de WordPress par l'adresse racine
SCANNER_QS_RE = re.compile(r"(?:^|&)rest_route=", re.I)
# Reinitialisation du mot de passe par code PIN : Emby ne l'accepte que du
# reseau local ; derriere le proxy il pourrait croire qu'Internet est local.
FORGOT_RE = re.compile(r"^/Users/ForgotPassword(?:/|$)", re.I)
LOGIN_RE = re.compile(r"^/Users/(?:AuthenticateByName|[^/]+/Authenticate)/?$", re.I)


# Bannissement definitif (robots) : jamais leve tout seul, seulement par le
# bouton Debannir de la page d'administration.
PERMANENT_BAN = 253402300799.0          # 31/12/9999


def is_permanent(until):
    return until >= PERMANENT_BAN - 1


_LIST_ENTRY = re.compile(r"^\s*([0-9A-Fa-f:.]+(?:/\d{1,3})?)")


class Blocklists:
    """Listes publiques d'adresses a bloquer : telechargees, gardees sur disque
    (le proxy les a des le demarrage, meme sans Internet), mises a jour toutes
    les 6 h. Recherche par dichotomie (quelques microsecondes par requete).
    Jamais le reseau local, les relais de confiance ni les exceptions."""
    REFRESH = 6 * 3600
    MAX_BYTES = 30 * 1024 * 1024

    def __init__(self, folder):
        self.folder = Path(folder)
        self.sel = {}                # nom -> adresse de la liste
        self.exceptions = []
        self.keep_out = []           # reseau local, relais : jamais bloques
        self.tables = {}             # nom -> {4: (debuts, fins), 6: (...)}
        self.status = {}             # nom -> {count, updated, error}
        self._lock = threading.Lock()

    # -- reglages --------------------------------------------------------
    def configure(self, cfg):
        self.sel = dict(cfg.blocklist_sel)
        self.exceptions = list(cfg.blocklist_exceptions)
        self.keep_out = list(cfg.local) + list(cfg.trusted)
        with self._lock:
            for name in [n for n in self.tables if n not in self.sel]:
                del self.tables[name]
        # rien n'est lu ici : les listes sont chargees apres le demarrage,
        # en arriere-plan (load_missing), le proxy repond deja

    def load_missing(self):
        """Listes choisies pas encore en memoire : relues depuis le disque
        (dans un fil a part, jamais pendant le demarrage)."""
        for name in list(self.sel):
            if name not in self.tables:
                self._load_cache(name)

    def _file(self, name):
        return self.folder / ("%s.txt" % hashlib.sha256(
            self.sel.get(name, name).encode()).hexdigest()[:16])

    def _load_cache(self, name):
        f = self._file(name)
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        self._install(name, text, f.stat().st_mtime, "")

    # -- lecture d'une liste ------------------------------------------------
    def parse(self, text):
        nets = {4: [], 6: []}
        for line in text.splitlines():
            m = _LIST_ENTRY.match(line)
            if not m or line.lstrip().startswith(("#", ";", "//")):
                continue
            try:
                n = ipaddress.ip_network(m.group(1), strict=False)
            except ValueError:
                continue
            if n.prefixlen < (8 if n.version == 4 else 16):
                continue                        # trop large : erreur de liste
            if n.is_private or n.is_loopback or n.is_link_local or n.is_multicast \
                    or n.is_reserved or n.is_unspecified:
                continue
            if any(n.version == k.version and n.overlaps(k) for k in self.keep_out):
                continue
            nets[n.version].append((int(n.network_address), int(n.broadcast_address)))
        tables = {}
        for v, ranges in nets.items():
            ranges.sort()
            merged = []
            for a, b in ranges:
                if merged and a <= merged[-1][1] + 1:
                    if b > merged[-1][1]:
                        merged[-1][1] = b
                else:
                    merged.append([a, b])
            tables[v] = ([a for a, _ in merged], [b for _, b in merged])
        tables["n"] = len(nets[4]) + len(nets[6])     # reseaux retenus
        return tables

    def _install(self, name, text, when, error):
        tables = self.parse(text)
        count = tables.pop("n")
        with self._lock:
            self.tables[name] = tables
            self.status[name] = {"count": count, "updated": int(when), "error": error}

    # -- recherche ------------------------------------------------------------
    def match(self, ip):
        """-> nom de la liste qui contient l'adresse, ou "" """
        if not self.tables:
            return ""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        if a.is_private or a.is_reserved or a.is_loopback or a.is_link_local:
            return ""                      # jamais une adresse non publique
        if any(a in n for n in self.exceptions) or any(a in n for n in self.keep_out):
            return ""
        x = int(a)
        for name, tables in list(self.tables.items()):
            starts, ends = tables.get(a.version, ((), ()))
            i = bisect.bisect_right(starts, x) - 1
            if i >= 0 and x <= ends[i]:
                return name
        return ""

    # -- mise a jour -----------------------------------------------------------
    async def refresh(self, session, force=False):
        now = time.time()
        for name, url in list(self.sel.items()):
            st = self.status.get(name) or {}
            if not force and st.get("updated") and now - st["updated"] < self.REFRESH \
                    and not st.get("error"):
                continue
            try:
                async with session.get(url, timeout=ClientTimeout(total=90),
                                       headers={"User-Agent": "EmbyProxy/" + __version__,
                                                "Accept-Encoding": "gzip"}) as r:
                    if r.status != 200:
                        raise ValueError("la liste a repondu %d" % r.status)
                    raw = bytearray()                # jusqu'au bout (pas un seul morceau)
                    async for chunk in r.content.iter_chunked(65536):
                        raw += chunk
                        if len(raw) > self.MAX_BYTES:
                            raise ValueError("liste trop grosse")
                # la session du proxy ne decompresse pas (reponses d'Emby
                # transmises telles quelles) : GitHub envoie la liste en gzip
                text = _decode(bytes(raw), r.headers.get("Content-Encoding")).decode(
                    "utf-8", "replace")
                tables = await asyncio.get_running_loop().run_in_executor(
                    None, self.parse, text)
                if not tables["n"] and \
                        (self.status.get(name) or {}).get("count"):
                    raise ValueError("liste recue vide : l'ancienne est gardee")
                await asyncio.get_running_loop().run_in_executor(
                    None, self._install, name, text, time.time(), "")
                try:
                    self.folder.mkdir(parents=True, exist_ok=True)
                    f = self._file(name)
                    tmp = str(f) + ".tmp"
                    Path(tmp).write_text(text, encoding="utf-8")
                    os.replace(tmp, f)
                except OSError as exc:
                    log.warning("liste de blocage %s : ecriture impossible : %s", name, exc)
                log.info("liste de blocage %s : %d reseaux", name,
                         self.status[name]["count"])
            except (ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
                st = dict(self.status.get(name) or {"count": 0, "updated": 0})
                st["error"] = str(exc)[:200] or exc.__class__.__name__
                st["tried"] = int(time.time())
                self.status[name] = st
                log.warning("liste de blocage %s : mise a jour impossible : %s", name, exc)

    def snapshot(self):
        labels = {n: lbl for n, _k, lbl, _u in BUILTIN_BLOCKLISTS}
        out = []
        for name, url in self.sel.items():
            st = self.status.get(name) or {}
            out.append({"name": name, "label": labels.get(name, url), "url": url,
                        "count": st.get("count", 0), "updated": st.get("updated", 0),
                        "error": st.get("error", "")})
        return out


class BanTable(dict):
    """Adresses bannies -> fin du bannissement. Note chaque changement pour
    l'ecrire sur disque (emby_bans.json)."""
    dirty = False

    def __setitem__(self, k, v):
        super().__setitem__(k, v)
        self.dirty = True

    def __delitem__(self, k):
        super().__delitem__(k)
        self.dirty = True

    def pop(self, k, *default):
        if k in self:
            self.dirty = True
        return super().pop(k, *default)

    def clear(self):
        super().clear()
        self.dirty = True

    def update(self, *a, **kw):
        super().update(*a, **kw)
        self.dirty = True


class Guard:
    """Etat de securite partage : bannissements, compteurs, debits."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.failures = {}          # ip -> deque d'horodatages
        self.banned = BanTable()    # ip -> fin du bannissement
        self.blocklists = None      # listes d'adresses a bloquer (Blocklists)
        self.buckets = {}           # ip -> [jetons, horodatage]
        self.blocked = 0

    @staticmethod
    def _in(ip, nets):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in nets)

    def is_local(self, ip):
        return self._in(ip, self.cfg.local)

    @staticmethod
    def key(ip):
        """Unite de bannissement et de debit : l'adresse IPv4, ou le bloc /64
        en IPv6 (un abonne en a des milliards : sinon il change d'adresse a
        chaque essai et echappe au bannissement)."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        if a.version == 6:
            if a.ipv4_mapped:                  # ::ffff:1.2.3.4 = une IPv4
                return str(a.ipv4_mapped)
            return str(ipaddress.ip_network("%s/64" % a, strict=False))
        return str(a)

    def client_ip(self, request):
        ip = request.remote or ""
        if self.cfg.trusted and self._in(ip, self.cfg.trusted):
            fwd = request.headers.get("X-Forwarded-For", "")
            # on remonte la chaine depuis la droite jusqu'a la 1re adresse
            # qui n'est pas un proxy de confiance
            for part in reversed([x.strip() for x in fwd.split(",") if x.strip()]):
                if not self._in(part, self.cfg.trusted):
                    return part
        return ip

    def check(self, ip, path):
        """-> None si autorise, sinon (statut, message)."""
        now = time.time()
        k = self.key(ip)
        until = self.banned.get(k)
        if until:
            if until > now:
                return 403, ("Adresse bannie." if is_permanent(until)
                             else "Adresse bannie temporairement.")
            self.banned.pop(k, None)
        if self.cfg.denied and self._in(ip, self.cfg.denied):
            return 403, "Adresse refusee."
        if self.blocklists is not None and not self.is_local(ip) \
                and self.blocklists.match(ip):
            return 403, "Adresse sur une liste de blocage."
        if self.cfg.allowed and not self._in(ip, self.cfg.allowed):
            return 403, "Adresse non autorisee."
        if self.cfg.block_admin and ADMIN_RE.match(path) and not self.is_local(ip):
            return 403, "Administration d'Emby interdite depuis Internet."
        if self.cfg.rate > 0:
            tok, last = self.buckets.get(k, (self.cfg.burst, now))
            tok = min(self.cfg.burst, tok + (now - last) * self.cfg.rate)
            if tok < 1:
                self.buckets[k] = [tok, now]
                return 429, "Trop de requetes, ralentis."
            self.buckets[k] = [tok - 1, now]
            if len(self.buckets) > 20000:          # menage des IP inactives
                for k in [k for k, v in self.buckets.items() if now - v[1] > 60]:
                    del self.buckets[k]
        return None

    def login_result(self, ip, ok):
        """-> True si cet echec vient de declencher un bannissement."""
        k = self.key(ip)
        if ok:
            self.failures.pop(k, None)
            return False
        now = time.time()
        if len(self.failures) > 10000:           # menage : echecs trop anciens
            for x in [x for x, d in self.failures.items()
                      if not d or now - d[-1] > self.cfg.login_window]:
                del self.failures[x]
        if len(self.banned) > 10000:
            for x in [x for x, t in self.banned.items() if t <= now]:
                del self.banned[x]
        q = self.failures.setdefault(k, deque())
        q.append(now)
        while q and now - q[0] > self.cfg.login_window:
            q.popleft()
        if len(q) >= self.cfg.login_max:
            self.banned[k] = now + self.cfg.ban_seconds
            self.failures.pop(k, None)
            log.warning("bannissement de %s pour %d min (%d mots de passe faux)",
                        k, self.cfg.ban_seconds / 60, self.cfg.login_max)
            return True
        return False

    def unban(self, ip):
        k = self.key(ip) if "/" not in ip else ip
        self.failures.pop(k, None)
        return self.banned.pop(k, None) is not None

    def active_bans(self):
        now = time.time()
        return {ip: int(t - now) for ip, t in list(self.banned.items()) if t > now}


def prune_jsonl(path, days):
    """Efface d'un journal JSON (une ligne par evenement, clef "date") les
    lignes de plus de `days` jours ; fait de meme pour sa copie .1."""
    if not path or days <= 0:
        return 0
    cutoff = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - days * 86400))
    removed = 0
    for p in (Path(path), Path(str(path) + ".1")):
        if not p.exists():
            continue
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
            keep = []
            for ln in lines:
                try:
                    if json.loads(ln).get("date", "") >= cutoff:
                        keep.append(ln)
                except ValueError:
                    continue
            removed += len(lines) - len(keep)
            if not keep:
                p.unlink()
            elif len(keep) != len(lines):
                tmp = p.with_suffix(p.suffix + ".tmp")
                tmp.write_text("\n".join(keep) + "\n", encoding="utf-8")
                os.replace(tmp, p)
        except OSError as exc:
            log.warning("nettoyage de %s impossible : %s", p, exc)
    return removed


class SecurityLog:
    """Connexions (reussies ou non), bannissements et refus. Garde en memoire
    les derniers evenements, les ecrit sur disque et les relit au demarrage."""
    LABELS = {"login_ok": "Connexion reussie", "login_fail": "Mot de passe faux",
              "ban": "Adresse bannie", "unban": "Adresse debannie",
              "refused": "Acces refuse", "status_ok": "Connexion a la page d'etat",
              "status_fail": "Mot de passe faux (page d'etat)",
              "config": "Configuration modifiee",
              "config_fail": "Configuration refusee",
              "logs": "Journaux effaces"}

    def __init__(self, path, max_mb=20):
        self.path = path
        self.max_bytes = int(max_mb * 1024 * 1024)
        self.events = deque(maxlen=3000)
        self._lock = threading.Lock()
        self.on_event = None
        if path and Path(path).exists():
            try:
                for ln in Path(path).read_text(encoding="utf-8").splitlines()[-3000:]:
                    try:
                        e = json.loads(ln)
                        e["t"] = time.mktime(time.strptime(e["date"], "%Y-%m-%d %H:%M:%S"))
                        self.events.append(e)
                    except (ValueError, KeyError):
                        continue
            except OSError:
                pass

    def add(self, kind, ip, local=False, user="", client="", device="", detail="",
            ban_key="", merge_key=""):
        now = time.time()
        e = {"date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
             "type": kind, "ip": ip, "local": bool(local), "user": (user or "")[:100],
             "client": (client or "")[:100], "device": (device or "")[:100],
             "detail": (detail or "")[:300]}
        if ban_key:
            e["ban_key"] = ban_key
        if kind == "refused" and self.events:
            last = self.events[-1]          # rafales de refus : une seule ligne
            same = last["detail"] == e["detail"] or (
                merge_key and last.get("merge_key") == merge_key)
            if last["type"] == "refused" and last["ip"] == ip and same and \
                    now - last["t"] < 60:
                last["count"] = last.get("count", 1) + 1
                last["t"] = now
                last["detail"] = e["detail"]        # derniere adresse demandee
                return last
        if merge_key:
            e["merge_key"] = merge_key
        line = json.dumps(e, ensure_ascii=False)
        e["t"] = now
        self.events.append(e)
        if self.on_event:
            try:
                self.on_event(e)
            except Exception:
                log.exception("alerte")
        if self.path:
            try:
                with self._lock:
                    p = Path(self.path)
                    if p.exists() and p.stat().st_size > self.max_bytes:
                        os.replace(p, p.with_suffix(p.suffix + ".1"))
                    with open(p, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
            except OSError:
                pass
        return e

    def restore_bans(self, guard, ban_seconds):
        """Un redemarrage du proxy ne doit pas lever les bannissements."""
        now = time.time()
        for e in list(self.events):
            if e.get("type") == "ban" and str(e.get("detail", "")).startswith("robot"):
                # robot : banni pour toujours (meme bannissement ancien)
                guard.banned[e.get("ban_key") or guard.key(e["ip"])] = PERMANENT_BAN
            elif e.get("type") == "ban" and e["t"] + ban_seconds > now:
                guard.banned[e.get("ban_key") or guard.key(e["ip"])] = e["t"] + ban_seconds
            elif e.get("type") == "unban":
                guard.banned.pop(e.get("ban_key") or guard.key(e["ip"]), None)

    def snapshot(self, guard):
        now = time.time()
        day = [e for e in list(self.events) if now - e["t"] < 86400]
        fails = {}
        for e in day:
            if e["type"] in ("login_fail", "status_fail"):
                fails[e["ip"]] = fails.get(e["ip"], 0) + 1
        return {
            "counts": {"login_ok": sum(e["type"] == "login_ok" for e in day),
                       "login_fail": sum(e["type"] == "login_fail" for e in day),
                       "ban": sum(e["type"] == "ban" for e in day),
                       "refused": sum(e.get("count", 1) for e in day
                                      if e["type"] == "refused")},
            "top_fail_ips": sorted(fails.items(), key=lambda kv: -kv[1])[:10],
            "bans": [{"ip": ip, "remaining_s": r} for ip, r in
                     sorted(guard.active_bans().items(), key=lambda kv: -kv[1])],
            "events": [{"t": int(e["t"]), "type": e["type"],
                        "label": self.LABELS.get(e["type"], e["type"]),
                        "ip": e["ip"], "local": e.get("local", False),
                        "user": e.get("user", ""), "client": e.get("client", ""),
                        "device": e.get("device", ""), "detail": e.get("detail", ""),
                        "count": e.get("count", 1)}
                       for e in list(self.events)[-1000:][::-1]],
            "ban_seconds": 0,
        }


# =====================================================================
#  ACTIVITE DES UTILISATEURS
# =====================================================================
# Toutes les requetes passent par le proxy : il sait qui navigue ou, ce qui
# est lu, recherche, ajoute aux favoris, supprime... Les noms des films sont
# appris dans les reponses d'Emby elles-memes (fiche ouverte, connexion,
# bibliotheques) et, au besoin, demandes a Emby avec la cle API des reglages
# ou le jeton de l'utilisateur.
_HEX = r"[0-9a-fA-F]{32}|\d+"
_P = r"^/"                 # adresses deja normalisees (norm_path)
RE_ITEM = re.compile(_P + r"Users/(?P<uid>%s)/Items/(?P<item>%s)/?$" % (_HEX, _HEX), re.I)
RE_ITEMS = re.compile(_P + r"(?:Users/(?P<uid>%s)/)?Items/?$" % _HEX, re.I)
RE_VIEWS = re.compile(_P + r"Users/(?P<uid>%s)/Views/?$" % _HEX, re.I)
RE_USER = re.compile(_P + r"Users/(?P<uid>%s)/?$" % _HEX, re.I)
RE_SEASONS = re.compile(_P + r"Shows/(?P<item>%s)/(?P<what>Seasons|Episodes)/?$" % _HEX, re.I)
RE_HINTS = re.compile(_P + r"Search/Hints/?$", re.I)
RE_PLAYING = re.compile(_P + r"Sessions/Playing(?:/(?P<what>Progress|Stopped|Ping))?/?$", re.I)
RE_STREAM = re.compile(_P + r"(?:Videos|Audio)/(?P<item>%s)/(?:stream|master|main|live|universal|original)" % _HEX, re.I)
RE_PBINFO = re.compile(_P + r"Items/(?P<item>%s)/PlaybackInfo/?$" % _HEX, re.I)
RE_DOWNLOAD = re.compile(_P + r"Items/(?P<item>%s)/(?:Download|File)/?$" % _HEX, re.I)
RE_FAV = re.compile(_P + r"Users/(?P<uid>%s)/FavoriteItems/(?P<item>%s)/?$" % (_HEX, _HEX), re.I)
RE_PLAYED = re.compile(_P + r"Users/(?P<uid>%s)/PlayedItems/(?P<item>%s)/?$" % (_HEX, _HEX), re.I)
RE_DELETE = re.compile(_P + r"Items/(?P<item>%s)/?$" % _HEX, re.I)
RE_LOGOUT = re.compile(_P + r"Sessions/Logout/?$", re.I)
RE_ANYUID = re.compile(_P + r"Users/(?P<uid>[0-9a-fA-F]{32})/", re.I)
_AUTH_KV = re.compile(r'(\w+)="([^"]*)"')
TICKS = 10_000_000
X = "\x00"            # remplace par le nom de l'element a l'affichage


_SECRET_QS = re.compile(r"(?i)((?:^|[?&;])(?:api_?key|x-emby-token|x-mediabrowser-token|"
                        r"x-emby-authorization|access_?token|token|pw|password|passwd)=)"
                        r"[^&;\s]*")


def redact(text):
    """Cles de session et mots de passe d'une adresse remplaces par ***."""
    return _SECRET_QS.sub(r"\1***", str(text or ""))


class Attempts:
    """Tentatives suspectes regroupees par adresse (IPv4, ou bloc /64 en IPv6) :
    robots, mots de passe faux, cles de session inventees, acces sans connexion,
    refus... avec ce qui a ete demande. Gardees sur disque (survivent au
    redemarrage) ; les 500 adresses les plus recentes."""
    CATS = ("robot", "password", "admin_password", "bad_key", "anon", "admin",
            "banned", "rate", "direct", "refused")
    MAX_KEYS, MAX_TRIED, MAX_USERS, MAX_IPS = 500, 40, 15, 8

    MAX_SEEN = 30

    def __init__(self, path):
        self.path = path
        self.items = {}
        self.pending_seen = {}      # adresse sans fiche -> ce qu'elle a vu (memoire)
        self._dirty = False
        self._saved = 0.0
        self._wlock = threading.Lock()
        if path and Path(path).exists():
            try:
                data = json.loads(Path(path).read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self.items = {k: v for k, v in data.items() if isinstance(v, dict)}
                for a in self.items.values():        # fichiers ecrits avant le masquage
                    for f in ("tried", "seen"):
                        if isinstance(a.get(f), dict):
                            a[f] = {redact(w): v for w, v in a[f].items()}
            except (OSError, ValueError):
                pass

    def record(self, key, ip, local, cat, what="", user="", agent="", now=None,
               uid="", keyhash=""):
        now = now or time.time()
        a = self.items.get(key)
        if a is None:
            if len(self.items) >= self.MAX_KEYS:
                oldest = min(self.items, key=lambda k: self.items[k].get("last", 0))
                del self.items[oldest]
            a = self.items[key] = {"ips": [], "local": bool(local), "first": now,
                                   "last": now, "total": 0, "cats": {}, "users": [],
                                   "agents": [], "tried": {}, "ban": "", "ok_user": "",
                                   "uids": [], "seen": {}}
            for t, w in self.pending_seen.pop(key, ()):   # vu avant la 1re tentative
                self._add_seen(a, w, t)
        a.setdefault("uids", [])
        if keyhash:
            ks = a.setdefault("keys", [])
            if keyhash not in ks:
                ks.append(keyhash)
                del ks[:-20]
        if uid and uid not in a["uids"]:
            a["uids"].append(uid)
            del a["uids"][:-10]
        a["last"] = now
        a["total"] += 1
        a["cats"][cat] = a["cats"].get(cat, 0) + 1
        for field, value, cap, size in (("ips", ip, self.MAX_IPS, 64),
                                         ("users", user, self.MAX_USERS, 64),
                                         ("agents", agent, 4, 120)):
            value = str(value or "")[:size]
            if value and value not in a[field]:
                a[field].append(value)
                del a[field][:-cap]
        what = redact(what)[:140]
        if what:
            tried = a["tried"]
            n = tried.pop(what, [0, now])[0] + 1
            tried[what] = [n, now]                  # le plus recent a la fin
            while len(tried) > self.MAX_TRIED:
                tried.pop(next(iter(tried)))
        self._changed(now)

    @classmethod
    def _add_seen(cls, a, what, t):
        seen = a.setdefault("seen", {})
        n = seen.pop(what, [0, t])[0] + 1
        seen[what] = [n, t]
        while len(seen) > cls.MAX_SEEN:
            seen.pop(next(iter(seen)))

    def saw(self, key, what, now=None):
        """Requete sans connexion LAISSEE PASSER (page de connexion, liste des
        comptes, infos du serveur...) : notee sur la fiche de l'adresse si elle
        en a une, sinon gardee en memoire une heure (au cas ou elle en aurait
        une ensuite)."""
        now = now or time.time()
        what = redact(what)[:160]
        a = self.items.get(key)
        if a is not None:
            self._add_seen(a, what, now)
            self._changed(now)
            return
        q = self.pending_seen.get(key)
        if q is None:
            if len(self.pending_seen) >= 5000:
                for k in [k for k, v in self.pending_seen.items()
                          if not v or now - v[-1][0] > 3600]:
                    del self.pending_seen[k]
                if len(self.pending_seen) >= 5000:
                    self.pending_seen.clear()
            q = self.pending_seen[key] = deque(maxlen=self.MAX_SEEN)
        while q and now - q[0][0] > 3600:
            q.popleft()
        q.append((now, what))

    def mark_ban(self, key, reason):
        a = self.items.get(key)
        if a is not None:
            a["ban"] = str(reason or "")[:200]
            a.pop("unbanned", None)
            self._changed()

    def unbanned(self, key):
        """Debannie a la main : ne pas la rebannir au prochain demarrage."""
        a = self.items.get(key)
        if a is not None:
            a["unbanned"] = True
            self._changed()

    def login_ok(self, key, user):
        a = self.items.get(key)
        if a is not None and user:
            a["ok_user"] = str(user)[:64]
            self._changed()

    def clear(self):
        self.items.clear()
        self._dirty = True
        self.flush()

    def snapshot(self, guard, limit=300):
        now = time.time()
        out = []
        for key, a in sorted(self.items.items(), key=lambda kv: -kv[1].get("last", 0)):
            banned = guard.banned.get(key, 0) - now
            out.append({
                "key": key, "ip": (a["ips"] or [key])[-1], "ips": a["ips"],
                "local": a["local"], "first": int(a["first"]), "last": int(a["last"]),
                "total": a["total"], "cats": a["cats"], "users": a["users"],
                "agents": a["agents"], "ban": a.get("ban", ""),
                "banned_s": int(banned) if banned > 0 else 0,
                "ok_user": a.get("ok_user", ""), "uids": a.get("uids", []),
                "keys_n": len(a.get("keys", [])),
                "seen": [{"what": w, "n": v[0], "t": int(v[1])}
                         for w, v in reversed(list(a.get("seen", {}).items()))],
                "tried": [{"what": w, "n": v[0], "t": int(v[1])}
                          for w, v in reversed(list(a["tried"].items()))]})
            if len(out) >= limit:
                break
        return {"attempts": out, "total": len(self.items)}

    # -- disque : ecrit au plus toutes les 15 s, hors de la boucle -------------
    def _changed(self, now=None):
        self._dirty = True
        if (now or time.time()) - self._saved >= 15:
            self.flush(background=True)

    def flush(self, background=False):
        if not background:                 # arret : attendre l'ecriture en cours
            t = getattr(self, "_writer", None)
            if t is not None and t.is_alive():
                t.join(10)
        if not self.path or not self._dirty:
            return
        self._dirty = False
        self._saved = time.time()
        text = json.dumps(self.items, ensure_ascii=False)

        def write():
            with self._wlock:
                try:
                    tmp = str(self.path) + ".tmp"
                    Path(tmp).write_text(text, encoding="utf-8")
                    os.replace(tmp, self.path)
                except OSError as exc:
                    log.warning("tentatives : ecriture impossible : %s", exc)
        if background:
            self._writer = threading.Thread(target=write, daemon=True)
            self._writer.start()
        else:
            write()


# Raisons de transcodage d'Emby : ce qu'elles obligent a convertir
# (ContainerBitrateExceedsLimit n'en fait pas partie : Emby copie souvent la
# video telle quelle dans ce cas, seul le conteneur change)
_VIDEO_REASONS = re.compile(r"^(?:Video|RefFrames|Anamorphic|Interlaced|UnknownVideo|"
                            r"Subtitle)", re.I)
_AUDIO_REASONS = re.compile(r"^(?:Audio|SecondaryAudio|UnknownAudio)", re.I)


def transcode_label(video_copied, audio_copied, vcodec="", acodec=""):
    """Ce qu'Emby fait de la video et du son, en clair."""
    vc = " (\u2192 %s)" % vcodec if vcodec else ""
    ac = " (\u2192 %s)" % acodec if acodec else ""
    if video_copied and audio_copied:
        return "changement de conteneur (vid\u00e9o et son copi\u00e9s)"
    if audio_copied:
        return "vid\u00e9o transcod\u00e9e%s, son copi\u00e9" % vc
    if video_copied:
        return "son transcod\u00e9%s, vid\u00e9o copi\u00e9e" % ac
    return "vid\u00e9o%s et son%s transcod\u00e9s" % (vc, ac)


def _hms(seconds):
    s = int(max(0, seconds or 0))
    h, m, s = s // 3600, s % 3600 // 60, s % 60
    return "%d:%02d:%02d" % (h, m, s) if h else "%d:%02d" % (m, s)


class ItemInfo:
    """Noms des films, series, episodes et dossiers, par identifiant."""

    def __init__(self):
        self.items = {}            # id -> dict
        self.users = {}            # uid -> nom
        self.pending = {}          # id -> (auth) a resoudre
        self.pending_users = set()  # uid dont le nom est inconnu

    def learn(self, it):
        if not isinstance(it, dict) or not it.get("Id"):
            return
        self.items[str(it["Id"])] = {
            "name": it.get("Name") or "", "type": it.get("Type") or "",
            "year": it.get("ProductionYear"), "series": it.get("SeriesName") or "",
            "season": it.get("ParentIndexNumber"), "episode": it.get("IndexNumber"),
            "runtime": (it.get("RunTimeTicks") or 0) / TICKS,
            "collection": it.get("CollectionType") or ""}
        self.pending.pop(str(it["Id"]), None)

    def need(self, item_id, auth):
        """Nom inconnu : a demander a Emby (auth = (jeton, uid) du client)."""
        item_id = str(item_id or "")
        if item_id and item_id not in self.items and len(self.pending) < 5000:
            self.pending.setdefault(item_id, auth)

    def label(self, item_id):
        it = self.items.get(str(item_id or ""))
        if not it:
            return "element %s..." % str(item_id)[:8] if item_id else "?"
        if it["type"] == "Episode":
            code = ""
            if it["season"] is not None and it["episode"] is not None:
                code = " S%02dE%02d" % (it["season"], it["episode"])
            return "%s%s - %s" % (it["series"] or "?", code, it["name"])
        if it["type"] == "Season":
            return "%s - %s" % (it["series"] or "?", it["name"])
        if it["year"] and it["type"] in ("Movie", "Series", "Video", "MusicAlbum"):
            return "%s (%s)" % (it["name"], it["year"])
        return it["name"] or "?"

    def runtime(self, item_id):
        it = self.items.get(str(item_id or ""))
        return it["runtime"] if it else 0


class Client:
    """Une application connectee : navigateur, telephone, TV..."""

    def __init__(self, key):
        self.key = key
        self.user_id = ""
        self.user_name = ""
        self.client = ""
        self.device = ""
        self.device_id = ""
        self.version = ""
        self.ip = ""
        self.local = False
        self.user_agent = ""
        self.token = ""
        self.first_seen = self.last_seen = time.time()
        self.requests = 0
        self.bytes_out = 0
        self.location = ""          # derniere page parcourue
        self.location_item = None
        self.location_at = 0.0
        self.playing = None         # lecture en cours
        self.events = deque(maxlen=300)
        self.recent = deque(maxlen=80)   # dernieres requetes (diagnostic)


class Activity:
    def __init__(self, cfg, guard):
        self.cfg = cfg
        self.guard = guard
        self.info = ItemInfo()
        self.clients = {}
        self.feed = deque(maxlen=3000)
        self.token_user = {}        # jeton -> uid
        self.ip_recent = {}         # adresse -> requetes arrivees hors fiche
        self.log_path = cfg.activity_log
        self._log_lock = threading.Lock()
        self.on_delete = None
        self.on_play = None         # verification aupres d'Emby (posee par le proxy)
        self.on_admin = None        # compte administrateur ou non (pose par le proxy)
        self.on_login = None        # connexion reussie (pose par le proxy)

    # -- identification ------------------------------------------------
    @staticmethod
    def _auth_fields(request):
        """Champs d'identification envoyes par les applications Emby, dans
        l'en-tete X-Emby-Authorization ou dans l'adresse (client web)."""
        f = {}
        for name in ("X-Emby-Authorization", "Authorization"):
            raw = request.headers.get(name, "")
            if "Token=" in raw or "DeviceId=" in raw or "Client=" in raw:
                f.update({k.lower(): v[:200] for k, v in _AUTH_KV.findall(raw)})
        q = {k.lower(): v for k, v in request.query.items()}
        for src, dst in (("x-emby-client", "client"), ("x-emby-device-name", "device"),
                         ("x-emby-device-id", "deviceid"),
                         ("x-emby-client-version", "version"),
                         ("x-emby-token", "token"), ("api_key", "token"), ("apikey", "token"),
                         ("deviceid", "deviceid")):
            if q.get(src) and not f.get(dst):
                f[dst] = q[src]
        for h in ("X-Emby-Token", "X-MediaBrowser-Token"):
            if request.headers.get(h) and not f.get("token"):
                f["token"] = request.headers[h]
        for h, dst in (("X-Emby-Client", "client"), ("X-Emby-Device-Name", "device"),
                       ("X-Emby-Device-Id", "deviceid")):
            if request.headers.get(h) and not f.get(dst):
                f[dst] = request.headers[h]
        return {k: str(v)[:200] for k, v in f.items()}

    @staticmethod
    def _key(request, f, trusted):
        ip = request[CLIENT_IP]
        token = f.get("token", "") if trusted else ""
        th = hashlib.sha256(token.encode()).hexdigest()[:12] if token else ""
        ua = request.headers.get("User-Agent", "")
        if not trusted:
            return "anon:%s:%s" % (ip, hashlib.sha1(ua.encode()).hexdigest()[:8])
        if f.get("deviceid"):
            # appareil + jeton : un autre compte qui reprend le meme
            # identifiant d'appareil n'arrive pas dans cette fiche
            return "dev:%s:%s" % (f["deviceid"], th)
        if token:
            return "tok:" + th
        return "ip:%s:%s" % (ip, hashlib.sha1(ua.encode()).hexdigest()[:8])

    def peek(self, request):
        """Fiche DEJA existante ou ira cette requete si Emby l'accepte ; rien
        n'est cree ni compte (note a l'arrivee de la requete)."""
        return self.clients.get(self._key(request, self._auth_fields(request), True))

    def identify(self, request, trusted=True):
        """trusted = Emby a accepte la requete (jeton valable). Sinon les
        identifiants annonces (appareil, utilisateur) ne sont que des
        pretentions : la requete est rangee a part, par adresse IP, sans
        jamais toucher a la fiche d'un vrai utilisateur."""
        ip = request[CLIENT_IP]
        f = self._auth_fields(request)
        token = f.get("token", "") if trusted else ""
        key = self._key(request, f, trusted)
        c = self.clients.get(key)
        if c is None:
            if len(self.clients) > 2000:
                self._forget_old(force=True)
            c = self.clients[key] = Client(key)
        now = time.time()
        c.last_seen = now
        c.requests += 1
        c.ip = ip
        c.local = self.guard.is_local(ip)
        c.user_agent = request.headers.get("User-Agent", "")[:200] or c.user_agent
        c.client = f.get("client") or c.client
        c.device = f.get("device") or c.device
        c.device_id = f.get("deviceid") or c.device_id
        c.version = f.get("version") or c.version
        if not trusted:
            return c
        if token:
            c.token = token
        if token and token in self.token_user:
            # la cle de session appartient au compte qui s'est connecte avec : un
            # administrateur qui ouvre la fiche d'un autre utilisateur
            # (/Users/<autre>/...) reste lui-meme
            c.user_id = self.token_user[token]
        else:
            uid = f.get("userid", "")
            m = RE_ANYUID.match(npath(request))
            if m:
                uid = m.group("uid")
            if uid:
                c.user_id = uid.lower()
                if token:
                    if len(self.token_user) > 20000:
                        self.token_user.clear()
                    self.token_user[token] = c.user_id
        if c.user_id and not c.user_name:
            c.user_name = self.info.users.get(c.user_id, "")
            if not c.user_name and len(self.info.pending_users) < 1000:
                self.info.pending_users.add(c.user_id)
        return c

    def _rekey(self, c, key):
        if key == c.key:
            return
        old = self.clients.pop(c.key, None)
        if key in self.clients:                   # fiche deja ouverte : on fusionne
            dst = self.clients[key]
            for ev in c.events:
                ev["client"] = key
                dst.events.append(ev)
            dst.user_id, dst.user_name = c.user_id, c.user_name
            return
        for ev in c.events:
            ev["client"] = key
        c.key = key
        self.clients[key] = old or c

    def _forget_old(self, force=False):
        limit = time.time() - self.cfg.activity_keep_hours * 3600
        for k in [k for k, c in self.clients.items() if c.last_seen < limit]:
            del self.clients[k]
        if force and len(self.clients) > 2000:
            for k, _ in sorted(self.clients.items(),
                               key=lambda kv: kv[1].last_seen)[:500]:
                del self.clients[k]

    # -- evenements ----------------------------------------------------
    def event(self, c, kind, text, item=None, merge=60, term=""):
        """Ajoute un evenement ; le meme repete dans la minute est fusionne."""
        now = time.time()
        if c.events:
            last = c.events[-1]
            if last["kind"] == kind and last["text"] == text and \
                    last["item"] == item and now - last["t"] < merge:
                last["t"] = now
                return last
            # une recherche tapee lettre par lettre ne garde que le dernier mot
            if kind == "search" and last["kind"] == "search" and \
                    now - last["t"] < 8 and (term.startswith(last["term"][:-1])
                                             or last["term"].startswith(term[:-1])):
                last.update(text=text, term=term, t=now)
                return last
        if item:
            self.info.need(item, (c.token, c.user_id))
        ev = {"t": now, "kind": kind, "text": text, "item": item,
              "client": c.key, "term": term}
        c.events.append(ev)
        self.feed.append(ev)
        self._write_log(c, ev)
        return ev

    def render(self, text, item):
        return text.replace(X, self.info.label(item)) if X in text else text

    def _write_log(self, c, ev):
        if not self.log_path:
            return
        line = json.dumps({
            "date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ev["t"])),
            "utilisateur": c.user_name or c.user_id or "?", "appli": c.client,
            "appareil": c.device, "ip": c.ip, "type": ev["kind"],
            "action": self.render(ev["text"], ev["item"]), "element": ev["item"]},
            ensure_ascii=False)
        try:
            with self._log_lock:
                p = Path(self.log_path)
                if p.exists() and p.stat().st_size > self.cfg.activity_log_max:
                    os.replace(p, p.with_suffix(p.suffix + ".1"))
                with open(p, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
        except OSError:
            pass

    def browse(self, c, text, item=None):
        c.location, c.location_item, c.location_at = text, item, time.time()
        self.event(c, "browse", text, item)

    # -- lecture des requetes ------------------------------------------
    def before(self, c, request, body_json):
        """Ce que la requete dit, avant meme la reponse d'Emby.
        -> liste d'actions a confirmer selon le statut de la reponse."""
        p, m, q = npath(request), request.method, request.query
        todo = []
        term = q.get("SearchTerm") or q.get("searchTerm")
        if term and m == "GET" and (RE_ITEMS.match(p) or RE_HINTS.match(p)):
            if not self.cfg.record_searches:
                return todo
            term = term.strip()[:120]
            self.event(c, "search", "Recherche : \u00ab %s \u00bb" % term, term=term)
            return todo
        if m == "GET":
            mt = RE_ITEM.match(p)
            if mt:
                todo.append(("open", mt.group("item")))
                return todo
            if RE_VIEWS.match(p):
                self.browse(c, "Accueil")
                return todo
            mt = RE_SEASONS.match(p)
            if mt:
                what = "Saisons" if mt.group("what").lower() == "seasons" else "Episodes"
                todo.append(("show", (what, mt.group("item"), q.get("SeasonId"))))
                return todo
            mt = RE_ITEMS.match(p)
            if mt and q.get("ParentId") and q.get("StartIndex", "0") in ("0", ""):
                bits = []
                for key, lbl in (("IncludeItemTypes", ""), ("Genres", "genre "),
                                 ("GenreIds", "genre "), ("Years", "annee "),
                                 ("Filters", ""), ("SortBy", "tri ")):
                    if q.get(key):
                        bits.append(lbl + q[key])
                todo.append(("folder", (q["ParentId"], ", ".join(bits))))
                return todo
            mt = RE_STREAM.match(p)
            if mt:
                todo.append(("stream", (mt.group("item"), dict(q))))
                return todo
            mt = RE_DOWNLOAD.match(p)
            if mt:
                todo.append(("download", mt.group("item")))
                return todo
        mt = RE_PBINFO.match(p)
        if mt and m in ("GET", "POST"):
            todo.append(("pbinfo", mt.group("item")))
            return todo
        mt = RE_PLAYING.match(p)
        if mt and m == "POST":
            todo.append(("playing", ((mt.group("what") or "start").lower(),
                                     body_json or {})))
            return todo
        mt = RE_FAV.match(p)
        if mt and m in ("POST", "DELETE"):
            todo.append(("fav", (m == "POST", mt.group("item"))))
            return todo
        mt = RE_PLAYED.match(p)
        if mt and m in ("POST", "DELETE"):
            todo.append(("played", (m == "POST", mt.group("item"))))
            return todo
        if m == "DELETE":
            mt = RE_DELETE.match(p)
            if mt:
                todo.append(("delete", mt.group("item")))
                return todo
        if m == "POST" and LOGIN_RE.match(p):
            user = (body_json or {}).get("Username") or (body_json or {}).get("Name") or ""
            todo.append(("login", user))
        elif m == "POST" and RE_LOGOUT.match(p):
            todo.append(("logout", None))
        return todo

    def after(self, c, todo, status):
        """Confirme les actions selon la reponse d'Emby."""
        ok = status < 400
        for kind, arg in todo:
            if kind == "open" and ok:
                self.browse(c, "Fiche : " + X, arg)
            elif kind == "show" and ok:
                what, show, season = arg
                self.browse(c, "%s de %s" % (what, X), season or show)
            elif kind == "folder" and ok:
                folder, bits = arg
                self.browse(c, "Parcourt : %s%s" % (X, " (%s)" % bits if bits
                                                    else ""), folder)
            elif kind == "pbinfo" and not ok:
                self.event(c, "refused", "Demande de lecture : %s → erreur Emby HTTP %d"
                           % (X, status), arg, merge=5)
            elif kind == "stream" and not ok:
                self.event(c, "refused", "Video refusee par Emby (HTTP %d) : %s"
                           % (status, X), arg[0], merge=5)
            elif kind == "stream" and ok:
                item, q = arg
                if not c.playing or c.playing["item"] != item:
                    # flux prepare par Emby (HLS...) : conversion OU simple
                    # changement de conteneur ; le detail est demande a Emby
                    mode = "flux Emby HLS" if q.get("VideoCodec") and \
                        q.get("Static", "").lower() != "true" else "direct"
                    self._start_play(c, item, mode, 0, False)
            elif kind == "download" and ok:
                self.event(c, "download", "Telecharge : " + X, arg)
            elif kind == "playing" and ok:
                self._playing(c, *arg)
            elif kind == "fav" and ok:
                add, item = arg
                self.event(c, "fav", ("Ajoute aux favoris : " if add else
                                      "Retire des favoris : ") + X,
                           item)
            elif kind == "played" and ok:
                seen, item = arg
                self.event(c, "played", ("Marque vu : " if seen else
                                         "Marque non vu : ") + X,
                           item)
            elif kind == "delete":
                self.event(c, "delete", ("SUPPRESSION : " if ok else
                                         "Suppression refusee : ") + X, arg)
                if ok and self.on_delete:
                    self.on_delete(c, arg)
            elif kind == "login":
                if ok:
                    self.event(c, "login", "Connexion reussie (%s)" % (arg or c.user_name))
                elif status in (401, 403):
                    self.event(c, "badpass", "Mot de passe faux pour %s" % (arg or "?"),
                               merge=0)
            elif kind == "logout" and ok:
                c.playing = None
                self.event(c, "logout", "Deconnexion")

    def end_play(self, c):
        """Fin d'une lecture constatee aupres d'Emby (l'appli n'a pas envoye son
        compte rendu d'arret, ou pas par le proxy)."""
        pl = c.playing
        if not pl:
            return
        c.playing = None
        dur = self.info.runtime(pl["item"])
        pos = pl.get("pos") or 0
        if dur and (pos >= dur * 0.9 or dur - pos < 300):
            self.event(c, "stop", "Fin de lecture : %s" % X, pl["item"])
        else:
            self.event(c, "stop", "Arret : %s a %s%s" % (
                X, _hms(pos), " / %s" % _hms(dur) if dur else ""), pl["item"])

    def _start_play(self, c, item, mode, pos, paused):
        self.info.need(item, (c.token, c.user_id))
        c.playing = {"item": item, "mode": mode, "pos": pos, "paused": paused,
                     "started": time.time(), "updated": time.time()}
        self.event(c, "play", "Lecture : %s (%s)" % (X, mode), item, merge=600)
        if self.on_play:
            self.on_play(c, item)

    def _playing(self, c, what, body):
        item = str(body.get("ItemId") or (c.playing or {}).get("item") or "")
        pos = (body.get("PositionTicks") or 0) / TICKS
        mode = {"DirectPlay": "lecture directe", "DirectStream": "flux direct",
                "Transcode": "flux Emby HLS"}.get(body.get("PlayMethod"), "")
        if what == "start" and c.playing and c.playing["item"] == item:
            # flux deja vu : on complete seulement (mode exact, position)
            if c.playing.get("real"):           # detail donne par Emby : garde
                mode = c.playing["mode"]
            c.playing.update(mode=mode or c.playing["mode"], pos=pos,
                             paused=bool(body.get("IsPaused")), updated=time.time())
            return
        if what == "start" or not c.playing or c.playing["item"] != item:
            if what == "stopped":
                self.event(c, "stop", "Arret : %s a %s" % (X, _hms(pos)), item)
                c.playing = None
                return
            self._start_play(c, item, mode or "?", pos, bool(body.get("IsPaused")))
            return
        pl = c.playing
        if mode and not pl.get("real"):        # detail donne par Emby : garde
            pl["mode"] = mode
        if what == "stopped":
            dur = self.info.runtime(item)
            self.event(c, "stop", "Arret : %s a %s%s" % (
                X, _hms(pos),
                " / %s" % _hms(dur) if dur else ""), item)
            c.playing = None
            return
        if body.get("IsPaused") is not None and bool(body["IsPaused"]) != pl["paused"]:
            pl["paused"] = bool(body["IsPaused"])
            self.event(c, "pause", ("Pause : " if pl["paused"] else "Reprise : ")
                       + X, item, merge=5)
        pl["pos"] = pos or pl["pos"]
        pl["updated"] = time.time()

    # -- noms appris dans les reponses d'Emby ----------------------------
    def wants_body(self, request):
        p = npath(request)
        return request.method == "GET" and bool(
            RE_ITEM.match(p) or RE_VIEWS.match(p) or RE_USER.match(p)
            or RE_SEASONS.match(p)) or (request.method == "POST"
                                         and bool(LOGIN_RE.match(p))) \
            or (request.method in ("GET", "POST") and bool(RE_PBINFO.match(p)))

    @staticmethod
    def _pb_summary(data):
        """Reponse d'Emby a une demande de lecture -> (refusee ?, resume)."""
        if data.get("ErrorCode"):
            return True, "REFUSEE par Emby : %s" % data["ErrorCode"]
        sources = data.get("MediaSources") or []
        if not sources:
            return True, "REFUSEE par Emby : aucune source"
        s = sources[0]
        bits = []
        for k in ("Container",):
            if s.get(k):
                bits.append(str(s[k]))
        if s.get("Bitrate"):
            bits.append("%.1f Mb/s" % (s["Bitrate"] / 1e6))
        info = (" [%s]" % ", ".join(bits)) if bits else ""
        if s.get("SupportsDirectPlay"):
            return False, "lecture directe" + info
        if s.get("SupportsDirectStream"):
            return False, "flux direct" + info
        if s.get("TranscodingUrl"):
            q = {k.lower(): v for k, v in
                 parse_qsl(urlsplit(s["TranscodingUrl"]).query)}
            why = q.get("transcodereasons", "")
            reasons = [r for r in why.split(",") if r]
            # formats du film compares a ceux que l'appareil accepte (donnes
            # par Emby dans l'adresse du flux) : copie possible ou conversion
            streams = s.get("MediaStreams") or []
            vs = next((m for m in streams if m.get("Type") == "Video"), None)
            aidx = q.get("audiostreamindex", s.get("DefaultAudioStreamIndex"))
            auds = [m for m in streams if m.get("Type") == "Audio"]
            au = next((m for m in auds if str(m.get("Index")) == str(aidx)),
                      auds[0] if auds else None)

            def refused(stream, key):
                ok = [x.strip().lower() for x in q.get(key, "").split(",") if x.strip()]
                codec = str((stream or {}).get("Codec") or "").lower()
                return bool(ok and codec and codec not in ok)
            video = any(_VIDEO_REASONS.match(r) for r in reasons) or \
                refused(vs, "videocodec")
            audio = any(_AUDIO_REASONS.match(r) for r in reasons) or \
                refused(au, "audiocodec")
            label = "pr\u00e9vu : " + transcode_label(not video, not audio)
            return False, label + (" \u2014 raisons : %s" % why if why else "") + info
        return True, "REFUSEE par Emby : ni lecture directe ni transcodage possible" + info

    def learn_response(self, c, request, data):
        p = npath(request)
        mt = RE_PBINFO.match(p)
        if mt:
            if isinstance(data, dict):
                bad, txt = self._pb_summary(data)
                self.event(c, "refused" if bad else "play",
                           "Demande de lecture : %s → %s" % (X, txt),
                           mt.group("item"), merge=5)
            return
        if LOGIN_RE.match(p) and isinstance(data, dict):
            u = data.get("User") or {}
            if u.get("Id"):
                uid = str(u["Id"]).lower()
                self.info.users[uid] = u.get("Name") or ""
                if isinstance(u.get("Policy"), dict) and self.on_admin:
                    self.on_admin(uid, bool(u["Policy"].get("IsAdministrator")))
                if isinstance(u.get("Policy"), dict) and self.on_login:
                    self.on_login(c, uid, bool(u["Policy"].get("IsAdministrator")))
                c.user_id, c.user_name = uid, u.get("Name") or c.user_name
                if data.get("AccessToken"):
                    self.token_user[data["AccessToken"]] = uid
                    c.token = data["AccessToken"]
                    if c.device_id:            # la suite de la session arrivera
                        self._rekey(c, "dev:%s:%s" % (   # avec ce jeton
                            c.device_id,
                            hashlib.sha256(c.token.encode()).hexdigest()[:12]))
            return
        if RE_USER.match(p) and isinstance(data, dict) and data.get("Name"):
            uid = RE_USER.match(p).group("uid").lower()
            self.info.users[uid] = data["Name"]
            if isinstance(data.get("Policy"), dict) and self.on_admin:
                self.on_admin(uid, bool(data["Policy"].get("IsAdministrator")))
            if c.user_id == uid:
                c.user_name = data["Name"]
            return
        if isinstance(data, dict) and isinstance(data.get("Items"), list):
            for it in data["Items"]:
                self.info.learn(it)
        elif isinstance(data, dict):
            self.info.learn(data)

    # -- etat pour la page web -----------------------------------------
    def snapshot(self, limit_events=40):
        now = time.time()
        idle = self.cfg.activity_idle_minutes * 60
        self._forget_old()
        out = []
        for c in sorted(self.clients.values(), key=lambda x: -x.last_seen):
            if not c.user_id and not c.events:
                continue                   # robots, sondes, pages publiques
            pl = None
            if c.playing and now - c.playing["updated"] < 600:
                p = c.playing
                pos = p["pos"] + (0 if p["paused"] else now - p["updated"])
                dur = self.info.runtime(p["item"])
                pl = {"title": self.info.label(p["item"]), "mode": p["mode"],
                      "paused": p["paused"], "pos": _hms(min(pos, dur) if dur else pos),
                      "duration": _hms(dur) if dur else "",
                      "percent": round(100 * pos / dur, 1) if dur else None,
                      "since": int(now - p["started"])}
            out.append({
                "key": hashlib.sha256(str(c.key).encode()).hexdigest()[:12],
                "user": c.user_name or (c.user_id[:8] if c.user_id else "inconnu"),
                "uid": c.user_id or "", "dev_id": c.device_id or "",
                "client": c.client, "device": c.device, "version": c.version,
                "ip": c.ip, "local": c.local, "user_agent": c.user_agent,
                "first_seen": int(c.first_seen), "last_seen": int(c.last_seen),
                "idle_s": int(now - c.last_seen), "active": now - c.last_seen < idle,
                "requests": c.requests, "bytes_out": c.bytes_out,
                "location": self.render(c.location, c.location_item),
                "location_s": int(now - c.location_at)
                if c.location_at else None, "playing": pl,
                "events": [{"t": int(e["t"]), "kind": e["kind"],
                            "text": self.render(e["text"], e["item"])}
                           for e in list(c.events)[-limit_events:]][::-1],
                "recent": [{"t": round(r[0], 1), "m": r[1], "p": r[2], "s": r[3],
                            "ms": r[4]} for r in sorted(
                    list(c.recent) + list(self.ip_recent.get(
                        self.guard.key(c.ip), ()) if c.ip else ()),
                    key=lambda r: r[0])][::-1][:140]})
        feed = []
        for e in list(self.feed)[-300:][::-1]:
            c = self.clients.get(e["client"])
            feed.append({"t": int(e["t"]), "kind": e["kind"],
                         "text": self.render(e["text"], e["item"]),
                         "user": (c.user_name or c.user_id[:8] or "inconnu") if c else "?",
                         "device": ("%s - %s" % (c.client, c.device)).strip(" -")
                         if c else ""})
        return {"clients": out, "feed": feed, "now": int(now)}


# =====================================================================
#  ALERTES PAR MAIL
# =====================================================================
# Les evenements choisis dans l'onglet Configuration sont regroupes et
# envoyes par mail (un seul mail par lot, pour ne pas inonder la boite).
_EMAIL_RE = re.compile(r"^[^@\s,;<>\"']+@[^@\s,;<>\"']+\.[A-Za-z]{2,}$")


def send_mail(a, subject, text):
    """Envoie un mail avec les reglages a (dict). Leve une exception lisible."""
    import smtplib
    import ssl as _ssl
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid
    tos = [x.strip() for x in re.split(r"[,;]", a.get("to_addrs", "")) if x.strip()]
    if not a.get("smtp_host") or not tos:
        raise ValueError("serveur SMTP ou destinataire manquant")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = a.get("from_addr") or a.get("smtp_user") or "emby-proxy@localhost"
    msg["To"] = ", ".join(tos)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="emby-proxy")
    msg.set_content(text)
    ctx = _ssl.create_default_context()
    port = int(a.get("smtp_port") or 587)
    sec = (a.get("smtp_security") or "STARTTLS").upper()
    try:
        if sec == "SSL":
            s = smtplib.SMTP_SSL(a["smtp_host"], port, context=ctx, timeout=20)
        else:
            s = smtplib.SMTP(a["smtp_host"], port, timeout=20)
            s.ehlo()
            if sec == "STARTTLS":
                s.starttls(context=ctx)
                s.ehlo()
        with s:
            if a.get("smtp_user"):
                s.login(a["smtp_user"], a.get("smtp_password", ""))
            s.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise ValueError("identifiant ou mot de passe du compte mail refuse (Gmail, "
                         "Outlook : il faut un mot de passe d'application)")
    except smtplib.SMTPNotSupportedError:
        raise ValueError("le serveur ne propose pas STARTTLS : essaie SSL (port 465)")
    except (OSError, smtplib.SMTPException) as exc:
        raise ValueError("envoi impossible : %s" % (exc or exc.__class__.__name__))


class Alerts:
    """File d'alertes : regroupees, puis envoyees par mail en tache de fond."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.pending = []
        self.sent = deque(maxlen=200)     # horodatages des envois (limite/heure)
        self.last = {"ok": None, "t": 0, "error": ""}
        self._timer = None

    def enabled_for(self, kind):
        a = self.cfg.alerts
        return a.get("enabled") == "true" and a.get(kind) == "true"

    def add(self, kind, title, detail=""):
        if not self.enabled_for(kind):
            return
        self.pending.append((time.time(), title, str(detail)[:500]))
        if len(self.pending) > 500:
            self.pending = self.pending[-500:]
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return                          # pas dans la boucle : envoye au prochain lot
        if self._timer is None:
            delay = max(5.0, float(self.cfg.alerts.get("batch_minutes") or 2) * 60)
            self._timer = loop.call_later(delay, lambda: asyncio.ensure_future(
                self.flush()))

    async def flush(self):
        self._timer = None
        if not self.pending:
            return
        items, self.pending = self.pending, []
        lang = getattr(self.cfg, "language", "fr")
        items = [(t, tr(title, lang), tr(detail, lang)) for t, title, detail in items]
        now = time.time()
        while self.sent and now - self.sent[0] > 3600:
            self.sent.popleft()
        if len(self.sent) >= 30:            # garde-fou : 30 mails par heure
            log.warning("alertes : limite de 30 mails par heure atteinte, %d alerte(s) "
                        "non envoyee(s)", len(items))
            return
        titles = []
        for _, t, _ in items:
            if t not in titles:
                titles.append(t)
        subject = "[Emby Proxy] %s" % (titles[0] if len(titles) == 1 else
                                       "%d alertes : %s" % (len(items),
                                                            ", ".join(titles[:3])))
        if lang == "en":
            subject = "[Emby Proxy] %s" % (titles[0] if len(titles) == 1 else
                                           "%d alerts: %s" % (len(items),
                                                              ", ".join(titles[:3])))
        lines = [tr("Emby Proxy - %d alerte(s)" % len(items), lang), ""]
        for t, title, detail in items:
            lines.append("%s  %s" % (time.strftime("%d/%m %H:%M:%S", time.localtime(t)),
                                     title))
            if detail:
                lines.append("    " + detail)
        lines += ["", tr("Page d'administration : http://%s:%d/" % (
            lan_address(), self.cfg.status_port or self.cfg.listen_port), lang)]
        try:
            await asyncio.get_running_loop().run_in_executor(
                None, send_mail, dict(self.cfg.alerts), subject[:200], "\n".join(lines))
            self.sent.append(now)
            self.last = {"ok": True, "t": int(now), "error": ""}
            log.info("alertes : mail envoye (%d alerte(s))", len(items))
        except Exception as exc:
            self.last = {"ok": False, "t": int(now), "error": str(exc)}
            log.warning("alertes : %s", exc)


# =====================================================================
#  QUOTAS DE LECTURE PAR UTILISATEUR (moteur emby_quota integre)
# =====================================================================
# Le moteur emby_quota.py (comptage jour / semaine / mois, avertissements a
# l'ecran, coupure, bonus...) tourne dans un thread du proxy. Il utilise
# l'adresse d'Emby et la cle API du proxy (chiffree) : rien a regler deux
# fois. Ses reglages propres sont dans emby_quota.ini, edite depuis l'onglet
# Quotas de la page d'administration.
QUOTA_WEEKDAYS = ["0", "1", "2", "3", "4", "5", "6"]
QUOTA_WEEKDAY_LABELS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi",
                        "samedi", "dimanche"]
_KINDS = (("login", "À la connexion"), ("start", "Au début d'une lecture"),
          ("tooshort", "Titre trop long pour le quota restant"),
          ("warn", "Avertissement (palier)"), ("stop", "Préavis avant la coupure"),
          ("stopped", "Au moment de la coupure"))


def _qf(sec, key, label, typ, help="", **kw):
    d = {"sec": sec, "key": key, "label": label, "type": typ, "help": help}
    d.update(kw)
    return d


QUOTA_SCHEMA = [
    {"id": "q_quota", "title": "Quotas par défaut", "fields": [
        _qf("quota", "daily_minutes", "Minutes par jour", "optint",
            "Vide = jour non compté ; 0 = illimité", min=0, max=100000),
        _qf("quota", "weekly_minutes", "Minutes par semaine", "optint",
            "Vide = semaine non comptée ; 0 = illimité", min=0, max=100000),
        _qf("quota", "monthly_minutes", "Minutes par mois", "optint",
            "Vide = mois non compté ; 0 = illimité", min=0, max=1000000),
        _qf("quota", "reset_time", "Heure de remise à zéro", "hm", "ex. 04:00"),
        _qf("quota", "reset_weekday", "Jour de remise à zéro de la semaine", "choice",
            choices=QUOTA_WEEKDAYS, choice_labels=QUOTA_WEEKDAY_LABELS),
        _qf("quota", "reset_day", "Jour de remise à zéro du mois", "int", min=1, max=28),
        _qf("quota", "count_paused", "Compter le temps en pause", "bool"),
        _qf("quota", "count_concurrent_streams",
            "Deux lectures en même temps d'un même compte : additionner", "bool"),
        _qf("quota", "exempt_users", "Comptes jamais limités", "list",
            "Noms Emby séparés par des virgules ; leur temps n'est pas compté"),
        _qf("quota", "exempt_networks", "Réseaux jamais limités", "nets",
            "ATTENTION : y mettre le réseau de la maison désactive le quota à la maison"),
    ]},
    {"id": "q_when", "title": "Quand prévenir l'utilisateur", "fields": [
        _qf("enforcement", "warn_on_login", "Récapitulatif à la connexion", "bool"),
        _qf("enforcement", "greet_at_startup",
            "Saluer les sessions déjà ouvertes au démarrage", "bool"),
        _qf("enforcement", "login_idle_minutes",
            "Reconnexion après (minutes d'inactivité)", "int", min=1, max=1440),
        _qf("enforcement", "login_cooldown_enabled", "Anti-rebond du message d'accueil",
            "bool"),
        _qf("enforcement", "login_cooldown_minutes", "Anti-rebond (minutes)", "int",
            min=1, max=1440),
        _qf("enforcement", "warn_on_start", "Au début de chaque lecture", "bool"),
        _qf("enforcement", "warn_if_too_short",
            "Si le titre ne rentre pas dans le quota restant", "bool"),
        _qf("enforcement", "warn_at_percent", "Paliers en % du quota", "intlist",
            "ex. 50, 80, 90 ; vide = aucun"),
        _qf("enforcement", "warn_percent_scope", "Période des paliers en %", "choice",
            choices=["monthly", "weekly", "daily", "binding"],
            choice_labels=["mois", "semaine", "jour", "la plus contraignante"]),
        _qf("enforcement", "warn_at_minutes", "Paliers en minutes restantes", "intlist",
            "ex. 15, 5, 1 ; vide = aucun"),
        _qf("enforcement", "show_daily", "Afficher le jour dans le récapitulatif", "bool"),
        _qf("enforcement", "show_weekly", "Afficher la semaine dans le récapitulatif",
            "bool"),
        _qf("enforcement", "show_monthly", "Afficher le mois dans le récapitulatif",
            "bool"),
    ]},
    {"id": "q_cut", "title": "Coupure", "fields": [
        _qf("enforcement", "grace_seconds", "Délai avant l'arrêt du film (secondes)",
            "int", min=0, max=3600),
        _qf("enforcement", "escalation", "Si l'utilisateur relance malgré tout",
            "choice", choices=["none", "disable_user"],
            choice_labels=["seulement couper", "désactiver le compte Emby"]),
        _qf("enforcement", "escalation_after_restarts", "… après combien de relances",
            "int", min=1, max=100),
        _qf("enforcement", "escalation_minutes",
            "Durée de désactivation (minutes, 0 = jusqu'à la fin de la période)", "int",
            min=0, max=525600),
        _qf("daemon", "dry_run", "Mode à blanc : compter sans rien envoyer ni couper",
            "bool", "Pour roder pendant quelques jours"),
        _qf("daemon", "poll_interval", "Intervalle de comptage (secondes)", "int",
            min=5, max=3600),
        _qf("daemon", "language", "Langue des messages", "choice",
            choices=["fr", "en"], choice_labels=["français", "anglais"]),
    ]},
    {"id": "q_display", "title": "Affichage des messages", "fields": [
        _qf("enforcement", "message_route", "Méthode d'envoi", "choice",
            choices=["message", "command"], choice_labels=["Message", "Commande générale"],
            help="Si un appareil n'affiche rien, essaie l'autre"),
        _qf("enforcement", "message_timeout_seconds",
            "Durée d'affichage (secondes, 0 = jusqu'à fermeture)", "optint",
            min=0, max=3600),
        _qf("enforcement", "message_repeat_count", "Nombre d'affichages", "int",
            min=1, max=20),
        _qf("enforcement", "message_repeat_interval_seconds",
            "Délai entre deux affichages (secondes)", "float", min=0.5, max=600),
    ] + [f for kind, lbl in _KINDS for f in (
        _qf("enforcement", kind + "_timeout_seconds",
            "%s : durée (s, vide = générale)" % lbl, "optint", min=0, max=3600),
        _qf("enforcement", kind + "_repeat_count",
            "%s : nombre d'affichages (vide = général)" % lbl, "optint", min=1, max=20))]},
    {"id": "q_texts", "title": "Textes des messages", "preview": True, "fields": [
        f for kind, lbl in _KINDS for f in (
            _qf("enforcement", kind + "_header", "%s : titre" % lbl, "text"),
            _qf("enforcement", kind + "_text", "%s : texte" % lbl, "textarea",
                "Variables : %pseudo%, %bonjour%, %resume%, %tempsrestant%, "
                "%periode_phrase%, %reset%, %film%, %duree_film%, %restant_film%, %manque%, %delai%…"))]},
]
QUOTA_FIELDS = {"%s.%s" % (f["sec"], f["key"]): f
                for grp in QUOTA_SCHEMA for f in grp["fields"]}
_NAME_OK = re.compile(r"^[^=;#\[\]\r\n]{1,64}$")


def _quota_validate(f, value):
    """-> (valeur a ecrire ou None pour retirer la cle, erreur)."""
    v = "" if value is None else str(value).strip()
    t = f["type"]
    if t == "bool":
        return ("true" if v.lower() in ("1", "true", "on", "oui", "yes") else "false"), ""
    if t in ("int", "optint", "float"):
        if v == "":
            return (None, "") if t == "optint" else (None, "valeur obligatoire")
        try:
            n = float(v.replace(",", ".")) if t == "float" else int(v)
        except ValueError:
            return None, "nombre attendu"
        if not (f.get("min", -1e18) <= n <= f.get("max", 1e18)):
            return None, "entre %s et %s" % (f.get("min"), f.get("max"))
        return ("%g" % n if t == "float" else str(n)), ""
    if t == "hm":
        m = re.match(r"^(\d{1,2}):(\d{2})$", v)
        if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
            return None, "format HH:MM"
        return "%02d:%s" % (int(m.group(1)), m.group(2)), ""
    if t == "intlist":
        try:
            nums = [int(x) for x in re.split(r"[,\s;]+", v) if x]
        except ValueError:
            return None, "nombres separes par des virgules"
        return ", ".join(str(n) for n in nums), ""
    if t == "choice":
        return (v, "") if v in f["choices"] else (None, "choix invalide")
    if t == "nets":
        try:
            return ", ".join(str(n) for n in _nets(v)), ""
        except ValueError:
            return None, "ex. 192.168.1.0/24"
    if t == "list":
        names = [x.strip() for x in v.split(",") if x.strip()]
        if any(not _NAME_OK.match(n) for n in names):
            return None, "nom invalide"
        return ", ".join(names), ""
    if len(v) > 2000:
        return None, "trop long"
    return v, ""                 # text / textarea : emby_quota echappe lui-meme


class QuotaService:
    """Le moteur de quotas dans le proxy."""

    def __init__(self, pcfg):
        import emby_quota as eq          # module du meme dossier
        self.eq = eq
        self.pcfg = pcfg
        self.path = str(pcfg.quotas_file)
        self.qcfg = None
        self.store = None
        self.monitor = None
        self.thread = None
        self.error = ""
        self.notify = None               # alertes par mail (posee par le proxy)
        self.pusher = None               # envoi direct par WebSocket (proxy)
        self.stopper = None              # coupure directe par WebSocket (proxy)
        self._lock = threading.Lock()

    # -- fichier de reglages -------------------------------------------
    def ensure_file(self):
        if os.path.exists(self.path):
            return False
        example = APP_DIR / "emby_quota.ini.example"
        text = read_ini_text(example) if example.exists() else "[quota]\n"
        Path(self.path).write_text(text, encoding="utf-8")
        self._sanitize(self.path)
        log.info("quotas : fichier de reglages cree : %s", self.path)
        return True

    def _sanitize(self, path):
        """Adresse et cle d'Emby : celles du proxy (jamais dans ce fichier) ;
        base et journal : ceux du proxy."""
        self.eq.update_ini(path, {
            "server": {"url": self.pcfg.upstream, "api_key": ""},
            "daemon": {"db_path": str(self.pcfg.quotas_db), "log_path": ""}})

    def _load(self, path=None):
        cfg = self.eq.load_config(path or self.path, require_api_key=False)
        cfg.url, cfg.api_key = self.pcfg.upstream, self.pcfg.api_key
        cfg.db_path, cfg.log_path = str(self.pcfg.quotas_db), ""
        return cfg

    # -- marche / arret ------------------------------------------------
    def start(self):
        with self._lock:
            if self.thread is not None and self.thread.running:
                return
            self.error = ""
            try:
                self.ensure_file()
                self.qcfg = self._load()
                if self.store is None:
                    self.store = _NotifyingStore(self.eq, str(self.pcfg.quotas_db), self)
                api = _RoutedApi(self.eq.EmbyApi(self.qcfg.url, self.qcfg.api_key,
                                                 self.qcfg.http_timeout), self)
                self.monitor = self.eq.Monitor(self.qcfg, api, self.store)
            except Exception as exc:
                self.error = "reglages des quotas illisibles : %s" % exc
                log.error("quotas : %s", self.error)
                return
            if not self.pcfg.api_key:
                self.error = ("cle API Emby requise : renseigne-la dans l'onglet "
                              "Configuration")
                log.warning("quotas : %s", self.error)
                return
            self.thread = self.eq.MonitorThread(self.monitor)
            self.thread.start()
            log.info("quotas : surveillance demarree (%s)", self.path)

    def stop(self):
        with self._lock:
            if self.thread is not None:
                self.thread.stop()
                self.thread = None

    def close(self):
        self.stop()
        if self.store is not None:
            try:
                self.store.close()
            except Exception:
                pass
            self.store = None

    def reload(self):
        """Nouveaux reglages (fichier, adresse ou cle d'Emby) : a chaud."""
        try:
            cfg = self._load()
        except Exception as exc:
            self.error = "reglages des quotas illisibles : %s" % exc
            return
        self.qcfg = cfg
        if self.monitor is not None:
            self.monitor.reload_config(cfg)
        if self.pcfg.quotas_enabled and (self.thread is None or not self.thread.running):
            self.start()
        elif self.pcfg.quotas_enabled and self.pcfg.api_key:
            self.error = ""

    @property
    def running(self):
        return self.thread is not None and self.thread.running

    # -- etat pour la page ---------------------------------------------
    def snapshot(self):
        out = {"enabled": self.pcfg.quotas_enabled, "running": self.running,
               "error": self.error or (self.thread.error if self.thread else ""),
               "file": self.path, "users": [], "sessions": [], "events": [],
               "scopes": [], "dry_run": False}
        if self.monitor is None or self.store is None:
            return out
        snap = self.eq.build_snapshot(self.qcfg, self.monitor, self.store, self.running)
        out.update(dry_run=snap.dry_run, scopes=[
            {"id": s, "label": self.qcfg.label(s),
             "end": snap.scope_end[s].strftime("%d/%m %H:%M") if s in snap.scope_end
             else ""} for s in snap.scopes])
        for u in snap.users:
            out["users"].append({
                "id": u.user_id, "name": u.user_name, "state": u.state,
                "exempt": u.exempt, "binding": u.binding,
                "exempt_list": (u.user_name or "").strip().lower() in
                {n.strip().lower() for n in self.qcfg.exempt_users}
                or (u.user_id or "").lower() in {n.strip().lower() for n in self.qcfg.exempt_users},
                "disabled_until": u.disabled_until,
                "scopes": {s: {"used": round(v.used), "quota": round(v.quota),
                               "bonus": round(v.bonus), "allowed": round(v.allowed),
                               "remaining": round(v.remaining), "percent": v.percent,
                               "limited": v.limited, "stops": v.stop_count}
                           for s, v in u.scopes.items()}})
        for s in snap.sessions:
            out["sessions"].append({"user": s.user_name, "client": s.client,
                                    "device": s.device, "ip": s.ip, "state": s.state,
                                    "item": s.item, "detail": s.detail,
                                    "can_message": s.can_message})
        out["events"] = [{"t": int(e["ts"]), "user": e["user_name"], "kind": e["kind"],
                          "detail": e["detail"]} for e in snap.events[:100]]
        return out

    def values(self):
        """Valeurs effectives a afficher dans le formulaire.

        Quotas pas encore actives (fichier absent) : les valeurs livrees, dont
        les textes des messages, sont affichees pour qu'on puisse les preparer."""
        cfg = self.qcfg
        if cfg is None:
            if os.path.exists(self.path):
                cfg = self._load()
            else:
                example = APP_DIR / "emby_quota.ini.example"
                cfg = (self._load(str(example)) if example.exists()
                       else self.eq.Config())
        vals = {}
        for k, f in QUOTA_FIELDS.items():
            if f["key"] in ("daily_minutes", "weekly_minutes", "monthly_minutes"):
                v = getattr(cfg, f["key"], None)      # None = periode non suivie
            else:
                v = getattr(cfg, f["key"], None)
            if isinstance(v, bool):
                v = "true" if v else "false"
            elif isinstance(v, (list, tuple)):
                v = ", ".join(str(x) for x in v)
            vals[k] = "" if v is None else str(v)
        users = [{"name": n, "quota": "/".join(str(q.get(s, "-")) for s in self.eq.SCOPES)}
                 for n, q in sorted(cfg.user_quotas.items())]
        return vals, users

    # -- modifications -------------------------------------------------
    def _apply_to_copy(self, changes):
        """Ecrit dans une copie, la relit avec emby_quota (sa propre
        validation) : le vrai fichier n'est touche que si tout est bon."""
        tmp = self.path + ".tmp"
        Path(tmp).write_text(read_ini_text(self.path) if os.path.exists(self.path)
                             else "", encoding="utf-8")
        try:
            self.eq.update_ini(tmp, changes)
            cfg = self._load(tmp)
        except Exception:
            os.remove(tmp)
            raise
        return tmp, cfg

    def save(self, values, users):
        errors, changes = {}, {}
        for k, v in (values or {}).items():
            f = QUOTA_FIELDS.get(k)
            if not f:
                continue
            val, err = _quota_validate(f, v)
            if err:
                errors[k] = err
            else:
                changes.setdefault(f["sec"], {})[f["key"]] = val
        if users is not None:
            current = {n.lower() for n in (self.qcfg or self._load()).user_quotas}
            new = {}
            for i, u in enumerate(users):
                name = str(u.get("name", "")).strip()
                quota = str(u.get("quota", "")).strip()
                if not name and not quota:
                    continue
                if not _NAME_OK.match(name):
                    errors["users.%d" % i] = "nom invalide"
                    continue
                try:
                    self.eq.parse_user_quota(quota)
                except ValueError as exc:
                    errors["users.%d" % i] = "quota invalide (%s) : ex. 60/300/1200" % exc
                    continue
                new[name.lower()] = quota
            changes["users"] = dict({n: None for n in current if n not in new}, **new)
        if errors:
            return {"ok": False, "errors": errors, "error": "Corrige les champs en rouge."}
        try:
            tmp, cfg = self._apply_to_copy(changes)
        except Exception as exc:
            return {"ok": False, "error": "Reglages refuses par le moteur de quotas : %s"
                                          % exc}
        os.replace(tmp, self.path)
        self.reload()
        return {"ok": True}

    def set_exempt(self, name, flag):
        """Bouton Exempter / Ne plus exempter du tableau des utilisateurs :
        ajoute ou retire le nom de la liste « Comptes jamais limites »."""
        name = str(name or "").strip()
        if not _NAME_OK.match(name) or "," in name:
            raise ValueError("nom invalide")
        cfg = self.qcfg or self._load()
        names = [n for n in cfg.exempt_users if n.strip().lower() != name.lower()]
        if flag:
            names.append(name)
        f = QUOTA_FIELDS["quota.exempt_users"]
        val, err = _quota_validate(f, ", ".join(names))
        if err:
            raise ValueError(err)
        tmp, _ = self._apply_to_copy({f["sec"]: {f["key"]: val}})
        os.replace(tmp, self.path)
        self.reload()
        return ", ".join(names)

    def preview(self, values):
        """Apercu des messages avec les textes en cours de saisie."""
        changes = {}
        for k, v in (values or {}).items():
            f = QUOTA_FIELDS.get(k)
            if f and f["type"] in ("text", "textarea"):
                changes.setdefault(f["sec"], {})[f["key"]] = str(v)
        try:
            tmp, cfg = self._apply_to_copy(changes)
            os.remove(tmp)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "messages": [
            {"kind": kind, "label": lbl,
             "header": self.eq.preview_message(cfg, kind)[0],
             "text": self.eq.preview_message(cfg, kind)[1]} for kind, lbl in _KINDS]}

    def import_file(self, text):
        """Reprend un emby_quota.ini existant (quotas, utilisateurs, messages).
        La cle API qu'il contient est retiree : le proxy utilise la sienne."""
        if os.path.exists(self.path):
            shutil.copyfile(self.path, self.path + ".before-import")
        tmp = self.path + ".import"
        Path(tmp).write_text(text, encoding="utf-8")
        try:
            self._sanitize(tmp)
            cfg = self._load(tmp)
        except Exception as exc:
            os.remove(tmp)
            return {"ok": False, "error": "Fichier refuse : %s" % exc}
        os.replace(tmp, self.path)
        self.reload()
        return {"ok": True, "users": len(cfg.user_quotas),
                "exempt": len(cfg.exempt_users)}

    def _user_name(self, user_id):
        for u in (self.snapshot().get("users") or []):
            if u["id"] == user_id:
                return u["name"]
        return ""

    def grant(self, user_id, minutes):
        self.eq.grant_bonus(self.qcfg, self.store, user_id, self._user_name(user_id),
                            int(minutes))

    def reset(self, user_id):
        self.eq.reset_user(self.qcfg, self.store, user_id, self._user_name(user_id))

    def wake(self, delay=1.0):
        """Debut de lecture vu par le proxy : cycle des quotas avance."""
        if self.monitor is not None and self.running:
            self.monitor.wake(delay)

    def greet(self, user_name):
        return self.monitor.greet_now(user_name or "", journalise=True)


class _RoutedApi:
    """L'API Emby du moteur de quotas, dont les messages peuvent partir en
    DIRECT : le proxy les ecrit lui-meme dans la connexion WebSocket de
    l'appli, exactement comme Emby le ferait. Appareil absent du proxy (ou
    mode API) : envoi normal par l'API d'Emby."""

    def __init__(self, api, service):
        self._api = api
        self._svc = service
        self._device = {}                # session Emby -> identifiant d'appareil

    def __getattr__(self, name):
        return getattr(self._api, name)

    def __setattr__(self, name, value):
        # adresse, cle, delai changes a chaud : sur le vrai client de l'API
        if name.startswith("_"):
            object.__setattr__(self, name, value)
        else:
            setattr(self._api, name, value)

    def sessions(self):
        found = self._api.sessions()
        for s in found or []:
            if isinstance(s, dict) and s.get("Id"):
                self._device[s["Id"]] = s.get("DeviceId") or ""
        return found

    def send_message(self, session_id, header, text, timeout_ms, route="message"):
        dev = self._device.get(session_id, "")
        if self._svc.pcfg.quota_delivery == "DIRECT" and self._svc.pusher and dev:
            try:
                if self._svc.pusher(dev, header, text, timeout_ms, route=route):
                    return None
            except Exception:
                log.exception("quotas : envoi direct")
        self._api.send_message(session_id, header, text, timeout_ms, route)
        if self._svc.pusher and dev:
            try:
                self._svc.pusher(dev, header, text, timeout_ms, via_api=True)
            except Exception:
                pass
        return None

    def playstate(self, session_id, command="Stop"):
        """Coupure (Stop) : en DIRECT, le proxy l'ecrit lui-meme dans la
        connexion de l'appli ; sinon, ou appareil absent du proxy, par l'API."""
        dev = self._device.get(session_id, "")
        stopper = getattr(self._svc, "stopper", None)
        if self._svc.pcfg.quota_delivery == "DIRECT" and stopper and dev:
            try:
                if stopper(dev, command):
                    return None
            except Exception:
                log.exception("quotas : coupure directe")
        self._api.playstate(session_id, command)
        if stopper and dev:
            try:
                stopper(dev, command, via_api=True)
            except Exception:
                pass
        return None


class _NotifyingStore:
    """La base de quotas, dont chaque evenement (coupure, desactivation...)
    peut declencher une alerte par mail."""

    def __init__(self, eq, path, service):
        self._s = eq.Store(path)
        self._svc = service

    def __getattr__(self, name):
        return getattr(self._s, name)

    def log_event(self, ts, user_id, user_name, kind, detail=""):
        self._s.log_event(ts, user_id, user_name, kind, detail)
        if self._svc.notify:
            try:
                self._svc.notify(kind, user_name or user_id, detail)
            except Exception:
                log.exception("alerte quota")


class DownloadQuota:
    """Telechargements de chaque compte sur la periode en cours (jour, semaine
    ou mois) : films differents et octets envoyes. Garde sur disque."""

    def __init__(self, path):
        self.path = Path(path) if path else None
        self.key = ""                 # periode en cours ("2026-11", "2026-W46"...)
        self.users = {}               # compte -> {"items": [..], "bytes": n, "name": ""}
        self._dirty = False
        if self.path is not None:
            try:
                d = json.loads(self.path.read_text(encoding="utf-8"))
                self.key = str(d.get("key", ""))
                for who, u in (d.get("users") or {}).items():
                    self.users[str(who)] = {"items": [str(x) for x in u.get("items", [])],
                                            "bytes": int(u.get("bytes", 0)),
                                            "name": str(u.get("name", ""))}
            except (OSError, ValueError, TypeError, AttributeError):
                self.key, self.users = "", {}

    @staticmethod
    def period_key(period, now=None):
        t = time.localtime(now if now is not None else time.time())
        return time.strftime({"daily": "%Y-%m-%d", "weekly": "%G-W%V"}.get(
            period, "%Y-%m"), t)

    def _roll(self, period, now=None):
        k = period + ":" + self.period_key(period, now)
        if k != self.key:             # nouvelle periode (ou periode changee) : zero
            self.key, self.users, self._dirty = k, {}, True

    def refusal(self, cfg, who, item, now=None):
        """-> ("count" | "gb", limite) si le quota est atteint, sinon None."""
        self._roll(cfg.dl_period, now)
        u = self.users.get(who)
        if u is None:
            return None
        if cfg.dl_gb and u["bytes"] >= cfg.dl_gb * 1e9:
            return ("gb", cfg.dl_gb)
        if cfg.dl_count and item not in u["items"] and len(u["items"]) >= cfg.dl_count:
            return ("count", cfg.dl_count)
        return None

    def start(self, cfg, who, item, name="", now=None):
        self._roll(cfg.dl_period, now)
        u = self.users.setdefault(who, {"items": [], "bytes": 0, "name": ""})
        if name:
            u["name"] = name
        if item not in u["items"]:
            u["items"].append(item)
            self._dirty = True
        return u

    def flush(self):
        if not self._dirty or self.path is None:
            return
        self._dirty = False
        try:
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps({"key": self.key, "users": self.users}),
                           encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("quota de telechargement non enregistre : %s", exc)

    def snapshot(self, cfg, names=None):
        self._roll(cfg.dl_period)
        rows = [{"user": (names or {}).get(who) or u["name"] or who[:12],
                 "count": len(u["items"]), "bytes": u["bytes"],
                 "over": bool((cfg.dl_gb and u["bytes"] >= cfg.dl_gb * 1e9) or
                              (cfg.dl_count and len(u["items"]) >= cfg.dl_count))}
                for who, u in self.users.items()]
        rows.sort(key=lambda r: -r["bytes"])
        return {"period": cfg.dl_period, "max_count": cfg.dl_count,
                "max_gb": cfg.dl_gb, "users": rows}


class DeviceTrust:
    """Validation des nouveaux appareils : appareils autorises par compte, cle
    du code a 6 chiffres de chaque compte (chiffree), demandes en attente."""
    PENDING_S = 3600              # une demande refusee reste proposee 1 h
    ANY = "*"                     # appareil autorise pour tous les comptes

    def __init__(self, path):
        self.path = Path(path) if path else None
        self.imported = False     # appareils d'Emby repris a l'activation
        self.users = {}           # uid -> {"name", "secret" (chiffre), "enroll" (fin)}
        self.trusted = {}         # deviceId -> {"users": [uid | "*"], "name", "app", "t"}
        self.pending = {}         # (uid, deviceId) -> {"name", "app", "ip", "t"}
        self.last = {}            # uid -> dernier code accepte
        self.key = ""             # signature du temoin des navigateurs valides
        if self.path is not None:
            try:
                d = json.loads(self.path.read_text(encoding="utf-8"))
                self.imported = bool(d.get("imported"))
                self.key = str(d.get("key") or "")
                self.users = {str(k): dict(v) for k, v in (d.get("users") or {}).items()}
                self.trusted = {str(k): dict(v) for k, v in
                                (d.get("trusted") or {}).items()
                                if self.usable_id(k)}     # anciens numeros internes
            except (OSError, ValueError, TypeError, AttributeError):
                pass

    def save(self):
        if self.path is None:
            return
        try:
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps({"imported": self.imported, "key": self.key,
                                       "users": self.users, "trusted": self.trusted}),
                           encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("appareils autorises non enregistres : %s", exc)

    # -- appareils ------------------------------------------------------
    @staticmethod
    def usable_id(dev):
        """Pas un numero interne d'Emby (1, 2, 3... : devinable) : les applis
        annoncent des identifiants longs et aleatoires."""
        dev = str(dev or "")
        return len(dev) >= 4 and not dev.isdigit()

    def is_trusted(self, uid, dev, days=180):
        """Valide pour ce compte, depuis moins de `days` jours."""
        if not self.usable_id(dev):
            return False
        t = self.trusted.get(dev)
        return bool(t) and (uid in t["users"] or self.ANY in t["users"]) \
            and time.time() - t.get("t", 0) < days * 86400

    # temoin d'un navigateur valide : compte.fin.signature
    def cookie(self, uid, days):
        if not self.key:
            self.key = secrets.token_hex(32)
            self.save()
        exp = int(time.time() + days * 86400)
        sig = hmac.new(bytes.fromhex(self.key), ("%s.%d" % (uid, exp)).encode(),
                       hashlib.sha256).hexdigest()
        return "%s.%d.%s" % (uid, exp, sig)

    def cookie_uid(self, value):
        try:
            uid, exp, sig = str(value or "").split(".")
            good = hmac.new(bytes.fromhex(self.key), ("%s.%s" % (uid, exp)).encode(),
                            hashlib.sha256).hexdigest()
            if self.key and hmac.compare_digest(good, sig) and int(exp) > time.time():
                return uid
        except (ValueError, TypeError):
            pass
        return ""

    def trust(self, uid, dev, name="", app="", save=True):
        t = self.trusted.setdefault(dev, {"users": [], "name": "", "app": "", "t": 0})
        if uid not in t["users"]:
            t["users"].append(uid)
        t["name"], t["app"] = name or t["name"], app or t["app"]
        t["t"] = int(time.time())
        self.pending.pop((uid, dev), None)
        if save:
            self.save()

    def untrust(self, dev, uid=""):
        t = self.trusted.get(dev)
        if not t:
            return
        if uid and uid in t["users"]:
            t["users"].remove(uid)
        if not uid or not t["users"]:
            self.trusted.pop(dev, None)
        self.save()

    def ask(self, uid, dev, name, app, ip):
        now = time.time()
        for k in [k for k, v in self.pending.items() if now - v["t"] > self.PENDING_S]:
            del self.pending[k]
        if len(self.pending) < 500:
            self.pending[(uid, dev)] = {"name": name, "app": app, "ip": ip, "t": int(now)}

    def waiting(self, uid):
        now = time.time()
        return [dict(v, dev=k[1]) for k, v in self.pending.items()
                if k[0] == uid and now - v["t"] <= self.PENDING_S]

    # -- comptes ----------------------------------------------------------
    def secret(self, uid, cfg_dir):
        enc = (self.users.get(uid) or {}).get("secret", "")
        try:
            return unprotect(enc, cfg_dir) if enc else ""
        except Exception:
            return ""

    def set_secret(self, uid, name, secret, cfg_dir):
        u = self.users.setdefault(uid, {})
        u["name"] = name or u.get("name", "")
        u["secret"] = protect(secret, cfg_dir) if secret else ""
        self.last.pop(uid, None)
        self.save()

    def is_exempt(self, uid):
        return bool((self.users.get(uid) or {}).get("exempt"))

    def set_exempt(self, uid, name, flag):
        """Compte dispense de double authentification (mot de passe seul)."""
        u = self.users.setdefault(uid, {})
        u["name"] = name or u.get("name", "")
        if flag:
            u["exempt"] = True
        else:
            u.pop("exempt", None)
        self.save()

    def check_code(self, uid, code, cfg_dir):
        c = totp_verify(self.secret(uid, cfg_dir), code, after=self.last.get(uid, -1))
        if c is None:
            return False
        self.last[uid] = c
        return True

    def snapshot(self, names, days=180):
        now = time.time()
        users = {}
        for uid, name in (names or {}).items():
            users[uid] = {"id": uid, "name": name, "qr": False, "exempt": False,
                          "devices": [], "pending": []}
        for uid, u in self.users.items():
            r = users.setdefault(uid, {"id": uid, "name": u.get("name") or uid[:8],
                                       "qr": False, "exempt": False,
                                       "devices": [], "pending": []})
            r["name"] = r["name"] or u.get("name") or uid[:8]
            r["qr"] = bool(u.get("secret"))
            r["exempt"] = bool(u.get("exempt"))
        shared = []
        for dev, t in self.trusted.items():
            row = {"dev": dev, "name": t.get("name", ""), "app": t.get("app", ""),
                   "t": t.get("t", 0), "until": int(t.get("t", 0) + days * 86400),
                   "expired": now - t.get("t", 0) >= days * 86400}
            if self.ANY in t["users"]:
                shared.append(row)
            for uid in t["users"]:
                if uid != self.ANY and uid in users:
                    users[uid]["devices"].append(row)
        for (uid, dev), v in self.pending.items():
            if now - v["t"] <= self.PENDING_S:
                users.setdefault(uid, {"id": uid, "name": uid[:8], "qr": False,
                                       "exempt": False, "devices": [], "pending": []})
                users[uid]["pending"].append(dict(v, dev=dev))
        return {"imported": self.imported,
                "users": sorted(users.values(), key=lambda r: r["name"].lower()),
                "shared": sorted(shared, key=lambda r: r["name"].lower())}


class _BadRequestLog(logging.Handler):
    """Requete refusee par le serveur HTTP lui-meme (mal formee) : aucune
    fiche, aucun journal du proxy ne la verrait. Notee ici."""

    def __init__(self, proxy):
        super().__init__(logging.WARNING)
        self.proxy = proxy

    def emit(self, record):
        try:
            exc = record.exc_info[1] if record.exc_info else None
            if exc is None or exc.__class__.__name__ not in (
                    "BadHttpMessage", "BadStatusLine", "LineTooLong", "InvalidHeader",
                    "BadHttpMethod", "InvalidURLError", "ContentLengthError",
                    "TransferEncodingError", "PayloadEncodingError"):
                return
            why = _safe(" ".join(str(getattr(exc, "message", exc)).split()), 120)
            p = self.proxy
            p.bad_requests += 1
            p.warnings["badreq"] = (
                "%d requete(s) mal formee(s) refusee(s) avant le proxy (la derniere : "
                "%s, %s). Une appli qui n'arrive pas a lire peut en etre la cause."
                % (p.bad_requests, _safe(record.getMessage(), 60), why))
            log.warning("requete mal formee refusee (%s) : %s",
                        _safe(record.getMessage(), 60), why)
        except Exception:
            pass


# =====================================================================
#  PROXY
# =====================================================================
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailer", "trailers", "transfer-encoding", "upgrade", "host", "expect"}
# recalcules par le proxy : jamais recopies depuis le client (sinon en double,
# l'un en minuscules, l'autre non, et Emby lirait celui du client)
FORWARD_HDRS = {"x-forwarded-for", "x-real-ip", "x-forwarded-proto", "x-forwarded-host"}
# Emby y annonce sa propre adresse : les applis (Android TV...) s'en servent
# pour se reconnecter, en contournant le proxy
RE_BRANDING = re.compile(r"^/Branding/Configuration/?$", re.I)
RE_SYSINFO = re.compile(r"^/System/Info(?:/Public)?/?$", re.I)
# robots.txt donne par le proxy : tous les robots interdits partout
ROBOTS_TXT = "User-agent: *\nDisallow: /\n"
# "suis-je sur le reseau local ?" : Emby ne voit que le proxy (ou le relais)
RE_ENDPOINT = re.compile(r"^/System/Endpoint/?$", re.I)
CHUNK = 256 * 1024
try:                                     # aiohttp >= 3.11
    CLIENT_IP = web.RequestKey("client_ip", str)
    NPATH = web.RequestKey("npath", str)
except AttributeError:
    CLIENT_IP = "client_ip"
    NPATH = "npath"


def npath(request):
    """Adresse normalisee de la requete (calculee une seule fois)."""
    try:
        return request[NPATH]
    except KeyError:
        return norm_path(request.path)


def _safe(txt, n=200):
    """Texte venu d'un client, rendu inoffensif pour le journal texte (pas de
    retour a la ligne qui fabriquerait une fausse ligne de journal)."""
    return re.sub(r"[\x00-\x1f\x7f]", "?", str(txt))[:n]


class TooLarge(Exception):
    pass


async def read_limited(request, limit):
    """Lit le corps d'une requete sans jamais depasser `limit` octets, meme
    envoye en morceaux (chunked, sans Content-Length)."""
    if request.content_length is not None and request.content_length > limit:
        raise TooLarge()
    buf = bytearray()
    async for chunk in request.content.iter_chunked(64 * 1024):
        buf.extend(chunk)
        if len(buf) > limit:
            raise TooLarge()
    return bytes(buf)


def _decode(raw, encoding):
    enc = (encoding or "").lower()
    if enc == "gzip":
        return gzip.decompress(raw)
    if enc == "deflate":
        try:
            return zlib.decompress(raw)
        except zlib.error:
            return zlib.decompress(raw, -zlib.MAX_WBITS)
    return raw


class Stats:
    KEPT = ("hits", "misses", "stale", "bytes_saved")    # gardes au redemarrage

    def __init__(self, path=None):
        self.started = time.time()
        self.requests = 0
        self.hits = 0
        self.misses = 0
        self.stale = 0
        self.bytes_saved = 0
        self.upstream_errors = 0
        self.ws_open = 0
        self.path = Path(path) if path else None
        self._saved = None
        if self.path and self.path.exists():
            try:
                d = json.loads(self.path.read_text(encoding="utf-8"))
                for k in self.KEPT:
                    setattr(self, k, int(d.get(k, 0)))
            except (OSError, ValueError, TypeError):
                pass
        self._saved = self._state()

    def _state(self):
        return tuple(getattr(self, k) for k in self.KEPT)

    def save(self):
        if not self.path or self._state() == self._saved:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({k: getattr(self, k) for k in self.KEPT}),
                           encoding="utf-8")
            os.replace(tmp, self.path)
            self._saved = self._state()
        except OSError:
            pass

    def reset(self):
        for k in self.KEPT:
            setattr(self, k, 0)
        self.save()


# Tailles d'images demandees : arrondies au palier superieur, pour que des
# ecrans differents (telephone, TV, PC) partagent les memes vignettes en cache
# au lieu d'en demander chacun une version a quelques pixels pres.
SIZE_PARAMS = {"maxwidth", "maxheight", "width", "height", "fillwidth", "fillheight"}
SIZE_STEPS = (60, 80, 100, 120, 160, 200, 240, 300, 360, 400, 480, 560, 640, 720,
              800, 960, 1080, 1280, 1440, 1600, 1920, 2560, 3840)


def bucket_sizes(query_string):
    """-> chaine de requete avec les tailles arrondies au palier superieur."""
    out, changed = [], False
    for k, v in parse_qsl(query_string, keep_blank_values=True):
        if k.lower() in SIZE_PARAMS and v.isdigit():
            n = int(v)
            b = next((x for x in SIZE_STEPS if x >= n), n)
            if b != n:
                v, changed = str(b), True
        out.append((k, v))
    return urlencode(out) if changed else query_string


class EmbyProxy:
    def __init__(self, cfg, previous=None):
        self.cfg = cfg
        self.cache = DiskCache(cfg.cache_dir, cfg.cache_max)
        self.guard = Guard(cfg)
        self.stats = Stats(Path(cfg.cache_dir) / "stats.json")
        self.session = None
        self._locks = {}
        self._tasks = []
        up = urlsplit(cfg.upstream)
        self.up_host = up.netloc
        self.activity = Activity(cfg, self.guard) if cfg.activity_enabled else None
        self.seclog = SecurityLog(cfg.security_log)
        self.seclog.restore_bans(self.guard, cfg.ban_seconds)
        # bannissements : fichier a part, a cote des reglages, jamais efface
        # par une nouvelle version ni par la taille du journal de securite
        self.blocklists = Blocklists(Path(cfg.path).parent / "blocklists")
        self.blocklists.configure(cfg)
        self.guard.blocklists = self.blocklists
        self.bans_path = Path(cfg.path).parent / "emby_bans.json"
        self._bans_lock = threading.Lock()
        self._load_bans()
        self.attempts = Attempts(Path(cfg.security_log).with_name("emby_attempts.json")
                                 if cfg.security_log else None)
        # robots bannis par une version precedente (bannissement d'une heure,
        # parfois deja leve) : bannis pour toujours
        for key, a in list(self.attempts.items.items()):
            if str(a.get("ban", "")).startswith("robot") and not a.get("unbanned") \
                    and not self.guard.is_local((a.get("ips") or [key])[-1]):
                self.guard.banned[key] = PERMANENT_BAN
        self.sessions = {}          # jeton de la page d'etat -> expiration
        self.mfa_pending = {}       # session -> (cle proposee, expiration)
        self.totp_last = -1         # dernier code accepte (jamais deux fois)
        self.warnings = {}
        if not cfg.tls_cert and not cfg.trusted and \
                cfg.listen_host not in ("127.0.0.1", "::1", "localhost"):
            self.warnings["http"] = (
                "HTTP sans chiffrement : si le proxy est ouvert sur Internet, les "
                "mots de passe circulent en clair. Configure tls_cert / tls_key, "
                "ou place un relais HTTPS devant (et renseigne trusted_proxies).")
        if not DUP_CONTENT_TYPE_OK:
            self.warnings["dupct"] = (
                "Cette version d'aiohttp ne permet plus d'accepter les requetes "
                "de l'appli Emby for Android TV (deux en-tetes Content-Type) : "
                "la lecture y restera sur un ecran noir.")
        # requetes rejetees avant meme d'arriver au proxy (mal formees) :
        # jamais silencieuses, dites dans le journal et dans la page
        self.bad_requests = 0
        srv = logging.getLogger("aiohttp.server")
        for h in [h for h in srv.handlers if isinstance(h, _BadRequestLog)]:
            srv.removeHandler(h)
        srv.addHandler(_BadRequestLog(self))
        if not cfg.status_password:
            cfg.status_password = secrets.token_urlsafe(12)   # jamais sans mot de passe
        self.alerts = Alerts(cfg)
        self.quota = QuotaService(cfg)
        self.quota.notify = self._quota_event
        self.quota.pusher = self._quota_pusher
        self.quota.stopper = self._quota_stopper
        self.ws_by_device = {}          # appareil -> connexions WebSocket ouvertes
        self.downloads = {}             # compte -> {film: connexions en cours}
        self.devtrust = DeviceTrust(Path(cfg.path).parent / "emby_devices.json")
        self.dev_tickets = {}           # page de validation : ticket -> etat
        self.client_keys = {}     # (cle de session, compte) verifies -> fin
        self.dlquota = DownloadQuota(Path(cfg.path).parent / "emby_downloads.json")
        self.auth_ips = {}              # adresse -> fin de validite (utilisateur connecte)
        self.admin_cache = {}           # utilisateur -> (administrateur ?, fin)
        self.anon_hits = {}             # adresse -> requetes refusees sans connexion
        self.badtok_hits = {}           # adresse -> cles de session refusees par Emby
        self._emby_fail = 0
        self.restart_event = threading.Event()   # bouton Redemarrer de la page
        self.restart_error = ""
        if previous is not None:
            # redemarrage depuis la page : on garde connexions, bannissements,
            # activite et journal de securite en memoire
            self.sessions = previous.sessions
            self.guard.banned = previous.guard.banned
            self.guard.failures = previous.guard.failures
            if previous.activity is not None and self.activity is not None:
                self.activity = previous.activity
                self.activity.cfg, self.activity.guard = cfg, self.guard
            if previous.cfg.security_log == cfg.security_log:
                self.seclog = previous.seclog
                self.attempts = previous.attempts
        self.seclog.on_event = self._security_event
        if self.activity is not None:
            self.activity.on_delete = self._delete_event
            self.activity.on_play = self._schedule_play_check
            self.activity.on_admin = lambda uid, adm: self.admin_cache.__setitem__(
                uid, (adm, time.time() + 600))
            self.activity.on_login = self._admin_login_notice

    # -- cycle de vie --------------------------------------------------
    async def startup(self, app):
        self._loop = asyncio.get_running_loop()
        self.session = ClientSession(
            connector=TCPConnector(limit=0, ttl_dns_cache=300),
            timeout=ClientTimeout(total=None, connect=15, sock_connect=15),
            auto_decompress=False, cookie_jar=None)
        log.info("Emby Proxy %s pret : %s -> %s  (cache %s, %d vignettes, %.1f Mo)",
                 __version__, "%s:%d" % (self.cfg.listen_host, self.cfg.listen_port),
                 self.cfg.upstream, self.cfg.cache_dir, len(self.cache.index),
                 self.cache.total / 1048576)
        if self.activity:
            self._tasks.append(asyncio.create_task(self._resolve_loop()))
        self._tasks.append(asyncio.create_task(self._prune_loop()))
        if self.cfg.device_validation and not self.devtrust.imported:
            self._tasks.append(asyncio.create_task(self.devtrust_import()))
        self._tasks.append(asyncio.create_task(self._stats_loop()))
        self._tasks.append(asyncio.create_task(self._bans_loop()))
        self._tasks.append(asyncio.create_task(self._blocklists_loop()))
        self._tasks.append(asyncio.create_task(self._sync_playing_loop()))
        log.info("reglages lus dans %s", self.cfg.path)
        for i, w in enumerate(self.cfg.config_warnings):
            self.warnings["config%d" % i] = "Reglages : " + w
        for w in self.warnings.values():
            log.warning(w)
        self._tasks.append(asyncio.create_task(self._startup_probe()))
        self._tasks.append(asyncio.create_task(self._health_loop()))
        if self.cfg.quotas_enabled:
            await asyncio.get_running_loop().run_in_executor(None, self.quota.start)

    # -- evenements -> alertes par mail -------------------------------------
    def _security_event(self, e):
        t, ip, who = e["type"], e["ip"], e.get("user") or "?"
        if t == "ban":
            self.attempts.mark_ban(e.get("ban_key") or self.guard.key(ip),
                                   e.get("detail", ""))
        elif t == "login_ok":
            self.attempts.login_ok(self.guard.key(ip), e.get("user", ""))
        if t == "ban" and not str(e.get("detail", "")).startswith("robot"):
            self.alerts.add("on_ban", "Adresse bannie : %s" % ip,
                            "%s ; nom tape : %s" % (e.get("detail", ""), who))
        elif t == "login_ok" and not e.get("local"):
            self.alerts.add("on_login_internet", "Connexion de %s depuis Internet" % who,
                            "%s - %s %s" % (ip, e.get("client", ""), e.get("device", "")))
        elif t in ("status_fail", "config_fail"):
            self.alerts.add("on_status_fail", "Mot de passe faux sur la page "
                            "d'administration", "depuis %s" % ip)
        elif t == "config":
            self.alerts.add("on_config", "Configuration modifiee",
                            "par %s : %s" % (ip, e.get("detail", "")))

    def _delete_event(self, c, item):
        self.alerts.add("on_delete", "Suppression par %s" % (c.user_name or "?"),
                        "%s (id %s) - %s %s, %s" % (
                            self.activity.info.label(item), item, c.client, c.device,
                            c.ip))

    def _quota_event(self, kind, user, detail):
        if kind in ("stop", "disable"):
            self.alerts.add("on_quota", "Quota atteint : %s" % user,
                            ("lecture coupee, " if kind == "stop" else
                             "compte Emby desactive, ") + str(detail))

    async def _health_loop(self):
        """Toutes les minutes : Emby repond-il ? Alerte a la panne et au retour."""
        while True:
            await asyncio.sleep(60)
            p = await self._probe_emby(self.cfg.upstream, "")
            if p["ok"]:
                if self._emby_fail >= 2:
                    self.alerts.add("on_emby_down", "Emby repond de nouveau",
                                    self.cfg.upstream)
                    log.info("Emby repond de nouveau")
                self._emby_fail = 0
                self.warnings.pop("emby", None)
            else:
                self._emby_fail += 1
                if self._emby_fail == 2:
                    self.alerts.add("on_emby_down", "Emby ne repond plus",
                                    "%s : %s" % (self.cfg.upstream, p.get("error", "")))

    async def _startup_probe(self):
        """Des le demarrage : Emby repond-il a l'adresse configuree ?"""
        p = await self._probe_emby(self.cfg.upstream, self.cfg.api_key)
        if p["ok"]:
            self.warnings.pop("emby", None)
            log.info("Emby joignable : \"%s\", version %s", p.get("server_name", "?"),
                     p.get("version", "?"))
            if p.get("key_ok") is False:
                log.warning("cle API Emby refusee : %s", p.get("key_error", ""))
        else:
            self.warnings["emby"] = (
                "Emby ne repond pas a l'adresse %s (%s). Pour la changer : "
                "python emby_proxy.py --emby http://ADRESSE-EMBY:8096 , ou page "
                "d'administration http://<ce serveur>:%d/ onglet Configuration, ou "
                "ligne upstream = ... de la section [proxy] de %s."
                % (self.cfg.upstream, p.get("error", "?"),
                   self.cfg.status_port or self.cfg.listen_port, self.cfg.path))
            log.warning(self.warnings["emby"])

    async def _prune_loop(self):
        """Journaux : on efface regulierement ce qui depasse log_days."""
        loop = asyncio.get_running_loop()
        while True:
            for path in (self.cfg.activity_log, self.cfg.security_log):
                n = await loop.run_in_executor(None, prune_jsonl, path,
                                               self.cfg.log_days)
                if n:
                    log.info("journal %s : %d lignes anciennes effacees", path, n)
            await asyncio.sleep(6 * 3600)

    async def _sync_playing_loop(self, every=30):
        """Pendant qu'on regarde, Emby est interroge (cle API) : position, pause,
        et fin de lecture meme si l'appli n'envoie pas son compte rendu
        d'arret (sinon la fiche restait \"en pause\" apres la fin du film)."""
        while True:
            await asyncio.sleep(every)
            try:
                await self._sync_playing()
            except Exception:
                log.debug("suivi des lectures", exc_info=True)

    async def _sync_playing(self):
        if not (self.cfg.api_key and self.activity):
            return
        playing = [c for c in list(self.activity.clients.values())
                   if c.playing and c.device_id]
        if not playing:
            return
        try:
            async with self.session.get("%s/emby/Sessions" % self.cfg.upstream,
                                        params={"api_key": self.cfg.api_key},
                                        timeout=ClientTimeout(total=10)) as r:
                raw = await r.read()
                if r.status != 200:
                    return
                sessions = json.loads(_decode(raw, r.headers.get("Content-Encoding")))
        except (ClientError, asyncio.TimeoutError, OSError, ValueError):
            return
        by_dev = {}
        for s in sessions if isinstance(sessions, list) else []:
            if isinstance(s, dict) and s.get("DeviceId") and s.get("NowPlayingItem"):
                by_dev[s["DeviceId"]] = s
        now = time.time()
        for c in playing:
            pl = c.playing
            s = by_dev.get(c.device_id)
            item = str((s or {}).get("NowPlayingItem", {}).get("Id") or "")
            if s and item == str(pl["item"]):
                ps = s.get("PlayState") or {}
                pl["pos"] = (ps.get("PositionTicks") or 0) / TICKS or pl["pos"]
                pl["paused"] = bool(ps.get("IsPaused"))
                pl["updated"] = now
                pl["miss"] = 0
            elif now - pl.get("started", now) > 60:
                # absent deux fois de suite (Emby ne l'a pas encore vu au debut)
                pl["miss"] = pl.get("miss", 0) + 1
                if pl["miss"] >= 2:
                    self.activity.end_play(c)

    def _load_bans(self):
        try:
            data = json.loads(self.bans_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        now = time.time()
        for k, until in (data.items() if isinstance(data, dict) else []):
            try:
                until = float(until)
            except (TypeError, ValueError):
                continue
            if until > now and until > self.guard.banned.get(k, 0):
                self.guard.banned[k] = until
        self.guard.banned.dirty = False

    def close_bans(self):
        """Ecrit les bannissements en cours (au plus vite apres un changement)."""
        banned = self.guard.banned
        if not getattr(banned, "dirty", True):
            return
        banned.dirty = False
        now = time.time()
        text = json.dumps({k: round(v) for k, v in list(banned.items()) if v > now},
                          indent=0)
        with self._bans_lock:
            try:
                tmp = str(self.bans_path) + ".tmp"
                Path(tmp).write_text(text, encoding="utf-8")
                os.replace(tmp, self.bans_path)
            except OSError as exc:
                banned.dirty = True
                log.warning("bannissements : ecriture impossible : %s", exc)

    async def _blocklists_apply(self):
        """Reglages des listes changes : disque puis telechargement, en
        arriere-plan (la page repond aussitot)."""
        await asyncio.get_running_loop().run_in_executor(None,
                                                         self.blocklists.load_missing)
        await self.blocklists.refresh(self.session)

    async def _blocklists_loop(self):
        """Listes d'adresses a bloquer : peu apres le demarrage, puis les
        listes de plus de 6 h (ou en erreur) toutes les 30 min."""
        await asyncio.sleep(2)                 # le proxy repond deja
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(None, self.blocklists.load_missing)
        except Exception:
            log.exception("listes de blocage (disque)")
        await asyncio.sleep(3)
        while True:
            try:
                await self.blocklists.refresh(self.session)
            except Exception:
                log.exception("listes de blocage")
            await asyncio.sleep(1800)

    async def _bans_loop(self):
        while True:
            await asyncio.sleep(3)
            if getattr(self.guard.banned, "dirty", False):
                await asyncio.get_running_loop().run_in_executor(None, self.close_bans)

    async def _stats_loop(self):
        """Compteurs du cache sur disque : un service arrete brutalement ne
        les remet pas a zero."""
        while True:
            await asyncio.sleep(60)
            await asyncio.get_running_loop().run_in_executor(None, self.stats.save)

    async def cleanup(self, app):
        for t in self._tasks:
            t.cancel()
        self.stats.save()
        self.close_bans()
        self.attempts.flush()
        if self.alerts.pending:
            await self.alerts.flush()          # ne pas perdre les dernieres alertes
        await asyncio.get_running_loop().run_in_executor(None, self.quota.close)
        if self.session:
            await self.session.close()

    async def _resolve_loop(self):
        """Demande a Emby le nom des elements vus dans l'activite mais pas
        encore connus, par paquets."""
        info = self.activity.info
        while True:
            await asyncio.sleep(1.5)
            if info.pending_users:
                await self._resolve_users()
            if not info.pending:
                continue
            groups = {}
            for item, auth in list(info.pending.items())[:200]:
                key = ("api",) if self.cfg.api_key else auth
                groups.setdefault(key, []).append(item)
            for auth, ids in groups.items():
                for i in range(0, len(ids), 50):
                    await self._resolve(auth, ids[i:i + 50])

    # -- lecture reelle, demandee a Emby -----------------------------------
    def _schedule_play_check(self, c, item):
        if not self.cfg.api_key or not c.device_id:
            return
        key = (c.key, item)
        pending = self.__dict__.setdefault("_play_checks", set())
        if key in pending:
            return
        try:
            task = asyncio.get_running_loop().create_task(self._play_check(c, item))
        except RuntimeError:
            return
        pending.add(key)
        task.add_done_callback(lambda t: pending.discard(key))
        self._tasks.append(task)

    async def _play_check(self, c, item, delays=(4, 8, 15)):
        """Quelques secondes apres le debut d'une lecture, Emby dit ce qu'il fait
        vraiment (liste des sessions) : video et son copies ou convertis."""
        for d in delays:
            await asyncio.sleep(d)
            try:
                async with self.session.get(
                        "%s/emby/Sessions" % self.cfg.upstream,
                        params={"api_key": self.cfg.api_key,
                                "DeviceId": c.device_id},
                        timeout=ClientTimeout(total=10)) as r:
                    raw = await r.read()
                    if r.status != 200:
                        return
                    sessions = json.loads(_decode(raw, r.headers.get("Content-Encoding")))
            except (ClientError, asyncio.TimeoutError, OSError, ValueError):
                return
            for sess in sessions if isinstance(sessions, list) else []:
                if sess.get("DeviceId") != c.device_id:
                    continue
                now = sess.get("NowPlayingItem") or {}
                if not now:
                    continue
                if now.get("Id") and str(now["Id"]) != str(item):
                    continue
                method = (sess.get("PlayState") or {}).get("PlayMethod") or ""
                ti = sess.get("TranscodingInfo") or {}
                why = ", ".join(ti.get("TranscodeReasons") or [])
                if method == "DirectPlay":
                    label = "lecture directe"
                elif not ti:
                    label = "flux direct"
                else:
                    label = transcode_label(bool(ti.get("IsVideoDirect")),
                                            bool(ti.get("IsAudioDirect")),
                                            ti.get("VideoCodec") or "",
                                            ti.get("AudioCodec") or "")
                if c.playing and c.playing.get("item") == item:
                    c.playing["mode"] = label
                    c.playing["real"] = True
                self.activity.event(c, "play", "Emby : %s \u2192 %s%s" % (
                    X, label, " \u2014 raisons : %s" % why if why else ""),
                    item, merge=600)
                return

    async def _resolve_users(self):
        """Nom des utilisateurs vus sans connexion (appli deja connectee avant
        le demarrage du proxy) : demande a Emby avec la cle API."""
        info = self.activity.info
        uids, info.pending_users = list(info.pending_users)[:50], set()
        if not self.cfg.api_key:
            return
        for uid in uids:
            try:
                async with self.session.get(
                        "%s/emby/Users/%s" % (self.cfg.upstream, uid),
                        params={"api_key": self.cfg.api_key},
                        timeout=ClientTimeout(total=10)) as r:
                    raw = await r.read()
                    if r.status != 200:
                        continue
                    name = json.loads(_decode(raw, r.headers.get("Content-Encoding"))
                                      ).get("Name") or ""
            except (ClientError, asyncio.TimeoutError, OSError, ValueError):
                continue
            if name:
                info.users[uid] = name
                for c in list(self.activity.clients.values()):
                    if c.user_id == uid and not c.user_name:
                        c.user_name = name

    async def _resolve(self, auth, ids):
        info = self.activity.info
        fields = "ProductionYear,RunTimeTicks,SeriesName,ParentIndexNumber,IndexNumber"
        if auth == ("api",):
            url = "%s/emby/Items" % self.cfg.upstream
            params = {"Ids": ",".join(ids), "Fields": fields,
                      "api_key": self.cfg.api_key}
            headers = {}
        else:
            token, uid = auth
            if not token or not uid:
                for i in ids:                    # rien pour les demander
                    info.pending.pop(i, None)
                return
            url = "%s/emby/Users/%s/Items" % (self.cfg.upstream, uid)
            params = {"Ids": ",".join(ids), "Fields": fields}
            headers = {"X-Emby-Token": token}
        try:
            async with self.session.get(url, params=params, headers=headers,
                                        timeout=ClientTimeout(total=20)) as r:
                raw = await r.read()
                if r.status == 200:
                    data = json.loads(_decode(raw, r.headers.get("Content-Encoding")))
                    for it in data.get("Items") or []:
                        info.learn(it)
        except (ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
            log.debug("noms introuvables : %s", exc)
        for i in ids:                            # pas de nouvel essai en boucle
            info.pending.pop(i, None)

    def build_app(self):
        """Application des utilisateurs (le proxy vers Emby). La page
        d'administration n'y est montee que si status.port = 0."""
        app = web.Application(middlewares=[self.security_mw],
                              client_max_size=0)
        app.on_startup.append(self.startup)
        app.on_cleanup.append(self.cleanup)
        app.on_response_prepare.append(self.add_security_headers)
        if not self.cfg.status_port:
            self._admin_routes(app)
        app.router.add_post("/__gate", self.gate_post)
        app.router.add_post("/__gate/api", self.gate_api)
        app.router.add_get("/__client/status", self.client_status)
        app.router.add_route("*", "/{tail:.*}", self.handle)
        return app

    def build_admin_app(self):
        """Page d'administration sur son propre port : autre origine que
        l'interface web d'Emby, petite taille de requete maximale."""
        app = web.Application(middlewares=[self.admin_mw],
                              client_max_size=256 * 1024)
        app.on_response_prepare.append(self.add_admin_headers)

        async def root(request):
            raise web.HTTPFound("/__proxy/")
        app.router.add_get("/", root)
        self._admin_routes(app)
        return app

    def _admin_routes(self, app):
        app.router.add_get("/__proxy/", self.status_page)
        app.router.add_get("/__proxy/login", self.login_page)
        app.router.add_post("/__proxy/login", self.login_post)
        app.router.add_post("/__proxy/logout", self.logout_post)
        app.router.add_get("/__proxy/stats.json", self.status_json)
        app.router.add_get("/__proxy/activity.json", self.activity_json)
        app.router.add_get("/__proxy/security.json", self.security_json)
        app.router.add_get("/__proxy/attempts.json", self.attempts_json)
        app.router.add_get("/__proxy/devices.json", self.devices_json)
        app.router.add_post("/__proxy/blocklists/refresh", self.blocklists_refresh)
        app.router.add_post("/__proxy/devices/delete", self.devices_delete)
        app.router.add_post("/__proxy/purge", self.purge)
        app.router.add_post("/__proxy/unban", self.unban)
        app.router.add_get("/__proxy/config.json", self.config_json)
        app.router.add_post("/__proxy/config", self.config_save)
        app.router.add_post("/__proxy/config/test", self.config_test)
        app.router.add_get("/__proxy/settings.json", self.settings_json)
        app.router.add_post("/__proxy/settings", self.settings_save)
        app.router.add_post("/__proxy/password", self.password_save)
        app.router.add_get("/__proxy/devtrust.json", self.devtrust_json)
        app.router.add_post("/__proxy/devtrust/action", self.devtrust_action)
        app.router.add_get("/__proxy/mfa.json", self.mfa_json)
        app.router.add_post("/__proxy/mfa/setup", self.mfa_setup)
        app.router.add_post("/__proxy/mfa/enable", self.mfa_enable)
        app.router.add_post("/__proxy/mfa/disable", self.mfa_disable)
        app.router.add_post("/__proxy/restart", self.restart_post)
        app.router.add_post("/__proxy/alerts/test", self.alerts_test)
        app.router.add_get("/__proxy/quotas.json", self.quotas_json)
        app.router.add_post("/__proxy/quotas/settings", self.quotas_settings)
        app.router.add_post("/__proxy/quotas/preview", self.quotas_preview)
        app.router.add_post("/__proxy/quotas/import", self.quotas_import)
        app.router.add_post("/__proxy/quotas/action", self.quotas_action)
        app.router.add_post("/__proxy/lang", self.lang_post)
        app.router.add_post("/__proxy/emby_admin", self.emby_admin_post)
        app.router.add_get("/__proxy/logs.json", self.logs_json)
        app.router.add_post("/__proxy/logs/clear", self.logs_clear)

    # -- securite ------------------------------------------------------
    @web.middleware
    async def security_mw(self, request, handler):
        """Chaque requete d'un appareil connu est notee DES SON ARRIVEE dans
        sa fiche (Dernieres requetes), puis completee a la fin : une requete
        qui reste bloquee apparait "en cours", une abandonnee "abandonnee"."""
        request[CLIENT_IP] = self.guard.client_ip(request)
        self._rq_start(request)
        try:
            resp = await self._security_mw(request, handler)
        except (asyncio.CancelledError, ConnectionResetError):
            self._rq_end(request, None)             # l'appli a raccroche
            raise
        except web.HTTPException as exc:
            self._rq_end(request, exc.status)
            raise
        except Exception:
            self._rq_end(request, 500)
            raise
        self._rq_end(request, getattr(resp, "status", None))
        return resp

    def _rq_start(self, request):
        if self.activity is None or request.path.startswith("/__proxy/") \
                or request.path == "/robots.txt":
            return
        # seulement la fiche existante d'un appareil deja accepte par Emby :
        # cle de session connue, ou, sans cle (lecteur video de certaines
        # applis), une adresse ou un compte s'est connecte. Rien n'est cree.
        tok = Activity._auth_fields(request).get("token", "")
        ip = request[CLIENT_IP]
        if tok:
            ok = tok in self.activity.token_user
        else:
            ok = self.auth_ips.get(self.guard.key(ip), 0) > time.time() \
                or self.guard.is_local(ip)
        if not ok:
            return
        card = self.activity.peek(request)
        entry = [time.time(), _safe(request.method, 10),
                 redact(request.path_qs)[:160], None, None]
        if card is not None:
            card.recent.append(entry)
        else:
            # pas (encore) de fiche : lecteur video d'une appli, qui demande le
            # flux sans s'annoncer. Garde par adresse, montre dans les fiches
            # de cette adresse (sinon invisible tant que le flux n'est pas fini)
            entry[2] += "  [hors fiche : %s]" % _safe(
                request.headers.get("User-Agent", "") or "sans nom", 50)
            off = self.activity.ip_recent.setdefault(self.guard.key(ip), deque(maxlen=60))
            off.append(entry)
            request["rq_off"] = off
            if len(self.activity.ip_recent) > 500:
                self.activity.ip_recent.pop(next(iter(self.activity.ip_recent)))
        request["rq_entry"], request["rq_base"] = entry, entry[2]

    def _rq_end(self, request, status, why=""):
        entry = request.get("rq_entry")
        if entry is None or entry[3] is not None:
            return
        note = ""
        if request.get("announced"):
            note = ("  [%s]" % request["announced"] if request["announced"].startswith(
                "reseau local") else "  [adresse annoncee a l'appli : %s]"
                % request["announced"])
        if why:
            note += "  [%s]" % why
        entry[2] += note + request.get("rq_note", "")
        entry[3] = status if status is not None else -1
        entry[4] = int((time.time() - entry[0]) * 1000)

    async def _security_mw(self, request, handler):
        ip = self.guard.client_ip(request)
        request[CLIENT_IP] = ip
        np = norm_path(request.path)
        request[NPATH] = np
        self.stats.requests += 1
        if request.path == "/robots.txt" and request.method in ("GET", "HEAD"):
            # repondu par le proxy lui-meme, a tous (meme bloques ou bannis) :
            # les robots honnetes (Google, Bing, ClaudeBot...) ne reviennent
            # plus ; rien sur Emby n'y figure
            return web.Response(text=ROBOTS_TXT, content_type="text/plain",
                                headers={"Cache-Control": "public, max-age=86400"})
        if "relay" in self.warnings and self.cfg.trusted \
                and self.guard._in(request.remote or "", self.cfg.trusted):
            self.warnings.pop("relay", None)      # relais declare depuis
        if "X-Forwarded-For" in request.headers and "relay" not in self.warnings \
                and not self.guard._in(request.remote or "", self.cfg.trusted) \
                and self.guard.is_local(request.remote or ""):
            self.warnings["relay"] = (
                "Des requetes arrivent par un relais (%s, en-tete "
                "X-Forwarded-For) qui n'est pas declare. Si c'est ton relais "
                "HTTPS, ajoute %s/32 dans la page d'administration, onglet "
                "Configuration, partie Securite, champ \"Relais HTTPS de "
                "confiance\", puis Enregistrer. Sinon tout Internet est vu "
                "comme le reseau local et un bannissement touche tout le monde."
                % (request.remote, request.remote))
            log.warning(self.warnings["relay"])
        if request.path.startswith("/__proxy/") and self.cfg.status_port:
            raise web.HTTPNotFound()          # administration : autre port
        if request.path.startswith("/__proxy/") and self._session_ok(request) \
                and (self.guard.is_local(ip) or self.cfg.status_internet):
            # administrateur deja connecte : jamais bloque par un bannissement
            # (sinon impossible de debannir sa propre adresse)
            return await self._status_gate(request, handler, ip)
        if getattr(self.cfg, "ban_scanners", True) and (
                SCANNER_RE.search(np) or SCANNER_RE.search(request.path)
                or SCANNER_QS_RE.search(request.query_string)):
            return self._scanner(request, ip)
        refus = self.guard.check(ip, np)
        remote = request.remote or ""
        if not refus and self.cfg.trusted and self.cfg.require_relay \
                and not self.guard._in(remote, self.cfg.trusted) \
                and not self.guard.is_local(remote):
            refus = (403, "Connexion directe refusee : passe par l'adresse HTTPS.")
        if refus:
            self.guard.blocked += 1
            known = self._device_card(request)
            cat = ("rate" if refus[0] == 429 else
                   "banned" if refus[1].startswith("Adresse bannie") else
                   "blocklist" if refus[1].startswith("Adresse sur une liste") else
                   "direct" if refus[1].startswith("Connexion directe") else "refused")
            if not (cat == "rate" and known is not None):   # vrai utilisateur trop rapide
                self._attempt(request, ip, cat,
                              user=known.user_name if known is not None else "")
            self._note_request(known, request, refus[0], time.time(), "  [refus du proxy]")
            if refus[0] == 429:
                # debit depasse : note aussi (une ligne par minute et par adresse,
                # les suivantes sont comptees), sinon invisible dans la page
                f = Activity._auth_fields(request)
                self.seclog.add("refused", ip, self.guard.is_local(ip),
                                client=f.get("client", ""), device=f.get("device", ""),
                                detail=refus[1])
                c = self._device_card(request)
                if c is not None:
                    self.activity.event(c, "refused", "Refuse : %s (%s %s)" % (
                        refus[1], request.method, request.path[:80]), merge=60)
            else:
                log.info("refuse %s %s %s : %s", ip, _safe(request.method, 10),
                         _safe(request.path), refus[1])
                f = Activity._auth_fields(request)
                banned = refus[1].startswith("Adresse bannie")
                self.seclog.add("refused", ip, self.guard.is_local(ip),
                                client=f.get("client", ""), device=f.get("device", ""),
                                # adresse bannie : une ligne comptee, pas une par page
                                detail=refus[1] if banned else "%s (%s %s)" % (
                                    refus[1], request.method, request.path[:80]))
                c = self._device_card(request)
                if c is not None:
                    self.activity.event(c, "refused", "Refuse : %s (%s %s)" % (
                        refus[1], request.method, request.path[:80]))
            return web.Response(status=refus[0], text=refus[1])
        if request.path.startswith("/__proxy/"):
            return await self._status_gate(request, handler, ip)
        if getattr(self.cfg, "require_login", True) and not self._may_pass(request, ip, np):
            return self._login_required(request, ip, np)
        if FORGOT_RE.match(np) and not self.guard.is_local(ip):
            self._attempt(request, ip, "admin",
                          what="mot de passe oublie demande depuis Internet")
            return self._refuse(request, ip, 403, "Mot de passe oublie : uniquement "
                                "depuis le reseau local")
        why = await self._admin_refusal(request, ip, np)
        if why:
            return self._refuse(request, ip, 403, why)
        return await handler(request)

    @web.middleware
    async def admin_mw(self, request, handler):
        ip = self.guard.client_ip(request)
        request[CLIENT_IP] = ip
        request[NPATH] = norm_path(request.path)
        if not (self.guard.is_local(ip) or self.cfg.status_internet):
            raise web.HTTPNotFound()
        if not request.path.startswith("/__proxy/"):
            return await handler(request)
        if not self._session_ok(request):
            refus = self.guard.check(ip, request[NPATH])
            if refus:
                return web.Response(status=refus[0], text=refus[1])
        return await self._status_gate(request, handler, ip)

    async def add_admin_headers(self, request, response):
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        # "same-origin" et pas "no-referrer" : avec no-referrer, le navigateur
        # envoie "Origin: null" sur nos propres formulaires, qui seraient
        # alors refuses comme venant d'un site piege.
        h["Referrer-Policy"] = "same-origin"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        h.pop("Server", None)
        if self.cfg.tls_cert:
            h["Strict-Transport-Security"] = "max-age=31536000"

    # -- page d'etat : reseau local + mot de passe + anti-site-piege -------
    async def _status_gate(self, request, handler, ip):
        if not (self.guard.is_local(ip) or self.cfg.status_internet):
            raise web.HTTPNotFound()
        if request.path == "/__proxy/login":
            if request.method == "POST" and not self._same_origin(request):
                return web.Response(status=403, text="Origine refusee.")
            return await handler(request)
        if not self._session_ok(request):
            if request.method == "GET" and request.path == "/__proxy/":
                raise web.HTTPSeeOther("/__proxy/login")
            return web.json_response({"error": "connexion requise"}, status=401)
        if request.method == "POST" and not self._same_origin(request):
            return web.Response(status=403, text="Origine refusee.")
        resp = await handler(request)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def _same_origin(self, request):
        """Un site piege ouvert dans le navigateur ne doit pas pouvoir agir
        sur la page d'etat : la demande doit venir de la page elle-meme."""
        owns = {"%s://%s" % (request.scheme, request.host)}
        if self.guard._in(request.remote or "", self.cfg.trusted):
            proto = request.headers.get("X-Forwarded-Proto", request.scheme)
            host = request.headers.get("X-Forwarded-Host", request.host)
            owns.add("%s://%s" % (proto.split(",")[0].strip(),
                                  host.split(",")[0].strip()))
        # Sec-Fetch-Site est pose par le navigateur lui-meme (aucune page ne
        # peut le falsifier) : la reponse la plus sure quand il est present.
        site = request.headers.get("Sec-Fetch-Site", "")
        if site:
            return site == "same-origin"
        origin = request.headers.get("Origin")
        if origin and origin != "null":
            return origin in owns
        ref = request.headers.get("Referer", "")
        return any(ref == o or ref.startswith(o + "/") for o in owns)

    def _session_ok(self, request):
        tok = request.cookies.get("epx_session", "")
        exp = self.sessions.get(tok) if tok else None
        if exp and exp > time.time():
            return True
        if tok:
            self.sessions.pop(tok, None)
        return False

    async def add_security_headers(self, request, response):
        h = response.headers
        # Protections du navigateur : sur les pages, scripts et styles
        # seulement. Les reponses de l'API et les flux (playlists HLS, video,
        # images) partent telles qu'Emby les envoie : un lecteur video
        # (Xbox, Android TV...) ne doit voir aucune difference avec Emby.
        ct = h.get("Content-Type", "").split(";")[0].strip().lower()
        if ct in ("text/html", "text/css", "text/javascript", "application/javascript",
                  "application/x-javascript", "text/plain", ""):
            h.setdefault("X-Content-Type-Options", "nosniff")
            h.setdefault("Referrer-Policy", "same-origin")
            h.setdefault("X-Frame-Options", "SAMEORIGIN")
        h.pop("Server", None)
        h.pop("X-Powered-By", None)
        if self.cfg.tls_cert:
            h.setdefault("Strict-Transport-Security", "max-age=31536000")

    # -- aiguillage ----------------------------------------------------
    def landing(self, request):
        """Page d'accueil (navigateur) : on est bien sur le proxy, test de
        connexion a Emby, puis bouton vers Emby."""
        lang = self.cfg.language
        t = lambda x: _html_escape(tr(x, lang))      # noqa: E731
        proto, host = self._public_origin(request)
        ip = request[CLIENT_IP]
        secure = proto == "https"
        rows = [
            (t("Adresse utilisée"), _html_escape("%s://%s" % (proto, host))),
            (t("Type de connexion"), t("chiffrée (HTTPS)") if secure else
             t("non chiffrée (HTTP)")),
            (t("Ton adresse IP"), _html_escape(ip) + " · " + (
                t("réseau local") if self.guard.is_local(ip) else t("Internet"))),
            (t("Version du proxy"), __version__),
        ]
        notice = self._admin_notice(request)
        if notice:
            rows.append((t("Administration d'Emby"), "\u26a0 " + _html_escape(notice)))
        html = (LANDING_HTML.replace("@@LANG@@", lang)
                .replace("@@TITLE@@", t("Connecté via Emby Proxy"))
                .replace("@@SUB@@", t("Tu passes par le proxy sécurisé, et non "
                                      "directement par le serveur Emby."))
                .replace("@@ROWS@@", "".join(
                    "<tr><th>%s</th><td>%s</td></tr>" % r for r in rows))
                .replace("@@TEST@@", t("Test de connexion"))
                .replace("@@T_PROXY@@", t("Proxy"))
                .replace("@@T_EMBY@@", t("Serveur Emby"))
                .replace("@@OK_PROXY@@", t("répond"))
                .replace("@@WAIT@@", t("test en cours…"))
                .replace("@@OK_EMBY@@", t("répond"))
                .replace("@@KO_EMBY@@", t("ne répond pas"))
                .replace("@@VERSION@@", t("version"))
                .replace("@@GO@@", t("Continuer vers Emby"))
                .replace("@@RETRY@@", t("Refaire le test")))
        return web.Response(text=html, content_type="text/html",
                            headers={"Cache-Control": "no-store"})

    def _device_card(self, request):
        """Fiche de l'appareil pour une requete refusee par le proxy : seulement
        si son jeton a deja ete accepte par Emby (un vrai utilisateur). Robots
        et inconnus : onglet Securite seulement, pas de fiche."""
        if not self.activity:
            return None
        tok = Activity._auth_fields(request).get("token", "")
        if not tok or tok not in self.activity.token_user:
            return None
        return self.activity.identify(request, trusted=True)

    # -- administration d'Emby depuis Internet : interdite / lecture seule --
    async def _admin_refusal(self, request, ip, np):
        """-> raison du refus, ou "" si la requete passe."""
        mode = getattr(self.cfg, "admin_mode", "NONE")
        if mode == "FULL" or self.guard.is_local(ip):
            return ""
        write = request.method not in ("GET", "HEAD", "OPTIONS")
        if mode == "VIEW" and write and ADMIN_RE.match(np):
            return "Administration d'Emby en lecture seule depuis Internet."
        dash = request.method == "GET" and DASH_RE.match(np) and not (
            np.lower().startswith("/sessions") and
            ({k.lower() for k in request.query} &
             {"deviceid", "controllablebyuserid", "id"}))
        if not (dash and mode == "NONE") and not (write and ADMIN_WRITE_RE.match(np)):
            return ""
        if await self._is_admin_request(request):
            return ("Administration d'Emby interdite depuis Internet." if mode == "NONE"
                    else "Administration d'Emby en lecture seule depuis Internet.")
        return ""

    async def _is_admin_request(self, request):
        """La cle de session est-elle celle d'un compte administrateur ?"""
        if not self.activity:
            return False
        tok = Activity._auth_fields(request).get("token", "")
        uid = self.activity.token_user.get(tok, "") if tok else ""
        if not uid:
            m = RE_ANYUID.match(npath(request))
            uid = m.group("uid").lower() if m else ""
        if not uid:
            return False
        known = self.admin_cache.get(uid)
        if known and known[1] > time.time():
            return known[0]
        params, headers = {}, {}
        if self.cfg.api_key:
            params["api_key"] = self.cfg.api_key
        elif tok:
            headers["X-Emby-Token"] = tok
        else:
            return False
        try:
            async with self.session.get("%s/emby/Users/%s" % (self.cfg.upstream, uid),
                                        params=params, headers=headers,
                                        timeout=ClientTimeout(total=8)) as r:
                raw = await r.read()
                if r.status != 200:
                    return False
                d = json.loads(_decode(raw, r.headers.get("Content-Encoding")))
        except (ClientError, asyncio.TimeoutError, OSError, ValueError):
            return False
        admin = bool((d.get("Policy") or {}).get("IsAdministrator"))
        self.admin_cache[uid] = (admin, time.time() + 600)
        return admin

    def _attempt(self, request, ip, cat, what=None, user="", keyhash=""):
        """Note une tentative suspecte (onglet Activite, Tentatives suspectes)."""
        if not ip:
            return
        f = Activity._auth_fields(request)
        agent = " / ".join(x for x in (f.get("client", ""), f.get("device", "")) if x) \
            or request.headers.get("User-Agent", "")
        if what is None:
            what = "%s %s" % (_safe(request.method, 10), _safe(request.path_qs, 120))
        uid = self._target_uid(request)
        if uid and self.activity and uid not in self.activity.info.users \
                and len(self.activity.info.pending_users) < 1000:
            self.activity.info.pending_users.add(uid)     # nom demande a Emby
        self.attempts.record(self.guard.key(ip), ip, self.guard.is_local(ip), cat,
                             what, user, agent, uid=uid, keyhash=keyhash)

    _PUBLIC_NOISE = re.compile(r"^/(?:$|web(?:/|$)|favicon\.ico$|robots\.txt$|"
                               r"System/Ping)", re.I)

    def _note_public(self, request, np, is_login, status):
        """Ce qu'une adresse d'Internet SANS connexion a obtenu (liste des
        comptes, infos du serveur...) : visible sur sa fiche de tentatives."""
        ip = request.get(CLIENT_IP, "")
        if not ip or is_login or self.guard.is_local(ip) or self._has_token(request) \
                or not PUBLIC_RE.match(np) or self._PUBLIC_NOISE.match(np):
            return
        self.attempts.saw(self.guard.key(ip), "%s %s -> %s" % (
            _safe(request.method, 10), _safe(request.path_qs, 120), status))

    @staticmethod
    def _target_uid(request):
        """Compte Emby designe par la requete (adresse ou parametre UserId)."""
        m = RE_ANYUID.match(npath(request))
        uid = (m.group("uid") if m else "") or next(
            (v for k, v in request.query.items() if k.lower() == "userid"), "")
        uid = str(uid).lower()
        return uid if re.fullmatch(r"[0-9a-f]{32}", uid) else ""

    def _refuse(self, request, ip, status, why):
        self.guard.blocked += 1
        f = Activity._auth_fields(request)
        self.seclog.add("refused", ip, self.guard.is_local(ip),
                        client=f.get("client", ""), device=f.get("device", ""),
                        detail="%s (%s %s)" % (why, request.method, request.path[:80]))
        c = self._device_card(request)
        if c is not None:
            self.activity.event(c, "refused", "Refuse : %s (%s %s)" % (
                why, request.method, request.path[:80]), merge=60)
        self._attempt(request, ip, "admin", user=c.user_name if c is not None else "")
        self._note_request(c, request, status, time.time(), "  [refus du proxy]")
        return web.Response(status=status, text=why)

    # -- connexion Emby obligatoire depuis Internet ------------------------
    def _has_token(self, request):
        return bool(Activity._auth_fields(request).get("token"))

    def _may_pass(self, request, ip, np):
        if self.guard.is_local(ip) or PUBLIC_RE.match(np):
            return True
        if request.method == "OPTIONS":
            return True                      # pre-requete CORS des applis (sans jeton)
        if self._has_token(request):
            return True                      # Emby verifie lui-meme la cle de session
        # adresse ou un utilisateur s'est connecte (images, flux video lus
        # par le lecteur sans cle de session)
        return self.auth_ips.get(self.guard.key(ip), 0) > time.time()

    def _mark_authenticated(self, request):
        ip = request.get(CLIENT_IP, "")
        if ip and not self.guard.is_local(ip):
            if len(self.auth_ips) > 20000:
                now = time.time()
                for k in [k for k, v in self.auth_ips.items() if v < now]:
                    del self.auth_ips[k]
            self.auth_ips[self.guard.key(ip)] = time.time() + max(
                self.cfg.session_hours, 12) * 3600

    def _login_required(self, request, ip, np):
        """Visiteur d'Internet non connecte qui demande autre chose que la page
        de connexion : refuse ; trop de refus sans jamais se connecter = banni."""
        self.guard.blocked += 1
        key = self.guard.key(ip)
        now = time.time()
        hits = self.anon_hits.setdefault(key, deque(maxlen=200))
        hits.append(now)
        while hits and now - hits[0] > 600:
            hits.popleft()
        self._attempt(request, ip, "anon")
        self.seclog.add("refused", ip, False,
                        client=request.headers.get("User-Agent", "")[:60],
                        detail="Connexion Emby requise (%s %s)" % (
                            _safe(request.method, 10), _safe(request.path, 80)),
                        merge_key="login_required")
        if len(hits) >= 30 and self.guard.banned.get(key, 0) <= now:
            self.guard.banned[key] = PERMANENT_BAN
            self.seclog.add("ban", ip, False, detail="robot : %d requetes sans "
                            "connexion en 10 min" % len(hits), ban_key=key)
            log.warning("robot banni : %s (%d requetes sans connexion)", ip, len(hits))
        if len(self.anon_hits) > 20000:
            self.anon_hits.clear()
        return web.json_response({"error": "login required"}, status=401)

    BAD_KEYS_MAX = 3            # cles DIFFERENTES refusees avant bannissement

    def _bad_token(self, request):
        """Cle de session (ou cle API) refusee par Emby. On compte les cles
        DIFFERENTES : une appli dont la session a expire renvoie toujours la
        meme ; quelqu'un qui en essaie plusieurs cherche a en deviner une.
        3 cles differentes refusees en 10 min depuis Internet = banni."""
        ip = request.get(CLIENT_IP, "")
        if not ip or self.guard.is_local(ip):
            return
        tok = Activity._auth_fields(request).get("token", "")
        key = self.guard.key(ip)
        now = time.time()
        kh = hashlib.sha256(tok.encode()).hexdigest()[:16]
        self._attempt(request, ip, "bad_key", keyhash=kh)
        tried = self.badtok_hits.setdefault(key, {})
        tried[kh] = now
        for k in [k for k, t in tried.items() if now - t > 600]:
            del tried[k]
        if len(tried) >= self.BAD_KEYS_MAX and self.guard.banned.get(key, 0) <= now:
            self.guard.banned[key] = PERMANENT_BAN
            self.seclog.add("ban", ip, False, detail="robot : %d cles de session "
                            "refusees en 10 min" % len(tried), ban_key=key)
            log.warning("robot banni : %s (%d cles de session differentes refusees)",
                        ip, len(tried))
        if len(self.badtok_hits) > 20000:
            self.badtok_hits.clear()

    def _scanner(self, request, ip):
        """Robot qui cherche des failles : banni des sa premiere tentative
        (jamais une adresse du reseau local, qui peut etre le relais HTTPS)."""
        self.guard.blocked += 1
        self._attempt(request, ip, "robot")
        if not self.guard.is_local(ip):
            key = self.guard.key(ip)
            first = self.guard.banned.get(key, 0) <= time.time()
            self.guard.banned[key] = PERMANENT_BAN
            if first:
                self.seclog.add("ban", ip, False,
                                client=request.headers.get("User-Agent", "")[:60],
                                detail="robot : recherche de failles (%s %s)" % (
                                    _safe(request.method, 10), _safe(request.path, 80)),
                                ban_key=key)
                log.warning("robot banni : %s (%s %s)", ip, _safe(request.method, 10),
                            _safe(request.path))
        return web.Response(status=404, text="Not found")

    async def handle(self, request):
        if self._gate_needed(request):
            return self._gate_form(request)
        if request.method == "GET" and request.path in ("/", "/emby", "/emby/") \
                and getattr(self.cfg, "landing_page", True) \
                and "text/html" in request.headers.get("Accept", "") \
                and "Mozilla" in request.headers.get("User-Agent", ""):
            return self.landing(request)
        if (request.headers.get("Upgrade", "").lower() == "websocket"
                and request.method == "GET"):
            return await self.proxy_ws(request)
        if request.method in ("GET", "HEAD") and IMAGE_RE.match(npath(request)):
            return await self.proxy_image(request)
        return await self.proxy_http(request)

    def _up_headers(self, request, drop=()):
        h = {k: v for k, v in request.headers.items()
             if k.lower() not in HOP and k.lower() not in drop
             and k.lower() not in FORWARD_HDRS}
        ip = request[CLIENT_IP]
        prev = request.headers.get("X-Forwarded-For")
        if getattr(self.cfg, "forward_ip", True):
            # relais de confiance : on prolonge sa chaine avec SON adresse
            # (visiteur, relais) ; sinon on ignore ce que le client pretend
            h["X-Forwarded-For"] = "%s, %s" % (prev, request.remote) if prev and \
                self.guard._in(request.remote or "", self.cfg.trusted) else ip
            h["X-Real-IP"] = ip
        # sinon : aucune adresse de visiteur, Emby ne voit que le proxy (local)
        proto, host = self._public_origin(request)
        h["X-Forwarded-Proto"] = proto
        h["X-Forwarded-Host"] = host
        return h

    def _emby_down(self, request):
        """Emby injoignable. Sur le reseau local, on explique ou le regler."""
        ip = request.get(CLIENT_IP, "")
        if not self.guard.is_local(ip):
            return web.Response(status=502, text="Serveur Emby injoignable.")
        admin = "http://%s:%d/" % ((request.host or "").rsplit(":", 1)[0] or "127.0.0.1",
                                    self.cfg.status_port or self.cfg.listen_port)
        if request.path.startswith(("/emby/", "/mediabrowser/", "/Users", "/Items")):
            return web.Response(status=502, text="Serveur Emby injoignable (%s)."
                                % self.cfg.upstream)
        html = ("<!doctype html><meta charset=utf-8><title>Emby injoignable</title>"
                "<body style='font:16px system-ui;background:#16181f;color:#e4e6ec;"
                "padding:30px'><h2>Le proxy fonctionne, mais Emby ne repond pas</h2>"
                "<p>Adresse d'Emby utilisee : <b>%s</b></p><p>Pour la changer : page "
                "d'administration <a style='color:#5aaaeb' href='%s'>%s</a>, onglet "
                "<b>Configuration</b>.</p><p>Ou en ligne de commande, dans le dossier "
                "du proxy :<br><code>python emby_proxy.py --emby "
                "http://ADRESSE-EMBY:8096</code></p>"
                % (self.cfg.upstream, admin, admin))
        return web.Response(status=502, text=html, content_type="text/html")

    def _relay_peer(self, request):
        """La connexion vient d'un relais (proxy inverse) : declare, ou sur le
        reseau local. Seule l'adresse du visiteur (X-Forwarded-For) exige un
        relais declare ; le schema et le nom public d'un relais local sont
        toujours repris (ils ne servent qu'a ecrire des adresses)."""
        remote = request.remote or ""
        return self.guard._in(remote, self.cfg.trusted) or self.guard.is_local(remote)

    def _public_origin(self, request, certain=False):
        """Schema et nom vus par l'utilisateur (https://emby.exemple.fr derriere
        un relais HTTPS). certain=True : renvoie aussi si on en est sur."""
        proto, host = request.scheme, request.host
        sure = "X-Forwarded-For" not in request.headers     # connexion directe
        if self._relay_peer(request):
            fp = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip()
            fh = request.headers.get("X-Forwarded-Host", "").split(",")[0].strip()
            if fp.lower() in ("http", "https"):
                proto, sure = fp.lower(), True
            if fh:
                host = fh
        return (proto, host, sure) if certain else (proto, host)

    def _rewrite_location(self, value, request):
        """Une redirection d'Emby ne doit pas devoiler son adresse."""
        if value.startswith(self.cfg.upstream):
            return value[len(self.cfg.upstream):] or "/"
        return value

    # -- HTTP generique (pages, API, video...) ---------------------------
    @staticmethod
    def _note_request(c, request, status, t0, note=""):
        """Derniere requete d'un appareil (fiche Activite, pour comprendre ce
        qu'une appli demande vraiment ; cles masquees)."""
        if c is None:
            return
        entry = request.get("rq_entry")
        if entry is not None:            # ligne deja notee a l'arrivee
            off = request.get("rq_off")
            if off is not None:          # notee hors fiche : la fiche est connue
                request["rq_off"] = None
                try:
                    off.remove(entry)
                except ValueError:
                    pass
                base = entry[2].split("  [hors fiche : ")[0]
                entry[2] = base + entry[2][len(request["rq_base"]):]
                request["rq_base"] = base
                c.recent.append(entry)
            if "WebSocket" in note:      # etat du WebSocket : sur la meme ligne
                entry[2] = request["rq_base"] + note
                entry[3], entry[4] = status, int((time.time() - t0) * 1000)
            else:
                request["rq_note"] = request.get("rq_note", "") + note
            return
        if request.get("announced"):
            note += ("  [%s]" % request["announced"] if request["announced"].startswith(
                "reseau local") else "  [adresse annoncee a l'appli : %s]" % request["announced"])
        line = [time.time(), _safe(request.method, 10),
                redact(request.path_qs)[:160] + note, status,
                int((time.time() - t0) * 1000)]
        ws = request.get("ws_line")
        if ws is not None and "WebSocket" in note:   # etats successifs : une ligne
            ws[2:] = line[2:]
            return
        if "WebSocket" in note:
            request["ws_line"] = line
        c.recent.append(line)

    async def proxy_http(self, request):
        """Telechargements : pas plus de max_downloads films a la fois par
        compte (plusieurs connexions pour le meme film comptent pour un)."""
        m = request.method == "GET" and RE_DOWNLOAD.match(npath(request))
        if not m:
            return await self._proxy_http(request)
        tok = Activity._auth_fields(request).get("token", "")
        uid = self.activity.token_user.get(tok, "") if self.activity and tok else ""
        who = uid or "ip:" + self.guard.key(request[CLIENT_IP])
        item = m.group("item")
        cur = self.downloads.setdefault(who, {})
        limit = getattr(self.cfg, "max_downloads", 0)
        if limit and item not in cur and len(cur) >= limit:
            if not cur:
                self.downloads.pop(who, None)
            return await self._download_refused(request, tok, tr(
                "Trop de téléchargements en même temps (%d au maximum) : "
                "attends la fin d'un téléchargement.", self.cfg.language) % limit,
                "Telechargements simultanes : limite de %d atteinte" % limit)
        over = self.dlquota.refusal(self.cfg, who, item)
        if over:
            if not cur:
                self.downloads.pop(who, None)
            per = tr({"daily": "par jour", "weekly": "par semaine",
                      "monthly": "par mois"}[self.cfg.dl_period], self.cfg.language)
            if over[0] == "gb":
                why = tr("Quota de téléchargement atteint : %s Go %s.",
                         self.cfg.language) % ("%g" % over[1], per)
            else:
                why = tr("Quota de téléchargement atteint : %d film(s) %s.",
                         self.cfg.language) % (over[1], per)
            return await self._download_refused(
                request, tok, why, "Quota de telechargement atteint (%s %s, %s)" % (
                    "%g" % over[1], "Go" if over[0] == "gb" else "films",
                    self.cfg.dl_period))
        name = self.activity.info.users.get(uid, "") if self.activity and uid else ""
        use = self.dlquota.start(self.cfg, who, item, name)
        acc = request["dl_acc"] = [0]
        cur[item] = cur.get(item, 0) + 1
        try:
            return await self._proxy_http(request)
        finally:
            if acc[0]:
                use["bytes"] += acc[0]
                self.dlquota._dirty = True
            self.dlquota.flush()
            cur[item] -= 1
            if cur[item] <= 0:
                cur.pop(item, None)
            if not cur:
                self.downloads.pop(who, None)

    async def _download_refused(self, request, tok, why, detail):
        ip = request[CLIENT_IP]
        self.guard.blocked += 1
        f = Activity._auth_fields(request)
        c = self._device_card(request)
        self.seclog.add("refused", ip, self.guard.is_local(ip),
                        user=c.user_name if c is not None else "",
                        client=f.get("client", ""), device=f.get("device", ""),
                        detail=detail)
        if c is not None:
            self.activity.event(c, "refused", "Refuse : " + detail, merge=60)
        # Navigateur : un telechargement refuse avec une erreur fait afficher
        # au navigateur SA page d'erreur ("probleme sur ce site, 429") a la
        # place d'Emby. Le message est donc affiche dans Emby lui-meme (par sa
        # connexion en direct) et le navigateur reste ou il est (204).
        if "Mozilla" in request.headers.get("User-Agent", "") and tok and self.activity:
            devs = {x.device_id for x in self.activity.clients.values()
                    if x.token == tok and x.device_id and self.ws_by_device.get(x.device_id)}
            sent = 0
            for dev in devs:
                try:
                    sent += await self.push_message(dev, "Emby Proxy", why, 12000,
                                                    route="command")
                except Exception:
                    log.exception("message de telechargement refuse")
            if sent:
                self._note_request(c, request, 204, time.time(),
                                   "  [refus du proxy, message affiche dans Emby]")
                return web.Response(status=204)
        self._note_request(c, request, 429, time.time(), "  [refus du proxy]")
        return web.Response(status=429, text=why, headers={"Retry-After": "60"})

    async def _proxy_http(self, request):
        t_start = time.time()
        url = self.cfg.upstream + request.raw_path
        data = request.content if request.body_exists else None
        act, c, todo, tee = self.activity, None, [], False
        headers = self._up_headers(request)
        np = npath(request)
        is_login = request.method == "POST" and bool(LOGIN_RE.match(np))
        body_json = None
        if request.method == "POST" and request.body_exists and (
                is_login or (act and RE_PLAYING.match(np))):
            try:                                     # petit JSON : on le lit,
                data = await read_limited(request, 256 * 1024)   # borne
            except TooLarge:
                return web.Response(status=413, text="Requete trop grosse.")
            try:
                body_json = json.loads(data or b"{}")
            except ValueError:
                body_json = None
            if body_json is None and "form" in request.headers.get("Content-Type", ""):
                # applis Android : identifiants envoyes en formulaire
                try:
                    body_json = dict(parse_qsl(data.decode("utf-8", "replace")))
                except ValueError:
                    body_json = None
        elif request.body_exists and request.method in ("POST", "PUT", "PATCH",
                                                         "DELETE"):
            # Corps lu en entier puis envoye a Emby avec sa longueur exacte
            # (demande de lecture PlaybackInfo et son profil d'appareil...) :
            # jamais "en morceaux", que certains serveurs lisent mal.
            cl = request.content_length
            if cl is None or cl <= 8 * 1024 * 1024:
                try:
                    data = await read_limited(request, cl if cl is not None
                                              else 32 * 1024 * 1024)
                except TooLarge:
                    return web.Response(status=413, text="Requete trop grosse.")
        if act and act.wants_body(request):
            # pour lire la reponse : compression seulement si l'appli l'accepte
            # elle-meme (une appli qui ne l'attend pas ne pourrait pas la lire)
            acc = {x.split(";")[0].strip().lower() for x in
                   request.headers.get("Accept-Encoding", "").split(",")}
            for k in [k for k in headers if k.lower() == "accept-encoding"]:
                del headers[k]
            headers["Accept-Encoding"] = ", ".join(
                x for x in ("gzip", "deflate") if x in acc) or "identity"
        try:
            up = await self.session.request(
                request.method, url, headers=headers,
                data=data, allow_redirects=False)
        except (ClientError, asyncio.TimeoutError, OSError) as exc:
            self.stats.upstream_errors += 1
            log.warning("Emby injoignable (%s %s) : %s", _safe(request.method, 10),
                        _safe(request.path), exc)
            return self._emby_down(request)
        if is_login and up.status in (401, 403) and isinstance(body_json, dict) \
                and self._devgate_on():
            up2 = await self._login_code_retry(request, url, headers, body_json)
            if up2 is not None:               # vrai mot de passe + code a 6 chiffres
                up.release()
                up = up2
        if act:
            # L'activite n'est attribuee a un utilisateur qu'une fois la
            # requete acceptee par Emby : sinon n'importe qui pourrait, sans
            # compte, ecrire de fausses actions dans la fiche d'un autre.
            # 401 / 403 : jeton refuse. Les autres erreurs (500...) viennent
            # d'une requete authentifiee : elles vont dans la fiche de l'appareil
            trusted = up.status not in (401, 403, 407)
            c = act.identify(request, trusted=trusted)
            if trusted or is_login:
                todo = act.before(c, request, body_json)
            tee = trusted and act.wants_body(request)
        login_raw = None
        try:
            if is_login and up.status == 200 and self._devgate_on():
                # nouvel appareil : la connexion n'est rendue a l'appli que s'il
                # est autorise pour ce compte
                login_raw = await up.read()
                refused = await self._device_gate(request, login_raw, up)
                if refused is not None:
                    todo = []
                    request["rq_note"] = request.get("rq_note", "") + \
                        "  [appareil a valider : connexion refusee]"
                    return refused
            if is_login and up.status in (200, 401, 403):
                self._record_login(request, body_json, up.status == 200)
            if up.status < 400 and (is_login or (
                    not PUBLIC_RE.match(np) and self._has_token(request))):
                self._mark_authenticated(request)
            if request.method == "GET" and up.status == 200 and RE_SYSINFO.match(np) \
                    and "json" in up.headers.get("Content-Type", ""):
                return await self._sysinfo(request, up)
            if request.method == "GET" and up.status == 200 and RE_ENDPOINT.match(np) \
                    and not self.guard.is_local(request[CLIENT_IP]):
                return await self._endpoint(request, up)
            if request.method == "GET" and up.status == 200 and RE_BRANDING.match(np) \
                    and "json" in up.headers.get("Content-Type", "") \
                    and (self._admin_notice(request) or self._device_notice(request)):
                return await self._branding(request, up)
            resp = web.StreamResponse(status=up.status, reason=up.reason)
            for k, v in up.headers.items():
                lk = k.lower()
                if lk in HOP:
                    continue
                if lk == "location":
                    v = self._rewrite_location(v, request)
                resp.headers.add(k, v)
            await resp.prepare(request)
            buf = bytearray() if tee and up.status == 200 and "json" in \
                up.headers.get("Content-Type", "") else None
            if request.method != "HEAD":
                dl = request.get("dl_acc") if up.status in (200, 206) else None
                async for chunk in self._body_chunks(up, login_raw):
                    await resp.write(chunk)
                    if c is not None:
                        c.bytes_out += len(chunk)
                    if dl is not None:
                        dl[0] += len(chunk)     # quota de telechargement en Go
                    if buf is not None and len(buf) < 8_000_000:
                        buf.extend(chunk)
            await resp.write_eof()
            if buf:
                try:
                    act.learn_response(c, request, json.loads(
                        _decode(bytes(buf), up.headers.get("Content-Encoding"))))
                except (ValueError, OSError, zlib.error):
                    pass
            return resp
        except (ConnectionResetError, asyncio.CancelledError):
            raise                            # le client a ferme : on lache
        finally:
            if act and todo:
                act.after(c, todo, up.status)
            if request.method == "POST" and up.status < 400:
                mp = RE_PLAYING.match(np)
                if mp and not mp.group("what"):
                    self.quota.wake()            # debut de lecture : quotas tout de suite
            if up.status == 401 and not is_login and self._has_token(request):
                self._bad_token(request)
            self._note_public(request, np, is_login, up.status)
            self._note_request(c, request, up.status, t_start)
            if act and c is not None and c.user_id and up.status >= 400 \
                    and not is_login \
                    and not any(k in ("pbinfo", "stream", "login", "delete")
                                for k, _ in todo):
                # toute autre erreur d'Emby : visible dans la fiche de l'appareil
                act.event(c, "refused", "Erreur Emby HTTP %d : %s %s" % (
                    up.status, _safe(request.method, 10), _safe(request.path, 100)),
                    merge=60)
            up.release()

    def _admin_notice(self, request):
        """Texte a afficher depuis Internet quand l'administration d'Emby n'y
        est pas autorisee ; "" sinon (reseau local, ou autorisee)."""
        mode = getattr(self.cfg, "admin_mode", "NONE")
        ip = request.get(CLIENT_IP, "")
        if mode == "FULL" or not ip or self.guard.is_local(ip):
            return ""
        return tr(ADMIN_NOTICE[mode], self.cfg.language)

    @staticmethod
    async def _body_chunks(up, already=None):
        if already is not None:          # corps deja lu (connexion examinee)
            yield already
            return
        async for chunk in up.content.iter_chunked(CHUNK):
            yield chunk

    # -- validation des nouveaux appareils --------------------------------
    def _devgate_on(self):
        return bool(getattr(self.cfg, "device_validation", False)
                    and self.devtrust.imported)

    def _gate_exempt(self, ip):
        return self.guard.is_local(ip) and not self.cfg.device_validation_local

    def _device_notice(self, request):
        """Texte ajoute a l'ecran de connexion d'Emby (applis, navigateur)."""
        ip = request.get(CLIENT_IP, "")
        if not self._devgate_on() or not ip or self._gate_exempt(ip):
            return ""
        return tr("Nouvel appareil : dans le champ du mot de passe, tape ton mot de "
                  "passe suivi du code à 6 chiffres de Google Authenticator (exemple : "
                  "motdepasse123456). Pas encore de QR code ? Ouvre %s dans un "
                  "navigateur.", self.cfg.language) % ("%s://%s" % self._public_origin(request))

    def _gate_cookie_uid(self, request):
        return self.devtrust.cookie_uid(request.cookies.get("epx_dev", ""))

    async def _emby_logout(self, token):
        try:
            async with self.session.post("%s/emby/Sessions/Logout" % self.cfg.upstream,
                                         headers={"X-Emby-Token": token},
                                         timeout=ClientTimeout(total=8)) as r:
                await r.read()
        except (ClientError, asyncio.TimeoutError, OSError):
            pass

    async def _login_code_retry(self, request, url, headers, body):
        """Connexion refusee par Emby et mot de passe termine par 6 chiffres :
        l'utilisateur a peut-etre colle son code a 6 chiffres a la fin (seule
        facon de le donner dans une appli). Nouvel essai sans ces chiffres.
        -> reponse d'Emby (200) si le vrai mot de passe est bon, sinon None."""
        key = next((k for k in body if str(k).lower() == "pw"), None)
        m = re.fullmatch(r"(.*?)[ ]?(\d{6})", str(body.get(key) or ""), re.S) if key else None
        if not m:
            return None
        new = dict(body)
        new[key] = m.group(1)
        h = {k: v for k, v in headers.items()
             if k.lower() not in ("content-length", "content-type")}
        if "json" in request.headers.get("Content-Type", "").lower():
            payload, h["Content-Type"] = json.dumps(new).encode("utf-8"), "application/json"
        else:
            payload = urlencode(new).encode("utf-8")
            h["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            up2 = await self.session.request("POST", url, headers=h, data=payload,
                                             allow_redirects=False)
        except (ClientError, asyncio.TimeoutError, OSError):
            return None
        if up2.status != 200:
            up2.release()
            return None
        request["dev_code"] = m.group(2)
        return up2

    async def _device_gate(self, request, raw, up):
        """Connexion reussie aupres d'Emby. -> None si l'appareil est valide
        pour ce compte (deja connu, ou code a 6 chiffres donne), sinon la
        reponse de refus (et la session ouverte chez Emby est refermee)."""
        try:
            data = json.loads(_decode(raw, up.headers.get("Content-Encoding")))
            uid = str(data["User"]["Id"]).lower()
            name = str(data["User"].get("Name") or "")
            token = str(data.get("AccessToken") or "")
        except (ValueError, OSError, zlib.error, KeyError, TypeError, AttributeError):
            return None                       # reponse inattendue : comme Emby
        ip = request[CLIENT_IP]
        f = Activity._auth_fields(request)
        dev = f.get("deviceid", "")
        dname, app = _safe(f.get("device", ""), 60), _safe(f.get("client", ""), 60)
        st, days = self.devtrust, self.cfg.device_validation_days
        code = request.get("dev_code")
        why = ""
        if st.is_exempt(uid):
            return None                       # compte dispense : mot de passe seul
        if code is not None:                  # mot de passe + code a 6 chiffres
            if st.check_code(uid, code, self.cfg.path.parent):
                if dev:
                    st.trust(uid, dev, dname, app)
                self.seclog.add("config", ip, self.guard.is_local(ip), user=name,
                                client=app, device=dname,
                                detail="double authentification : appareil valide par "
                                       "son code (%d jours)" % days)
                return None
            why = "code a 6 chiffres faux"
            self._device_fail(request, "code faux pour « %s »" % _safe(name, 40))
        elif self._gate_exempt(ip):
            if dev and not st.is_trusted(uid, dev, days):
                st.trust(uid, dev, dname, app)     # a la maison : valide d'office
            return None
        elif dev and st.is_trusted(uid, dev, days):
            return None
        elif dev and self._gate_cookie_uid(request) == uid:
            st.trust(uid, dev, dname, app)         # navigateur valide sur la page du proxy
            return None
        if dev and not why:
            st.ask(uid, dev, dname, app, ip)
            st.users.setdefault(uid, {})["name"] = name
        if token:
            await self._emby_logout(token)
        self.guard.blocked += 1
        self.seclog.add("refused", ip, self.guard.is_local(ip), user=name,
                        client=app, device=dname,
                        detail="Double authentification : connexion refusee (%s)" % (
                            why or "appareil inconnu, code a 6 chiffres attendu"))
        log.info("double authentification : %s refuse (%s, %s) depuis %s",
                 _safe(name, 40), dname, app, ip)
        text = self._device_notice(request) or tr(
            "Nouvel appareil : code à 6 chiffres exigé.", self.cfg.language)
        return web.Response(status=401, text=text,
                            headers={"X-Application-Error-Code": "DeviceNotValidated"})

    async def devtrust_import(self):
        """Activation : tous les appareils deja enregistres dans Emby restent
        autorises (pour tous les comptes). -> (ok, message)"""
        if not self.cfg.api_key:
            return False, "Cle API Emby requise : onglet Configuration."
        try:
            async with self.session.get("%s/emby/Devices" % self.cfg.upstream,
                                        params={"api_key": self.cfg.api_key},
                                        timeout=ClientTimeout(total=20)) as r:
                raw = await r.read()
                if r.status != 200:
                    return False, "Emby a repondu %d" % r.status
                data = json.loads(_decode(raw, r.headers.get("Content-Encoding")))
        except (ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
            return False, "Emby injoignable : %s" % exc
        items = data.get("Items") if isinstance(data, dict) else data
        n = 0
        for d in items or []:
            if not isinstance(d, dict):
                continue
            # l'identifiant que l'appli annonce elle-meme ; jamais le numero
            # interne d'Emby (1, 2, 3... : devinable, il ouvrirait la porte)
            for dev in {str(d.get("ReportedDeviceId") or d.get("Id") or "")}:
                if DeviceTrust.usable_id(dev):
                    self.devtrust.trust(DeviceTrust.ANY, dev, _safe(str(d.get("Name") or ""), 60),
                                        _safe(str(d.get("AppName") or ""), 60), save=False)
                    n += 1
        # et ceux que le proxy voit connectes en ce moment, pour leur compte
        for c in list(self.activity.clients.values()) if self.activity else ():
            if c.device_id and c.user_id:
                self.devtrust.trust(c.user_id, c.device_id, _safe(c.device or "", 60),
                                    _safe(c.client or "", 60), save=False)
        self.devtrust.imported = True
        self.devtrust.save()
        return True, "%d appareil(s) d'Emby repris" % len(items or [])

    async def devtrust_json(self, request):
        if self.cfg.device_validation and not self.devtrust.imported:
            await self.devtrust_import()      # activee : reprise des appareils d'Emby
        snap = self.devtrust.snapshot(self.activity.info.users if self.activity else {},
                                      self.cfg.device_validation_days)
        snap.update(enabled=bool(self.cfg.device_validation),
                    days=self.cfg.device_validation_days,
                    api_key=bool(self.cfg.api_key))
        return web.json_response(snap)

    async def devtrust_action(self, request):
        """approve / revoke (appareil), reset (QR code d'un compte), import
        (appareils d'Emby)."""
        ip = request[CLIENT_IP]
        if not self.guard.is_local(ip):
            return web.json_response({"ok": False, "error": "Modification possible "
                                      "uniquement depuis le reseau local."}, status=403)
        data = await request.json()
        act, uid, dev = (str(data.get(k) or "") for k in ("action", "uid", "dev"))
        st = self.devtrust
        names = self.activity.info.users if self.activity else {}
        name = names.get(uid) or (st.users.get(uid) or {}).get("name", "")
        if act == "import":
            ok, msg = await self.devtrust_import()
            return web.json_response({"ok": ok, "error": "" if ok else msg, "info": msg})
        if act == "approve" and uid and dev:
            p = st.pending.get((uid, dev), {})
            st.trust(uid, dev, p.get("name", ""), p.get("app", ""))
            what = "appareil autorise pour %s : %s" % (name or uid[:8], p.get("name") or dev[:12])
        elif act == "revoke" and dev:
            st.untrust(dev, uid)
            what = "appareil retire : %s" % dev[:12]
        elif act in ("exempt", "require") and uid:
            st.set_exempt(uid, name, act == "exempt")
            st.pending = {k: v for k, v in st.pending.items() if k[0] != uid} \
                if act == "exempt" else st.pending
            what = ("%s dispense de double authentification" if act == "exempt" else
                    "double authentification de nouveau exigee pour %s") % (name or uid[:8])
        elif act == "reset" and uid:
            st.set_secret(uid, name, "", self.cfg.path.parent)
            what = "QR code de %s reinitialise" % (name or uid[:8])
        else:
            return web.json_response({"ok": False, "error": "demande invalide"}, status=400)
        self.seclog.add("config", ip, True, detail="validation des appareils : " + what)
        return web.json_response({"ok": True})

    # -- page de connexion du proxy (navigateur) : QR code, code a 6 chiffres --
    GATE_PATHS = ("/", "/emby", "/emby/", "/web", "/web/", "/web/index.html",
                  "/emby/web", "/emby/web/", "/emby/web/index.html")

    def _gate_needed(self, request):
        """Navigateur qui ouvre Emby sans avoir ete valide : page du proxy."""
        return (request.method == "GET" and request.path in self.GATE_PATHS
                and self._devgate_on()
                and "text/html" in request.headers.get("Accept", "")
                and "Mozilla" in request.headers.get("User-Agent", "")
                and not self._gate_exempt(request[CLIENT_IP])
                and not self._gate_cookie_uid(request))

    def _gate_html(self, request, body, error="", status=200):
        lang = self.cfg.language
        t = lambda x: _html_escape(tr(x, lang))      # noqa: E731
        html = (DEVICE_HTML.replace("@@LANG@@", lang)
                .replace("@@TITLE@@", t("Connexion à Emby"))
                .replace("@@ERR@@", t(error) if error else "")
                .replace("@@BODY@@", body))
        return web.Response(text=html, content_type="text/html", status=status,
                            headers={"Cache-Control": "no-store"})

    def _gate_form(self, request, error="", status=200):
        t = lambda x: _html_escape(tr(x, self.cfg.language))      # noqa: E731
        body = ('<div class="sub">%s</div>'
                '<input name="user" placeholder="%s" autocomplete="username" autofocus>'
                '<input name="pw" type="password" placeholder="%s" '
                'autocomplete="current-password">'
                '<input type="hidden" name="step" value="login">'
                '<button type="submit">%s</button>' % (
                    t("Cet appareil n'est pas encore reconnu. Connecte-toi avec ton "
                      "compte Emby : une double authentification (Google Authenticator) "
                      "est demandée, puis plus pendant 6 mois sur cet appareil."),
                    t("Nom du compte Emby"), t("Mot de passe Emby"), t("Continuer")))
        return self._gate_html(request, body, error, status)

    def _device_fail(self, request, why):
        """Mot de passe ou code faux : compte comme une connexion ratee."""
        ip = request[CLIENT_IP]
        local = self.guard.is_local(ip)
        self._attempt(request, ip, "password", what="double authentification : " + why)
        self.seclog.add("login_fail", ip, local, detail="double authentification : " + why)
        if self.guard.login_result(ip, False):
            self.seclog.add("ban", ip, local, detail="double authentification : %d essais "
                            "faux" % self.cfg.login_max, ban_key=self.guard.key(ip))

    def _gate_code(self, request, ticket, error=""):
        t = lambda x: _html_escape(tr(x, self.cfg.language))      # noqa: E731
        body = ('<div class="sub">%s</div>'
                '<input name="code" inputmode="numeric" maxlength="7" autofocus '
                'autocomplete="one-time-code" placeholder="%s">'
                '<input type="hidden" name="step" value="code">'
                '<input type="hidden" name="ticket" value="%s">'
                '<button type="submit">%s</button>' % (
                    t("Ouvre Google Authenticator sur ton téléphone et tape le code à 6 "
                      "chiffres du compte Emby."),
                    t("Code à 6 chiffres"), _html_escape(ticket), t("Valider")))
        return self._gate_html(request, body, error, 401 if error else 200)

    def _gate_enroll(self, request, ticket, error=""):
        t = lambda x: _html_escape(tr(x, self.cfg.language))      # noqa: E731
        tk = self.dev_tickets[ticket]
        uri = "otpauth://totp/Emby:%s?" % quote(tk["name"]) + urlencode({
            "secret": tk["secret"], "issuer": "Emby", "algorithm": "SHA1",
            "digits": 6, "period": 30})
        svg = totp_qr_svg(uri)
        body = ('<div class="sub">%s</div><div class="sub">%s</div>%s'
                '<div class="sub">%s</div><code>%s</code>'
                '<input name="code" inputmode="numeric" maxlength="7" autofocus '
                'autocomplete="one-time-code" placeholder="%s">'
                '<input type="hidden" name="step" value="enroll">'
                '<input type="hidden" name="ticket" value="%s">'
                '<button type="submit">%s</button>' % (
                    t("Première connexion : mise en place de la double authentification."),
                    t("1. Installe Google Authenticator sur ton téléphone (App Store ou "
                      "Google Play), ouvre-le, touche « + » puis « Scanner un code QR » "
                      "et vise ce QR code :"),
                    '<div class="qr">%s</div>' % svg if svg else "",
                    t("Sans appareil photo : tape cette clé dans l'application."),
                    " ".join(tk["secret"][i:i + 4] for i in range(0, 32, 4)),
                    t("2. Code à 6 chiffres affiché par l'application"),
                    _html_escape(ticket), t("Vérifier le code")))
        return self._gate_html(request, body, error, 401 if error else 200)

    def _gate_done(self, request, uid, name):
        """Navigateur valide : temoin pour N jours, puis Emby."""
        days = self.cfg.device_validation_days
        t = lambda x: _html_escape(tr(x, self.cfg.language))      # noqa: E731
        body = ('<div class="ok">%s</div><div class="sub">%s</div>'
                '<meta http-equiv="refresh" content="2;url=/web/index.html">'
                '<a class="go" href="/web/index.html">%s</a>' % (
                    t("✔ Appareil validé."),
                    t("Le code ne sera plus demandé sur cet appareil pendant 6 mois. "
                      "Emby s'ouvre : connecte-toi avec ton compte.")
                    if days == 180 else
                    _html_escape(tr("Le code ne sera plus demandé sur cet appareil pendant "
                                    "%d jours. Emby s'ouvre : connecte-toi avec ton compte.",
                                    self.cfg.language) % days),
                    t("Ouvrir Emby")))
        resp = self._gate_html(request, body)
        proto, _host = self._public_origin(request)
        resp.set_cookie("epx_dev", self.devtrust.cookie(uid, days), path="/",
                        httponly=True, samesite="Lax", secure=proto == "https",
                        max_age=days * 86400)
        self.seclog.add("config", request[CLIENT_IP], self.guard.is_local(request[CLIENT_IP]),
                        user=name, detail="double authentification : navigateur valide "
                                          "pour %s (%d jours)" % (name, days))
        return resp

    async def _emby_password(self, user, pw):
        """Nom + mot de passe verifies aupres d'Emby (session aussitot
        refermee). -> (uid, nom) ; ("", "") si refuse ; ConnectionError."""
        uid, name, token = "", "", ""
        try:
            async with self.session.post(
                    "%s/emby/Users/AuthenticateByName" % self.cfg.upstream,
                    json={"Username": user, "Pw": pw},
                    headers={"X-Emby-Authorization":
                             'MediaBrowser Client="Emby Proxy", Device="Validation", '
                             'DeviceId="emby-proxy-validation", Version="%s"'
                             % __version__},
                    timeout=ClientTimeout(total=15)) as r:
                raw = await r.read()
                if r.status == 200:
                    d = json.loads(_decode(raw, r.headers.get("Content-Encoding")))
                    uid = str(d["User"]["Id"]).lower()
                    name, token = str(d["User"].get("Name") or user), d.get("AccessToken", "")
        except (ClientError, asyncio.TimeoutError, OSError, ValueError, KeyError,
                TypeError) as exc:
            raise ConnectionError(str(exc))
        if token:
            await self._emby_logout(token)
        return uid, name

    # -- appli Emby Proxy (client lourd) : double authentification en JSON --
    async def gate_api(self, request):
        """Meme parcours que la page du proxy, pour l'appli : login -> QR code
        (premiere fois) ou code -> l'appareil de l'appli est valide."""
        if not self._devgate_on():
            return web.json_response({"ok": True, "needed": False})
        ip = request[CLIENT_IP]
        try:
            data = await request.json()
            assert isinstance(data, dict)
        except Exception:
            return web.json_response({"ok": False, "error": "demande invalide"}, status=400)
        step = str(data.get("step", "login"))
        st, cfg_dir, now = self.devtrust, self.cfg.path.parent, time.time()
        for k in [k for k, v in self.dev_tickets.items() if v["exp"] < now]:
            del self.dev_tickets[k]
        if step == "login":
            dev = str(data.get("device_id", ""))[:128]
            if not DeviceTrust.usable_id(dev):
                return web.json_response({"ok": False, "error": "appareil invalide"},
                                         status=400)
            user, pw = str(data.get("user", ""))[:80].strip(), str(data.get("pw", ""))[:200]
            try:
                uid, name = await self._emby_password(user, pw)
            except ConnectionError:
                return web.json_response({"ok": False, "error": "Serveur Emby injoignable."},
                                         status=502)
            if not uid:
                self._device_fail(request, "mot de passe faux pour « %s »" % _safe(user, 40))
                return web.json_response({"ok": False, "error":
                                          "Nom ou mot de passe incorrect."}, status=401)
            if self.activity:
                self.activity.info.users[uid] = name
            dname = _safe(str(data.get("device", "")), 60)
            app = _safe(str(data.get("app", "")), 60)
            if st.is_exempt(uid) or st.is_trusted(uid, dev, self.cfg.device_validation_days):
                self.guard.login_result(ip, True)
                return web.json_response({"ok": True})
            ticket = secrets.token_urlsafe(24)
            tk = self.dev_tickets[ticket] = {"uid": uid, "name": name, "exp": now + 900,
                                             "dev": dev, "dname": dname, "app": app}
            if st.secret(uid, cfg_dir):
                return web.json_response({"ok": False, "step": "code", "ticket": ticket})
            tk["secret"] = base64.b32encode(secrets.token_bytes(20)).decode()
            uri = "otpauth://totp/Emby:%s?" % quote(name) + urlencode({
                "secret": tk["secret"], "issuer": "Emby", "algorithm": "SHA1",
                "digits": 6, "period": 30})
            return web.json_response({"ok": False, "step": "enroll", "ticket": ticket,
                                      "secret": tk["secret"], "uri": uri,
                                      "svg": totp_qr_svg(uri)},
                                     headers={"Cache-Control": "no-store"})
        ticket = str(data.get("ticket", ""))
        tk = self.dev_tickets.get(ticket)
        if not tk or "dev" not in tk:
            return web.json_response({"ok": False, "error": "Demande expirée : recommence."},
                                     status=400)
        uid, name = tk["uid"], tk["name"]
        if step == "enroll" and tk.get("secret"):
            used = totp_verify(tk["secret"], data.get("code"))
            if used is None:
                self._device_fail(request, "code faux pour « %s »" % _safe(name, 40))
                return web.json_response({"ok": False, "error":
                                          "Code à 6 chiffres incorrect."}, status=401)
            st.set_secret(uid, name, tk["secret"], cfg_dir)
            st.last[uid] = used
            self.seclog.add("config", ip, self.guard.is_local(ip), user=name,
                            detail="double authentification : QR code cree par " + name)
        elif step == "code" and not tk.get("secret"):
            if not st.check_code(uid, data.get("code"), cfg_dir):
                self._device_fail(request, "code faux pour « %s »" % _safe(name, 40))
                return web.json_response({"ok": False, "error":
                                          "Code à 6 chiffres incorrect."}, status=401)
        else:
            return web.json_response({"ok": False, "error": "Demande expirée : recommence."},
                                     status=400)
        self.dev_tickets.pop(ticket, None)
        self.guard.login_result(ip, True)
        st.trust(uid, tk["dev"], tk["dname"], tk["app"])
        days = self.cfg.device_validation_days
        self.seclog.add("config", ip, self.guard.is_local(ip), user=name,
                        client=tk["app"], device=tk["dname"],
                        detail="double authentification : appli validee (%d jours)" % days)
        return web.json_response({"ok": True, "days": days})

    # -- appli Emby Proxy : etat du compte (quota, telechargements) ---------
    async def client_status(self, request):
        """Pour l'appli, avec la cle de session Emby de l'utilisateur : son
        quota de lecture, ses telechargements, sa double authentification."""
        tok = Activity._auth_fields(request).get("token", "")
        uid = str(request.query.get("uid", "")).lower()
        if not tok or not re.fullmatch(r"[0-9a-f]{32}", uid):
            return web.json_response({"error": "cle de session requise"}, status=401)
        now = time.time()
        if self.client_keys.get((tok, uid), 0) < now:
            try:
                async with self.session.get("%s/emby/Users/%s" % (self.cfg.upstream, uid),
                                            headers={"X-Emby-Token": tok},
                                            timeout=ClientTimeout(total=8)) as r:
                    await r.read()
                    ok = r.status == 200
            except (ClientError, asyncio.TimeoutError, OSError):
                return web.json_response({"error": "Emby injoignable"}, status=502)
            if not ok:
                return web.json_response({"error": "cle de session refusee"}, status=401)
            if len(self.client_keys) > 5000:
                self.client_keys = {k: v for k, v in self.client_keys.items() if v > now}
            self.client_keys[(tok, uid)] = now + 300
        out = {"version": __version__, "quota": {"enabled": False}}
        snap = await asyncio.get_running_loop().run_in_executor(None, self.quota.snapshot)
        if snap.get("enabled") and snap.get("running"):
            row = next((u for u in snap["users"] if str(u["id"]).lower() == uid), None)
            scopes = {s["id"]: s for s in snap["scopes"]}
            out["quota"] = {"enabled": True, "dry_run": snap.get("dry_run", False),
                            "exempt": bool(row and row["exempt"]),
                            "state": row["state"] if row else "",
                            "scopes": [dict(v, id=k, label=scopes.get(k, {}).get("label", k),
                                            end=scopes.get(k, {}).get("end", ""))
                                       for k, v in (row["scopes"] if row else {}).items()]}
        dl = self.dlquota
        dl._roll(self.cfg.dl_period)
        u = dl.users.get(uid) or {"items": [], "bytes": 0}
        out["downloads"] = {"period": self.cfg.dl_period, "max_count": self.cfg.dl_count,
                            "max_gb": self.cfg.dl_gb, "count": len(u["items"]),
                            "bytes": u["bytes"],
                            "simultaneous": getattr(self.cfg, "max_downloads", 0)}
        st = self.devtrust
        out["mfa"] = {"enabled": self._devgate_on(), "exempt": st.is_exempt(uid),
                      "qr": bool((st.users.get(uid) or {}).get("secret"))}
        return web.json_response(out, headers={"Cache-Control": "no-store"})

    async def gate_post(self, request):
        if not self._devgate_on():
            raise web.HTTPNotFound()
        if not self._same_origin(request):
            return web.Response(status=403, text="Origine refusee.")
        ip = request[CLIENT_IP]
        data = await request.post()
        step = str(data.get("step", "login"))
        st, cfg_dir, now = self.devtrust, self.cfg.path.parent, time.time()
        for k in [k for k, v in self.dev_tickets.items() if v["exp"] < now]:
            del self.dev_tickets[k]
        if step == "login":
            user, pw = str(data.get("user", ""))[:80].strip(), str(data.get("pw", ""))[:200]
            try:
                uid, name = await self._emby_password(user, pw)
            except ConnectionError:
                return self._gate_form(request, "Serveur Emby injoignable.", 502)
            if not uid:
                self._device_fail(request, "mot de passe faux pour « %s »" % _safe(user, 40))
                return self._gate_form(request, "Nom ou mot de passe incorrect.", 401)
            if self.activity:
                self.activity.info.users[uid] = name
            if st.is_exempt(uid):                  # compte dispense : pas de code
                self.guard.login_result(ip, True)
                return self._gate_done(request, uid, name)
            ticket = secrets.token_urlsafe(24)
            tk = self.dev_tickets[ticket] = {"uid": uid, "name": name, "exp": now + 900}
            if st.secret(uid, cfg_dir):
                return self._gate_code(request, ticket)
            # premiere connexion de ce compte : QR code a scanner
            tk["secret"] = base64.b32encode(secrets.token_bytes(20)).decode()
            return self._gate_enroll(request, ticket)
        ticket = str(data.get("ticket", ""))
        tk = self.dev_tickets.get(ticket)
        if not tk:
            return self._gate_form(request, "Demande expirée : recommence.", 400)
        uid, name = tk["uid"], tk["name"]
        if step == "enroll" and tk.get("secret"):
            used = totp_verify(tk["secret"], data.get("code"))
            if used is None:
                return self._gate_enroll(request, ticket, "Code à 6 chiffres incorrect.")
            st.set_secret(uid, name, tk["secret"], cfg_dir)
            st.last[uid] = used                    # ce code ne resservira pas
            self.seclog.add("config", ip, self.guard.is_local(ip), user=name,
                            detail="double authentification : QR code cree par " + name)
        elif step == "code" and not tk.get("secret"):
            if not st.check_code(uid, data.get("code"), cfg_dir):
                self._device_fail(request, "code faux pour « %s »" % _safe(name, 40))
                return self._gate_code(request, ticket, "Code à 6 chiffres incorrect.")
            self.guard.login_result(ip, True)
        else:
            return self._gate_form(request, "Demande expirée : recommence.", 400)
        self.dev_tickets.pop(ticket, None)
        return self._gate_done(request, uid, name)

    async def _branding(self, request, up):
        """Ecran de connexion d'Emby : la mention de l'administration limitee
        est ajoutee a son texte d'avertissement (LoginDisclaimer)."""
        raw = await up.read()
        try:
            data = json.loads(_decode(raw, up.headers.get("Content-Encoding")))
        except (ValueError, OSError, zlib.error):
            data = None
        if not isinstance(data, dict):
            return web.Response(status=200, body=raw, headers={
                k: v for k, v in up.headers.items()
                if k.lower() not in HOP and k.lower() != "content-length"})
        note = "\n\n".join("\u26a0 " + x for x in (
            self._admin_notice(request), self._device_notice(request)) if x)
        old = (data.get("LoginDisclaimer") or "").strip()
        data["LoginDisclaimer"] = (old + "\n\n" + note) if old else note
        resp = web.json_response(data)
        for k, v in up.headers.items():
            if k.lower() not in HOP and k.lower() not in (
                    "content-length", "content-encoding", "content-type"):
                resp.headers.add(k, v)
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    # 2) juste apres la connexion d'un compte administrateur
    def _admin_login_notice(self, c, uid, is_admin):
        if not is_admin or getattr(self.cfg, "admin_mode", "NONE") == "FULL" \
                or not c.ip or self.guard.is_local(c.ip) or not c.device_id:
            return
        text = tr(ADMIN_NOTICE[self.cfg.admin_mode], self.cfg.language)
        try:
            task = asyncio.get_running_loop().create_task(
                self._send_login_notice(c, text))
        except RuntimeError:
            return
        self._tasks.append(task)

    async def _send_login_notice(self, c, text, wait=30):
        """L'appli ouvre sa connexion en direct juste apres le login : on
        l'attend (30 s au plus), sinon le message passe par l'API d'Emby."""
        dev, sent = c.device_id, 0
        for _ in range(int(wait * 2)):
            if self.ws_by_device.get(dev):
                await asyncio.sleep(1.5)             # l'appli finit de demarrer
                sent = await self.push_message(dev, "Emby Proxy", text, 15000)
                break
            await asyncio.sleep(0.5)
        how = "direct"
        if not sent:
            how = "API"
            if not self.cfg.api_key or not await self._api_message(dev, text):
                return
        self.activity.event(c, "quota", "Message de connexion (%s) : %s"
                            % (how, text[:60]), merge=30)

    async def _api_message(self, device_id, text):
        try:
            async with self.session.get("%s/emby/Sessions" % self.cfg.upstream,
                                        params={"api_key": self.cfg.api_key,
                                                "DeviceId": device_id},
                                        timeout=ClientTimeout(total=10)) as r:
                sessions = json.loads(_decode(await r.read(),
                                              r.headers.get("Content-Encoding")))
            sid = next((s.get("Id") for s in sessions or []
                        if s.get("DeviceId") == device_id), None)
            if not sid:
                return False
            async with self.session.post(
                    "%s/emby/Sessions/%s/Message" % (self.cfg.upstream, sid),
                    params={"api_key": self.cfg.api_key},
                    json={"Header": "Emby Proxy", "Text": text, "TimeoutMs": 15000},
                    timeout=ClientTimeout(total=10)) as r:
                return r.status < 400
        except (ClientError, asyncio.TimeoutError, OSError, ValueError, TypeError):
            return False

    async def _endpoint(self, request, up):
        """Appli venue d'Internet : Emby, qui ne voit que le proxy, lui repond
        "reseau local". Une appli Android TV (Shield, Sony...) qui se croit a la
        maison essaie alors de lire le fichier directement, sans rien demander
        au serveur : ecran noir. La verite est rendue a l'appli (Emby, lui,
        garde sa vision pour ses limites de debit)."""
        raw = await up.read()
        try:
            data = json.loads(_decode(raw, up.headers.get("Content-Encoding")))
        except (ValueError, OSError, zlib.error):
            data = None
        if not isinstance(data, dict):
            data = {}
        before = (data.get("IsLocal"), data.get("IsInNetwork"))
        data["IsLocal"] = False
        data["IsInNetwork"] = False
        request["announced"] = "reseau local : non (Emby disait IsLocal=%s, IsInNetwork=%s)" \
            % before
        resp = web.json_response(data)
        for k, v in up.headers.items():
            if k.lower() not in HOP and k.lower() not in (
                    "content-length", "content-encoding", "content-type"):
                resp.headers.add(k, v)
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    def _lan_address(self, request):
        """Adresse du proxy sur le reseau de la maison (celle ou le relais le
        joint), "" si inconnue ou de la machine elle-meme (127.0.0.1)."""
        try:
            ip, port = (request.transport.get_extra_info("sockname") or ())[:2]
            a = ipaddress.ip_address(ip.split("%")[0])
        except (TypeError, ValueError, AttributeError):
            return ""
        if getattr(a, "ipv4_mapped", None):
            a = a.ipv4_mapped
        if a.is_loopback or a.is_unspecified or not a.is_private:
            return ""
        return "%s://%s:%d" % (request.scheme, a if a.version == 4 else "[%s]" % a, port)

    async def _sysinfo(self, request, up):
        """Infos du serveur : les adresses d'Emby remplacees par celle du proxy,
        vue par l'utilisateur (sinon les applis se reconnectent en direct)."""
        raw = await up.read()
        try:
            data = json.loads(_decode(raw, up.headers.get("Content-Encoding")))
        except (ValueError, OSError, zlib.error):
            data = None
        if not isinstance(data, dict):
            resp = web.Response(status=200, body=raw)
            for k, v in up.headers.items():
                if k.lower() not in HOP and k.lower() != "content-length":
                    resp.headers.add(k, v)
            return resp
        # Adresse annoncee = celle par laquelle l'appli est venue (le relais
        # HTTPS : https://emby.exemple.fr), jamais celle d'Emby. Fonctionne
        # avec Android TV (version 2.1.3, essayee sur une box Android TV).
        proto, host, sure = self._public_origin(request, certain=True)
        origin = "%s://%s" % (proto, host)
        # Adresse LOCALE : comme Emby, jamais l'adresse publique. Venue par le
        # relais HTTPS, l'appli comparerait l'adresse qu'elle utilise a
        # l'adresse locale annoncee, se croirait a la maison et lirait le
        # fichier sans rien demander au serveur (Shield, TV Sony : ecran noir,
        # aucune demande de lecture). Adresse locale = le proxy sur le reseau
        # de la maison (la ou le relais le joint), ou aucune.
        local = origin
        if "X-Forwarded-For" in request.headers or \
                origin != "%s://%s" % (request.scheme, request.host):
            local = self._lan_address(request)             # venue par le relais
        request["announced"] = (origin if sure else
                                "aucune (relais sans X-Forwarded-Proto)") + (
            "" if local == origin else ", locale : %s" % (local or "aucune"))
        for k in ("LocalAddress", "WanAddress", "LocalAddresses", "RemoteAddresses"):
            if k not in data:
                continue
            v = local if k.startswith("Local") else origin
            if not sure or not v:
                # relais qui ne dit pas s'il est en HTTPS : aucune adresse plutot
                # qu'une fausse (l'appli garde celle qu'on lui a donnee)
                del data[k]
            else:
                data[k] = [v] if k.endswith("es") else v
        # en-tetes d'Emby gardes (autorisations CORS surtout : sans elles,
        # l'appli iPhone, construite sur un navigateur integre, rejette la
        # reponse et ne peut pas se connecter)
        resp = web.json_response(data)
        for k, v in up.headers.items():
            if k.lower() not in HOP and k.lower() not in (
                    "content-length", "content-encoding", "content-type"):
                resp.headers.add(k, v)
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    def _record_login(self, request, body, ok):
        ip = request[CLIENT_IP]
        f = Activity._auth_fields(request)
        user = ""
        if isinstance(body, dict):
            user = str(body.get("Username") or body.get("Name") or "")[:80]
        local = self.guard.is_local(ip)
        if not ok:
            self._attempt(request, ip, "password", user=user,
                          what="connexion Emby refusee pour « %s »" % (user or "?"))
        self.seclog.add("login_ok" if ok else "login_fail", ip, local, user,
                        f.get("client", ""), f.get("device", ""))
        if self.guard.login_result(ip, ok):
            k = self.guard.key(ip)
            self.seclog.add("ban", ip, local, user, f.get("client", ""),
                            f.get("device", ""),
                            "%d mots de passe faux en %d min : banni %d min%s" % (
                                self.cfg.login_max, self.cfg.login_window / 60,
                                self.cfg.ban_seconds / 60,
                                " (bloc %s)" % k if k != ip else ""), ban_key=k)

    # -- WebSocket des applications Emby ----------------------------------
    async def proxy_ws(self, request):
        if self.activity:
            tok = Activity._auth_fields(request).get("token", "")
            wc = self.activity.identify(request, trusted=tok in self.activity.token_user)
        else:
            wc = None
        t_ws = time.time()
        ws_url = re.sub(r"^http", "ws", self.cfg.upstream) + request.raw_path
        keep = {"cookie", "authorization", "x-emby-authorization", "x-emby-token",
                "user-agent", "origin"}
        headers = {k: v for k, v in request.headers.items() if k.lower() in keep}
        if getattr(self.cfg, "forward_ip", True):
            headers["X-Forwarded-For"] = request[CLIENT_IP]
            headers["X-Real-IP"] = request[CLIENT_IP]
        headers["X-Forwarded-Proto"], headers["X-Forwarded-Host"] = \
            self._public_origin(request)
        protos = [x.strip() for x in request.headers.get(
            "Sec-WebSocket-Protocol", "").split(",") if x.strip()]
        self._note_request(wc, request, 0, t_ws, "  [WebSocket : ouverture aupres d'Emby...]")
        try:
            # jamais d'attente sans fin si Emby ne repond pas a l'ouverture ;
            # pas de compression (Emby n'en fait pas : meme comportement)
            up = await asyncio.wait_for(self.session.ws_connect(
                ws_url, headers=headers, protocols=protos, autoping=True,
                compress=0, max_msg_size=16 * 1024 * 1024), self.WS_OPEN_TIMEOUT)
        except asyncio.TimeoutError:
            self._note_request(wc, request, 504, t_ws,
                               "  [WebSocket : Emby n'a pas repondu en 20 s]")
            self.stats.upstream_errors += 1
            log.warning("WebSocket : Emby ne repond pas a l'ouverture (%s)",
                        _safe(request.path))
            return web.Response(status=504, text="Serveur Emby injoignable.")
        except WSServerHandshakeError as exc:          # cle refusee par Emby
            self._note_request(wc, request, exc.status, t_ws, "  [WebSocket refuse par Emby]")
            if exc.status in (401, 403):
                self._bad_token(request)
                return web.Response(status=exc.status, text="Unauthorized")
            self.stats.upstream_errors += 1
            log.warning("WebSocket Emby refuse : %s", exc)
            return web.Response(status=502, text="Serveur Emby injoignable.")
        except (ClientError, OSError) as exc:
            self._note_request(wc, request, 502, t_ws, "  [WebSocket : Emby injoignable : %s]"
                               % _safe(str(exc), 80))
            self.stats.upstream_errors += 1
            log.warning("WebSocket Emby injoignable : %s", exc)
            return web.Response(status=502, text="Serveur Emby injoignable.")
        self._mark_authenticated(request)       # Emby a accepte la cle de session
        ws = web.WebSocketResponse(autoping=True, compress=False,
                                   max_msg_size=16 * 1024 * 1024,
                                   protocols=[up.protocol] if up.protocol else ())
        await ws.prepare(request)
        self.stats.ws_open += 1
        dev = (request.query.get("deviceId") or request.query.get("DeviceId")
               or Activity._auth_fields(request).get("deviceid", ""))
        if dev:
            self.ws_by_device.setdefault(dev, set()).add(ws)

        async def pump(src, dst):
            async for msg in src:
                if msg.type == WSMsgType.TEXT:
                    await dst.send_str(msg.data)
                elif msg.type == WSMsgType.BINARY:
                    await dst.send_bytes(msg.data)
                else:
                    break
            if not dst.closed:
                await dst.close()

        self._note_request(wc, request, 101, t_ws, "  [WebSocket ouvert]")
        try:
            await asyncio.gather(pump(ws, up), pump(up, ws),
                                 return_exceptions=True)
        finally:
            if wc is not None:
                why = ("par l'appli" if ws.closed and not up.closed else
                       "par Emby" if up.closed and not ws.closed else "")
                code = ws.close_code if ws.close_code is not None else up.close_code
                wc.recent.append((time.time(), "WS", "fermee apres %d s %s(code %s)" % (
                    int(time.time() - t_ws), why + " " if why else "", code), 0,
                    int((time.time() - t_ws) * 1000)))
            self.stats.ws_open -= 1
            if dev:
                self.ws_by_device.get(dev, set()).discard(ws)
                if not self.ws_by_device.get(dev):
                    self.ws_by_device.pop(dev, None)
            if not up.closed:
                await up.close()
        return ws

    WS_OPEN_TIMEOUT = 20        # secondes pour qu'Emby accepte un WebSocket

    # -- messages de quota envoyes en direct (sans l'API d'Emby) ----------
    async def push_message(self, device_id, header, text, timeout_ms=None,
                           route="message"):
        """Ecrit un message dans la connexion en direct de l'appli, sous la
        meme forme qu'Emby pour la methode d'envoi choisie (onglet Quotas,
        \"Methode d'envoi\") : les applis ne comprennent pas toutes les deux.
          message -> MessageType DisplayMessage (POST /Sessions/{id}/Message)
          command -> GeneralCommand DisplayMessage (.../Command/DisplayMessage)
        -> nombre de connexions atteintes."""
        if route == "command":
            args = {"Header": header, "Text": text}
            if timeout_ms:
                args["TimeoutMs"] = str(int(timeout_ms))
            msg = {"MessageType": "GeneralCommand",
                   "Data": {"Name": "DisplayMessage", "Arguments": args}}
        else:
            data = {"Header": header, "Text": text}
            if timeout_ms:
                data["TimeoutMs"] = int(timeout_ms)
            msg = {"MessageType": "DisplayMessage", "Data": data}
        msg["MessageId"] = secrets.token_hex(16)
        frame = json.dumps(msg)
        sent = 0
        for ws in list(self.ws_by_device.get(device_id, ())):
            if ws.closed:
                continue
            try:
                await ws.send_str(frame)
                sent += 1
            except (ConnectionResetError, RuntimeError):
                continue
        return sent

    async def push_playstate(self, device_id, command="Stop"):
        """Commande de lecture (Stop...) ecrite dans la connexion en direct de
        l'appli, au format qu'Emby utilise lui-meme. -> connexions atteintes."""
        frame = json.dumps({"MessageType": "Playstate",
                            "MessageId": secrets.token_hex(16),
                            "Data": {"Command": command}})
        sent = 0
        for ws in list(self.ws_by_device.get(device_id, ())):
            if ws.closed:
                continue
            try:
                await ws.send_str(frame)
                sent += 1
            except (ConnectionResetError, RuntimeError):
                continue
        return sent

    def _quota_stopper(self, device_id, command="Stop", via_api=False):
        """Coupure de quota, appelee depuis le thread des quotas."""
        loop = getattr(self, "_loop", None)
        if loop is None or loop.is_closed():
            return 0
        sent = 0
        if not via_api:
            fut = asyncio.run_coroutine_threadsafe(
                self.push_playstate(device_id, command), loop)
            sent = fut.result(timeout=10)
        if (sent or via_api) and self.activity:
            how = "direct" if sent else "API"

            def note():
                for c in list(self.activity.clients.values()):
                    if c.device_id == device_id and c.user_id:
                        self.activity.event(c, "quota", "Coupure de quota (%s)" % how,
                                            merge=30)
                        break
            loop.call_soon_threadsafe(note)
        return sent

    def _quota_pusher(self, device_id, header, text, timeout_ms=None, via_api=False,
                      route="message"):
        """Appele depuis le thread des quotas."""
        loop = getattr(self, "_loop", None)
        if loop is None or loop.is_closed():
            return 0
        sent = 0
        if not via_api:
            fut = asyncio.run_coroutine_threadsafe(
                self.push_message(device_id, header, text, timeout_ms, route), loop)
            sent = fut.result(timeout=10)
        if (sent or via_api) and self.activity:
            how = "direct" if sent else "API"
            def note():
                for c in list(self.activity.clients.values()):
                    if c.device_id == device_id and c.user_id:
                        self.activity.event(c, "quota", "Message de quota (%s) : %s"
                                            % (how, header or text[:60]), merge=30)
                        break
            loop.call_soon_threadsafe(note)
        return sent

    # -- vignettes en cache ----------------------------------------------
    def _serve_cached(self, request, meta, body, state):
        etag = meta.get("etag", "")
        headers = {"Content-Type": meta.get("content_type", "image/jpeg"),
                   "ETag": etag, "X-Proxy-Cache": state,
                   "Cache-Control": "public, max-age=%d" % meta.get("max_age", 86400),
                   # une image SVG piegee ouverte directement ne peut rien executer
                   "Content-Security-Policy": "default-src 'none'; "
                                              "style-src 'unsafe-inline'; sandbox"}
        if meta.get("last_modified"):
            headers["Last-Modified"] = meta["last_modified"]
        # autorisations CORS d'Emby (applis construites sur un navigateur)
        headers.update(meta.get("cors") or {"Access-Control-Allow-Origin": "*"})
        inm = request.headers.get("If-None-Match", "")
        if etag and etag in [x.strip() for x in inm.split(",")]:
            return web.Response(status=304, headers=headers)
        if request.method == "HEAD":
            headers["Content-Length"] = str(len(body))
            return web.Response(status=200, headers=headers)
        return web.Response(status=200, body=body, headers=headers)

    async def proxy_image(self, request):
        loop = asyncio.get_running_loop()
        qs = bucket_sizes(request.query_string)
        key = cache_key(npath(request), qs)
        got = await loop.run_in_executor(None, self.cache.get, key)
        now = time.time()
        if got and got[0].get("expires", 0) > now:
            self.stats.hits += 1
            self.stats.bytes_saved += len(got[1])
            return self._serve_cached(request, got[0], got[1], "HIT")

        # Une seule requete vers Emby par image, meme si 50 clients la
        # demandent au meme instant (grille d'affiches d'une page d'accueil).
        slot = self._locks.setdefault(key, [asyncio.Lock(), 0])
        slot[1] += 1
        try:
            async with slot[0]:
                got2 = await loop.run_in_executor(None, self.cache.get, key)
                if got2 and got2[0].get("expires", 0) > time.time():
                    self.stats.hits += 1
                    self.stats.bytes_saved += len(got2[1])
                    return self._serve_cached(request, got2[0], got2[1], "HIT")
                return await self._fetch_image(request, key, qs, got)
        finally:
            slot[1] -= 1
            if slot[1] == 0:
                self._locks.pop(key, None)

    async def _fetch_image(self, request, key, qs, stale):
        url = self.cfg.upstream + request.raw_path
        if qs != request.query_string:          # tailles arrondies
            url = self.cfg.upstream + request.raw_path.split("?", 1)[0] + "?" + qs
        headers = self._up_headers(request, drop={"if-none-match",
                                                  "if-modified-since", "range"})
        try:
            async with self.session.get(url, headers=headers,
                                        allow_redirects=False,
                                        timeout=ClientTimeout(total=60,
                                                              connect=10)) as up:
                ctype = up.headers.get("Content-Type", "")
                clen = int(up.headers.get("Content-Length") or 0)
                if up.status != 200 or not ctype.lower().startswith("image/") \
                        or clen > self.cfg.item_max \
                        or up.headers.get("Content-Encoding"):
                    # pas une image ordinaire : on transmet sans garder
                    body = await up.read()
                    if up.status >= 500 and stale and self.cfg.serve_stale:
                        self.stats.stale += 1
                        return self._serve_cached(request, stale[0], stale[1],
                                                  "STALE")
                    self.stats.misses += 1
                    out = {k: v for k, v in up.headers.items()
                           if k.lower() not in HOP and k.lower() != "content-length"}
                    return web.Response(status=up.status, body=body, headers=out)
                body = await up.read()
        except (ClientError, asyncio.TimeoutError, OSError) as exc:
            self.stats.upstream_errors += 1
            if stale and self.cfg.serve_stale:
                self.stats.stale += 1
                log.info("Emby injoignable, vignette perimee servie : %s", exc)
                return self._serve_cached(request, stale[0], stale[1], "STALE")
            return web.Response(status=502, text="Serveur Emby injoignable.")

        self.stats.misses += 1
        ttl = self.cfg.ttl_tagged if is_tagged(qs) else self.cfg.ttl_untagged
        meta = {"content_type": ctype,
                "etag": '"%s"' % hashlib.sha1(body).hexdigest()[:20],
                "last_modified": up.headers.get("Last-Modified", ""),
                "expires": time.time() + ttl, "max_age": int(min(ttl, 86400 * 30)),
                "key": key, "stored": time.time(),
                "cors": {k: v for k, v in up.headers.items()
                         if k.lower().startswith("access-control-")}}
        if len(body) <= self.cfg.item_max:
            try:
                await asyncio.get_running_loop().run_in_executor(
                    None, self.cache.put, key, body, meta)
            except OSError as exc:
                log.warning("ecriture du cache impossible : %s", exc)
        return self._serve_cached(request, meta, body, "MISS")

    # -- page d'etat (reseau local uniquement) ----------------------------
    def snapshot(self):
        s = self.stats
        total = s.hits + s.misses
        c = self.cache.stats()
        return {
            "version": __version__, "upstream": self.cfg.upstream,
            "listen": "%s:%d" % (self.cfg.listen_host, self.cfg.listen_port),
            "uptime_s": int(time.time() - s.started),
            "requests": s.requests, "cache_hits": s.hits,
            "cache_misses": s.misses, "stale_served": s.stale,
            "hit_ratio": round(100.0 * s.hits / total, 1) if total else 0.0,
            "bytes_saved": s.bytes_saved, "upstream_errors": s.upstream_errors,
            "websockets": s.ws_open, "blocked": self.guard.blocked,
            "bans": self.guard.active_bans(),
            "cache_entries": c["entries"], "cache_bytes": c["bytes"],
            "cache_max_bytes": c["max_bytes"],
            "warnings": list(self.warnings.values()) + (
                ["Alertes : dernier envoi de mail impossible : %s" % self.alerts.last["error"]]
                if self.alerts.last.get("ok") is False else []) + (
                ["Quotas : %s" % self.quota.error] if self.cfg.quotas_enabled and
                self.quota.error else []),
            "emby_down": "emby" in self.warnings,
            "emby_admin_internet": not self.cfg.block_admin,
            "emby_admin_mode": self.cfg.admin_mode,
            "lang": self.cfg.language,
            "active_users": sum(
                1 for x in list(self.activity.clients.values())
                if time.time() - x.last_seen < self.cfg.activity_idle_minutes * 60
                and (x.user_id or x.client)) if self.activity else 0,
        }

    async def status_json(self, request):
        return web.json_response(self.snapshot())

    async def activity_json(self, request):
        if not self.activity:
            return web.json_response({"clients": [], "feed": [], "disabled": True})
        snap = self.activity.snapshot()
        snap["mfa"] = self._mfa_overview(snap["clients"])
        return web.json_response(snap)

    def _mfa_overview(self, clients):
        """Tableau de bord : quel compte utilise la double authentification
        (QR code scanne) et lequel pas encore ; appareil valide ou non."""
        st, days = self.devtrust, self.cfg.device_validation_days
        on = bool(self.cfg.device_validation)
        names = dict(self.activity.info.users) if self.activity else {}
        users = []
        for uid, name in names.items():
            u = st.users.get(uid) or {}
            users.append({"name": name or u.get("name") or uid[:8],
                          "qr": bool(u.get("secret")), "exempt": bool(u.get("exempt"))})
        for uid, u in st.users.items():
            if uid not in names and (u.get("secret") or u.get("exempt")):
                users.append({"name": u.get("name") or uid[:8],
                              "qr": bool(u.get("secret")), "exempt": bool(u.get("exempt"))})
        for c in clients:
            uid, dev = c.pop("uid", ""), c.pop("dev_id", "")
            if not on or not uid:
                continue
            t = st.trusted.get(dev) if dev else None
            c["mfa"] = {"qr": bool((st.users.get(uid) or {}).get("secret")),
                        "exempt": st.is_exempt(uid),
                        "dev": bool(dev) and st.is_trusted(uid, dev, days),
                        "emby": bool(t) and st.ANY in t["users"] and uid not in t["users"],
                        "until": int(t.get("t", 0) + days * 86400) if t else 0}
        users.sort(key=lambda r: r["name"].lower())
        return {"enabled": on, "local": bool(self.cfg.device_validation_local),
                "days": days, "users": users}

    # -- configuration du serveur Emby (onglet Configuration) -------------
    def _file_values(self):
        """Ce que contient reellement le fichier de reglages (relu)."""
        try:
            f = Settings(self.cfg.path)
            return {"upstream": f.upstream, "api_key_set": bool(f.api_key),
                    "api_key": f.api_key, "warnings": f.config_warnings}
        except Exception as exc:                 # fichier abime, encodage...
            return {"upstream": "", "api_key_set": False, "api_key": "",
                    "warnings": ["fichier illisible : %s" % exc]}

    def _config_view(self):
        k = self.cfg.api_key
        fv = self._file_values()
        return {"upstream": self.cfg.upstream,
                "api_key_set": bool(k),
                "api_key_hint": ("\u2022\u2022\u2022\u2022" + k[-4:]) if len(k) > 4 else
                                ("\u2022\u2022\u2022\u2022" if k else ""),
                "locked": {"upstream": ("proxy", "upstream") in self.cfg.env_locked,
                           "api_key": ("emby", "api_key") in self.cfg.env_locked},
                "config_file": str(self.cfg.path),
                "file_upstream": fv["upstream"],
                "file_api_key_set": fv["api_key_set"],
                "file_warnings": fv["warnings"],
                "upstream_errors": self.stats.upstream_errors}

    async def config_json(self, request):
        return web.json_response(self._config_view())

    async def _probe_emby(self, url, api_key):
        """Interroge un serveur Emby : nom, version, validite de la cle API."""
        out = {"ok": False, "url": url}
        t0 = time.time()
        try:
            async with self.session.get(url + "/emby/System/Info/Public",
                                        timeout=ClientTimeout(total=8)) as r:
                raw = await r.read()
                out["latency_ms"] = int((time.time() - t0) * 1000)
                if r.status != 200:
                    out["error"] = "Le serveur a repondu %d : est-ce bien Emby ?" % r.status
                    return out
                info = json.loads(_decode(raw, r.headers.get("Content-Encoding")))
        except (ClientError, asyncio.TimeoutError, OSError) as exc:
            out["error"] = "Serveur injoignable : %s" % (exc or exc.__class__.__name__)
            return out
        except ValueError:
            out["error"] = "Reponse illisible : ce n'est pas un serveur Emby."
            return out
        if not isinstance(info, dict) or not (info.get("Version") or info.get("ServerName")):
            out["error"] = "Reponse inattendue : ce n'est pas un serveur Emby."
            return out
        out.update(ok=True, server_name=info.get("ServerName", ""),
                   version=info.get("Version", ""), server_id=info.get("Id", ""))
        if api_key:
            try:
                async with self.session.get(url + "/emby/System/Info",
                                            params={"api_key": api_key},
                                            timeout=ClientTimeout(total=8)) as r:
                    await r.read()
                    out["key_ok"] = r.status == 200
                    if r.status != 200:
                        out["key_error"] = ("Cle API refusee par Emby (%d)." % r.status)
            except (ClientError, asyncio.TimeoutError, OSError) as exc:
                out["key_ok"] = False
                out["key_error"] = "Verification de la cle impossible : %s" % exc
        return out

    async def config_test(self, request):
        data = await request.json()
        url = normalize_upstream(str(data.get("upstream", "")))
        if not url:
            return web.json_response({"ok": False, "error": "Adresse invalide. Exemple : "
                                      "http://192.168.1.10:8096"}, status=400)
        key = str(data.get("api_key", "")).strip()
        if not key and not data.get("clear_key") and url == self.cfg.upstream:
            key = self.cfg.api_key            # cle deja enregistree : jamais ailleurs
        return web.json_response(await self._probe_emby(url, key))

    async def config_save(self, request):
        ip = request[CLIENT_IP]
        local = self.guard.is_local(ip)
        if not local:                          # jamais depuis Internet
            return web.json_response({"ok": False, "error": "Modification possible "
                                      "uniquement depuis le reseau local."}, status=403)
        data = await request.json()
        given = str(data.get("password", ""))
        if not hmac.compare_digest(given.encode("utf-8"),
                                   self.cfg.status_password.encode("utf-8")):
            self._attempt(request, ip, "admin_password",
                          what="page d'administration : mot de passe de confirmation faux")
            self.seclog.add("config_fail", ip, local, detail="mot de passe de "
                            "confirmation faux")
            if self.guard.login_result(ip, False):
                self.seclog.add("ban", ip, local, detail="configuration : %d mots de "
                                "passe faux" % self.cfg.login_max,
                                ban_key=self.guard.key(ip))
            return web.json_response({"ok": False, "error": "Mot de passe de "
                                      "confirmation incorrect."}, status=403)
        url = normalize_upstream(str(data.get("upstream", "")))
        if not url:
            return web.json_response({"ok": False, "error": "Adresse invalide. Exemple : "
                                      "http://192.168.1.10:8096"}, status=400)
        new_key = str(data.get("api_key", "")).strip()
        clear_key = bool(data.get("clear_key"))
        if re.search(r"[\s;#]", new_key):
            return web.json_response({"ok": False, "error": "Cle API invalide."},
                                     status=400)
        changes, notes = [], []
        old_url = self.cfg.upstream
        if url != old_url:
            self.cfg.upstream = url
            changes.append("adresse Emby %s -> %s" % (old_url, url))
            if urlsplit(url).netloc.lower() != urlsplit(old_url).netloc.lower():
                # autre serveur : ses vignettes et ses titres ne sont plus les memes
                await asyncio.get_running_loop().run_in_executor(None, self.cache.clear)
                if self.activity:
                    self.activity.info.items.clear()
                notes.append("cache des vignettes vide (autre serveur)")
        if clear_key and self.cfg.api_key:
            self.cfg.api_key = ""
            changes.append("cle API effacee")
        elif new_key and new_key != self.cfg.api_key:
            self.cfg.api_key = new_key
            changes.append("cle API changee")
        if not changes:
            return web.json_response({"ok": True, "changed": False,
                                      "config": self._config_view()})
        self.guard.login_result(ip, True)
        saved = False
        try:
            update_ini(self.cfg.path, "proxy", "upstream", self.cfg.upstream)
            write_secret(self.cfg.path, "emby", "api_key", self.cfg.api_key)
            fv = self._file_values()            # relecture : vraiment ecrit ?
            saved = fv["upstream"] == self.cfg.upstream and \
                fv["api_key"] == self.cfg.api_key
            if not saved:
                notes.append("ATTENTION : apres ecriture, le fichier %s contient "
                             "upstream = %s : le changement sera perdu au "
                             "redemarrage (%s)" % (self.cfg.path, fv["upstream"] or "?",
                                                   "; ".join(fv["warnings"]) or
                                                   "cause inconnue"))
        except Exception as exc:                 # jamais d'echec silencieux
            notes.append("ATTENTION : fichier %s non modifie (%s) : le changement "
                         "est actif mais sera perdu au redemarrage"
                         % (self.cfg.path, exc))
        for (sec, key), what in ((("proxy", "upstream"), "l'adresse"),
                                 (("emby", "api_key"), "la cle API")):
            if (sec, key) in self.cfg.env_locked:
                notes.append("%s est aussi fixee par une variable d'environnement "
                             "(docker-compose) : c'est elle qui reprendra le dessus "
                             "au redemarrage" % what)
        self.seclog.add("config", ip, local, detail="; ".join(changes))
        self.warnings.pop("emby", None)
        log.warning("configuration modifiee par %s : %s", ip, "; ".join(changes))
        return web.json_response({"ok": True, "changed": True, "changes": changes,
                                  "saved": saved, "notes": notes, "config": self._config_view(),
                                  "probe": await self._probe_emby(self.cfg.upstream,
                                                                  self.cfg.api_key)})

    # -- tous les reglages (onglet Configuration) ---------------------------
    def _restart_pending(self):
        """Reglages enregistres mais pas encore en service."""
        try:
            f = Settings(self.cfg.path)
        except Exception:
            return []
        return [a for a in RESTART_ATTRS if getattr(f, a) != getattr(self.cfg, a)]

    def _plain(self, k, v):
        f = SCHEMA_FIELDS[k]
        if (f["sec"], f["key"]) in SECRET_KEYS:
            try:
                return unprotect(v, self.cfg.path.parent)
            except Exception:
                return None
        return v

    async def settings_json(self, request):
        raw = raw_values(self.cfg.path)
        values = {}
        for k, f in SCHEMA_FIELDS.items():
            if f["type"] == "secret":
                try:
                    key = self._plain(k, raw.get(k, "")) or ""
                except Exception:
                    key = ""
                values[k] = ""
                values[k + ".hint"] = ("\u2022\u2022\u2022\u2022" + key[-4:]) if key else ""
            else:
                values[k] = raw.get(k, "")
        if not values.get("security.admin_from_internet"):
            values["security.admin_from_internet"] = self.cfg.admin_mode
        return web.json_response({
            "schema": CONFIG_SCHEMA, "values": values,
            "locked": ["%s.%s" % sk for sk in self.cfg.env_locked],
            "config_file": str(self.cfg.path),
            "file_warnings": self.cfg.config_warnings,
            "restart_pending": self._restart_pending(),
            "restart_error": self.restart_error,
            "secret_state": {"%s.%s" % sk: secret_state(self.cfg.path, *sk)
                             for sk in SECRET_KEYS},
            "running": {"upstream": self.cfg.upstream,
                        "listen_port": self.cfg.listen_port,
                        "status_port": self.cfg.status_port},
            "lan": lan_address(), "your_ip": request[CLIENT_IP]})

    def _confirm(self, request, given):
        ip = request[CLIENT_IP]
        local = self.guard.is_local(ip)
        if hmac.compare_digest(str(given or "").encode("utf-8"),
                               self.cfg.status_password.encode("utf-8")):
            self.guard.login_result(ip, True)
            return None
        self._attempt(request, ip, "admin_password",
                      what="page d'administration : mot de passe de confirmation faux")
        self.seclog.add("config_fail", ip, local, detail="mot de passe de "
                        "confirmation faux")
        if self.guard.login_result(ip, False):
            self.seclog.add("ban", ip, local, detail="configuration : %d mots de "
                            "passe faux" % self.cfg.login_max, ban_key=self.guard.key(ip))
        return web.json_response({"ok": False, "error": "Mot de passe de "
                                  "confirmation incorrect."}, status=403)

    async def settings_save(self, request):
        ip = request[CLIENT_IP]
        if not self.guard.is_local(ip):
            return web.json_response({"ok": False, "error": "Modification possible "
                                      "uniquement depuis le reseau local."}, status=403)
        data = await request.json()
        bad = self._confirm(request, data.get("password"))
        if bad:
            return bad
        sent = data.get("values") or {}
        raw = raw_values(self.cfg.path)
        locked = {"%s.%s" % sk for sk in self.cfg.env_locked}
        errors, new = {}, {}
        for k, v in sent.items():
            f = SCHEMA_FIELDS.get(k)
            if not f or k in locked:
                continue
            if f["type"] == "secret" and v == "" and not data.get("clear_" + k):
                continue                         # secret laisse vide : on garde
            val, err = validate_field(f, v)
            if err:
                errors[k] = err
            elif val != self._plain(k, raw.get(k, "")):
                new[k] = val
        if errors:
            return web.json_response({"ok": False, "errors": errors,
                                      "error": "Corrige les champs en rouge."}, status=400)
        if not new:
            return web.json_response({"ok": True, "changed": [], "saved": True,
                                      "notes": ["Rien n'a change."],
                                      "restart_pending": self._restart_pending()})
        # garde-fous : ne pas se bloquer soi-meme, ne pas casser le proxy
        merged = dict(raw, **new)
        local = _nets(merged["security.local_networks"])
        if not (Guard._in(ip, local) or merged["status.allow_internet"] == "true"):
            errors["security.local_networks"] = (
                "ton adresse %s n'y serait plus : tu ne pourrais plus revenir sur "
                "cette page" % ip)
        if Guard._in(ip, _nets(merged["security.denied_networks"])):
            errors["security.denied_networks"] = "contient ton adresse %s" % ip
        allowed = _nets(merged["security.allowed_networks"])
        if allowed and not Guard._in(ip, allowed):
            errors["security.allowed_networks"] = "ne contient pas ton adresse %s" % ip
        lp, sp = int(merged["proxy.listen_port"]), int(merged["status.port"])
        if lp == sp:
            errors["status.port"] = "doit etre different du port des utilisateurs"
        for k, port, host in (("proxy.listen_port", lp, merged["proxy.listen_host"]),
                              ("status.port", sp, merged["status.host"]
                               or merged["proxy.listen_host"])):
            if k in new and port not in (self.cfg.listen_port, self.cfg.status_port) \
                    and not port_free(host, port):
                errors[k] = "port %d deja utilise par un autre programme" % port
        for k in ("proxy.tls_cert", "proxy.tls_key"):
            if k in new and new[k] and not self.cfg._path(self.cfg.path.parent,
                                                          new[k]).exists():
                errors[k] = "fichier introuvable"
        if errors:
            return web.json_response({"ok": False, "errors": errors,
                                      "error": "Corrige les champs en rouge."}, status=400)
        # ecriture puis relecture
        notes, saved = [], False
        try:
            for k, v in new.items():
                f = SCHEMA_FIELDS[k]
                if (f["sec"], f["key"]) in SECRET_KEYS:
                    write_secret(self.cfg.path, f["sec"], f["key"], v)
                else:
                    update_ini(self.cfg.path, f["sec"], f["key"], v)
            after = raw_values(self.cfg.path)
            saved = all(self._plain(k, after.get(k)) == v for k, v in new.items())
            if not saved:
                notes.append("ATTENTION : relu dans %s, certaines valeurs ne sont pas "
                             "celles envoyees" % self.cfg.path)
        except Exception as exc:
            notes.append("ATTENTION : fichier %s non modifie (%s)" % (self.cfg.path, exc))
        # application a chaud
        try:
            fresh = Settings(self.cfg.path)
        except Exception as exc:
            fresh = None
            notes.append("relecture impossible : %s" % exc)
        if fresh is not None:
            old_up = self.cfg.upstream
            for a in LIVE_ATTRS:
                setattr(self.cfg, a, getattr(fresh, a))
            self.blocklists.configure(self.cfg)
            self._tasks.append(asyncio.get_running_loop().create_task(
                self._blocklists_apply()))
            self.cfg.config_warnings = fresh.config_warnings
            self.cache.max_bytes = self.cfg.cache_max
            await asyncio.get_running_loop().run_in_executor(None, self.cache._evict)
            if urlsplit(old_up).netloc.lower() != urlsplit(self.cfg.upstream).netloc.lower():
                await asyncio.get_running_loop().run_in_executor(None, self.cache.clear)
                if self.activity:
                    self.activity.info.items.clear()
                notes.append("cache des vignettes vide (autre serveur Emby)")
            if self.cfg.trusted or self.cfg.tls_cert:
                self.warnings.pop("http", None)
            loop = asyncio.get_running_loop()
            if self.cfg.quotas_enabled:
                if self.quota.running:
                    await loop.run_in_executor(None, self.quota.reload)
                else:
                    await loop.run_in_executor(None, self.quota.start)
            elif self.quota.running:
                await loop.run_in_executor(None, self.quota.stop)
            self.warnings.pop("emby", None)
            for k in [k for k in self.warnings if k.startswith("config")]:
                del self.warnings[k]
        shown = ["%s : %s" % (SCHEMA_FIELDS[k]["label"],
                              "(modifiee)" if SCHEMA_FIELDS[k]["type"] == "secret"
                              else (v or "(vide)")) for k, v in new.items()]
        self.seclog.add("config", ip, True, detail="; ".join(shown)[:300])
        log.warning("configuration modifiee par %s : %s", ip, "; ".join(shown))
        probe = None
        if "proxy.upstream" in new or "emby.api_key" in new:
            probe = await self._probe_emby(self.cfg.upstream, self.cfg.api_key)
        return web.json_response({"ok": True, "changed": shown, "saved": saved,
                                  "notes": notes, "probe": probe,
                                  "restart_pending": self._restart_pending()})

    async def password_save(self, request):
        ip = request[CLIENT_IP]
        if not self.guard.is_local(ip):
            return web.json_response({"ok": False, "error": "Modification possible "
                                      "uniquement depuis le reseau local."}, status=403)
        data = await request.json()
        bad = self._confirm(request, data.get("old"))
        if bad:
            return bad
        new, new2 = str(data.get("new", "")), str(data.get("new2", ""))
        if len(new) < 10:
            return web.json_response({"ok": False, "error": "10 caracteres minimum."},
                                     status=400)
        if new != new2:
            return web.json_response({"ok": False, "error": "Les deux saisies sont "
                                      "differentes."}, status=400)
        if re.search(r"[\s;#]", new) or len(new) > 200:
            return web.json_response({"ok": False, "error": "Pas d'espace, ni ; ni #."},
                                     status=400)
        try:
            update_ini(self.cfg.path, "status", "password", new)
            if Settings(self.cfg.path).status_password != new:
                raise OSError("relu different")
        except Exception as exc:
            return web.json_response({"ok": False, "error": "Fichier %s non modifie : %s"
                                      % (self.cfg.path, exc)}, status=500)
        self.cfg.status_password = new
        mine = request.cookies.get("epx_session", "")
        for tok in [t for t in self.sessions if t != mine]:
            del self.sessions[tok]               # les autres sont deconnectes
        self.seclog.add("config", ip, True, detail="mot de passe de la page change")
        log.warning("mot de passe de la page d'etat change par %s", ip)
        return web.json_response({"ok": True})

    # -- double authentification de la page (code a 6 chiffres) ------------
    def _totp_ok(self, code):
        c = totp_verify(self.cfg.totp_secret, code, after=self.totp_last)
        if c is None:
            return False
        self.totp_last = c
        return True

    def _mfa_local(self, request):
        if self.guard.is_local(request[CLIENT_IP]):
            return None
        return web.json_response({"ok": False, "error": "Modification possible "
                                  "uniquement depuis le reseau local."}, status=403)

    async def mfa_json(self, request):
        return web.json_response({"enabled": bool(self.cfg.totp_secret)})

    async def mfa_setup(self, request):
        """Etape 1 : mot de passe, puis une cle et son QR code a scanner. Rien
        n'est active tant qu'un code de l'appli n'a pas ete verifie."""
        bad = self._mfa_local(request)
        if bad:
            return bad
        data = await request.json()
        bad = self._confirm(request, data.get("password"))
        if bad:
            return bad
        if self.cfg.totp_secret:
            return web.json_response({"ok": False, "error": "Deja activee : "
                                      "desactive-la d'abord."}, status=400)
        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        now = time.time()
        for k in [k for k, v in self.mfa_pending.items() if v[1] < now]:
            del self.mfa_pending[k]
        self.mfa_pending[request.cookies.get("epx_session", "")] = (secret, now + 900)
        uri = "otpauth://totp/Emby%20Proxy:admin?" + urlencode({
            "secret": secret, "issuer": "Emby Proxy", "algorithm": "SHA1",
            "digits": 6, "period": 30})
        return web.json_response({"ok": True, "secret": secret, "uri": uri,
                                  "svg": totp_qr_svg(uri)},
                                 headers={"Cache-Control": "no-store"})

    async def mfa_enable(self, request):
        bad = self._mfa_local(request)
        if bad:
            return bad
        ip = request[CLIENT_IP]
        data = await request.json()
        mine = request.cookies.get("epx_session", "")
        secret, exp = self.mfa_pending.get(mine, ("", 0))
        if not secret or exp < time.time():
            return web.json_response({"ok": False, "error": "Demande expiree : "
                                      "recommence l'activation."}, status=400)
        c = totp_verify(secret, data.get("code"))
        if c is None:
            return web.json_response({"ok": False, "error": "Code incorrect : verifie "
                                      "l'heure du telephone et retape le code affiche."},
                                     status=400)
        try:
            write_secret(self.cfg.path, "status", "totp_secret", secret)
            if Settings(self.cfg.path).totp_secret != secret:
                raise OSError("relu different")
        except Exception as exc:
            return web.json_response({"ok": False, "error": "Fichier %s non modifie : %s"
                                      % (self.cfg.path, exc)}, status=500)
        self.cfg.totp_secret, self.totp_last = secret, c
        self.mfa_pending.pop(mine, None)
        for tok in [t for t in self.sessions if t != mine]:
            del self.sessions[tok]               # les autres sont deconnectes
        self.seclog.add("config", ip, True, detail="double authentification activee")
        log.warning("double authentification de la page activee par %s", ip)
        return web.json_response({"ok": True})

    async def mfa_disable(self, request):
        bad = self._mfa_local(request)
        if bad:
            return bad
        ip = request[CLIENT_IP]
        data = await request.json()
        bad = self._confirm(request, data.get("password"))
        if bad:
            return bad
        if not self.cfg.totp_secret:
            return web.json_response({"ok": True})
        if not self._totp_ok(data.get("code")):
            self.seclog.add("config_fail", ip, True, detail="double authentification : "
                            "code faux")
            self.guard.login_result(ip, False)
            return web.json_response({"ok": False, "error": "Code incorrect."},
                                     status=403)
        try:
            update_ini(self.cfg.path, "status", "totp_secret", "")
        except Exception as exc:
            return web.json_response({"ok": False, "error": "Fichier %s non modifie : %s"
                                      % (self.cfg.path, exc)}, status=500)
        self.cfg.totp_secret = ""
        self.seclog.add("config", ip, True, detail="double authentification desactivee")
        log.warning("double authentification de la page desactivee par %s", ip)
        return web.json_response({"ok": True})

    async def alerts_test(self, request):
        """Mail de test avec les valeurs du formulaire (mot de passe enregistre
        si le champ est laisse vide)."""
        data = await request.json()
        v = data.get("values") or {}
        L = self.cfg.language
        a = dict(self.cfg.alerts)
        for k in list(a):
            if "alerts." + k in v and (k != "smtp_password" or v["alerts." + k]):
                a[k] = str(v["alerts." + k]).strip()
        try:
            await asyncio.get_running_loop().run_in_executor(
                None, send_mail, a, "[Emby Proxy] " + tr("Mail de test", L),
                "%s\n\n%s\n\n%s" % (
                    tr("Ceci est un mail de test d'Emby Proxy.", L),
                    tr("Si tu le recois, les alertes par mail fonctionnent.", L),
                    tr("Page d'administration : http://%s:%d/" % (
                        lan_address(), self.cfg.status_port or self.cfg.listen_port),
                       L)))
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)})
        return web.json_response({"ok": True, "to": a.get("to_addrs", "")})

    # -- quotas de lecture ------------------------------------------------
    async def quotas_json(self, request):
        loop = asyncio.get_running_loop()
        snap = await loop.run_in_executor(None, self.quota.snapshot)
        try:
            values, users = await loop.run_in_executor(None, self.quota.values)
        except Exception as exc:
            values, users = {}, []
            snap["error"] = snap["error"] or "reglages illisibles : %s" % exc
        i18n_q = self.quota.eq.i18n
        snap["default_texts"] = {
            lang: dict(i18n_q.DEFAULT_TEMPLATES[lang]) for lang in i18n_q.LANGS}
        snap["legacy_texts"] = i18n_q.LEGACY_TEMPLATES
        snap.update(schema=QUOTA_SCHEMA, values=values, user_quotas=users,
                    api_key_set=bool(self.cfg.api_key))
        return web.json_response(snap)

    async def quotas_settings(self, request):
        if not self.guard.is_local(request[CLIENT_IP]):
            return web.json_response({"ok": False, "error": "reseau local seulement"},
                                     status=403)
        data = await request.json()
        bad = self._confirm(request, data.get("password"))
        if bad:
            return bad
        res = await asyncio.get_running_loop().run_in_executor(
            None, self.quota.save, data.get("values"), data.get("users"))
        if res.get("ok"):
            self.seclog.add("config", request[CLIENT_IP], True,
                            detail="reglages des quotas modifies")
        return web.json_response(res, status=200 if res.get("ok") else 400)

    async def quotas_preview(self, request):
        data = await request.json()
        return web.json_response(await asyncio.get_running_loop().run_in_executor(
            None, self.quota.preview, data.get("values")))

    async def quotas_import(self, request):
        if not self.guard.is_local(request[CLIENT_IP]):
            return web.json_response({"ok": False, "error": "reseau local seulement"},
                                     status=403)
        data = await request.json()
        bad = self._confirm(request, data.get("password"))
        if bad:
            return bad
        text = str(data.get("text", ""))
        if not text.strip() or len(text) > 200_000:
            return web.json_response({"ok": False, "error": "fichier vide ou trop gros"},
                                     status=400)
        res = await asyncio.get_running_loop().run_in_executor(
            None, self.quota.import_file, text)
        if res.get("ok"):
            self.seclog.add("config", request[CLIENT_IP], True,
                            detail="reglages des quotas importes")
        return web.json_response(res, status=200 if res.get("ok") else 400)

    async def quotas_action(self, request):
        data = await request.json()
        act, uid = data.get("action"), str(data.get("user_id", ""))
        q = self.quota
        loop = asyncio.get_running_loop()
        if act in ("exempt", "unexempt"):
            if not self.guard.is_local(request[CLIENT_IP]):
                return web.json_response({"ok": False, "error": "reseau local seulement"},
                                         status=403)
            name = str(data.get("user", ""))
            try:
                lst = await loop.run_in_executor(None, q.set_exempt, name, act == "exempt")
            except Exception as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
            msg = ("%s exempte des quotas" if act == "exempt"
                   else "%s de nouveau soumis aux quotas") % _safe(name, 64)
            self.seclog.add("config", request[CLIENT_IP], True, detail="quotas : " + msg)
            return web.json_response({"ok": True, "message": msg, "exempt_users": lst})
        if q.monitor is None or q.store is None:
            return web.json_response({"ok": False, "error": "quotas non demarres"})
        try:
            if act == "grant":
                minutes = int(data.get("minutes", 0))
                if not -1440 <= minutes <= 1440:
                    raise ValueError("entre -1440 et 1440 minutes")
                await loop.run_in_executor(None, q.grant, uid, minutes)
                msg = "%+d min accordees" % minutes
            elif act == "reset":
                await loop.run_in_executor(None, q.reset, uid)
                msg = "compteurs remis a zero"
            elif act == "greet":
                sent = await loop.run_in_executor(None, q.greet, str(data.get("user", "")))
                n = sum(1 for x in sent if x[3])
                msg = "%d message(s) envoye(s)" % n if n else \
                    "aucune session ouverte a qui envoyer le message"
            else:
                raise ValueError("action inconnue")
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)})
        self.seclog.add("config", request[CLIENT_IP], True,
                        detail="quotas : %s (%s)" % (msg, data.get("user") or uid))
        return web.json_response({"ok": True, "message": msg})

    # -- langue de la page (bouton FR / EN) --------------------------------
    async def lang_post(self, request):
        data = await request.json()
        lang = lang_normalize(data.get("lang"))
        try:
            update_ini(self.cfg.path, "status", "language", lang)
        except Exception as exc:
            return web.json_response({"ok": False, "error": "Fichier %s non modifie : %s"
                                      % (self.cfg.path, exc)}, status=500)
        self.cfg.language = lang
        return web.json_response({"ok": True, "lang": lang})

    # -- administration d'Emby depuis Internet (bouton de l'en-tete) -------
    async def emby_admin_post(self, request):
        ip = request[CLIENT_IP]
        if not self.guard.is_local(ip):
            return web.json_response({"ok": False, "error": "Modification possible "
                                      "uniquement depuis le reseau local."}, status=403)
        if ("security", "block_admin_from_internet") in self.cfg.env_locked:
            return web.json_response({"ok": False, "error": "Fixé par une variable "
                                      "d'environnement (docker-compose)."}, status=403)
        data = await request.json()
        mode = str(data.get("mode") or "").upper()
        if mode not in ADMIN_MODES:                   # ancien bouton : allow vrai/faux
            mode = "FULL" if data.get("allow") is True else "NONE"
        try:
            update_ini(self.cfg.path, "security", "admin_from_internet", mode)
            update_ini(self.cfg.path, "security", "block_admin_from_internet",
                       "true" if mode == "NONE" else "false")
            if Settings(self.cfg.path).admin_mode != mode:
                raise OSError("relu different")
        except Exception as exc:
            return web.json_response({"ok": False, "error": "Fichier %s non modifie : %s"
                                      % (self.cfg.path, exc)}, status=500)
        self.cfg.admin_mode, self.cfg.block_admin = mode, mode == "NONE"
        msg = {"FULL": "administration d'Emby depuis Internet autorisee",
               "VIEW": "administration d'Emby depuis Internet en lecture seule",
               "NONE": "administration d'Emby depuis Internet interdite"}[mode]
        self.seclog.add("config", ip, True, detail=msg)
        log.warning("%s par %s", msg, ip)
        return web.json_response({"ok": True, "mode": mode,
                                  "allow": mode == "FULL"})

    # -- effacement des journaux (onglet Journaux) -------------------------
    LOG_KINDS = ("activity", "security", "quotas", "technical")

    def _tech_files(self):
        files = []
        if self.cfg.log_file:
            files.append(Path(self.cfg.log_file))
        for h in log.handlers:
            fn = getattr(h, "baseFilename", None)
            if fn and Path(fn) not in files:
                files.append(Path(fn))
        return files

    @staticmethod
    def _fsize(*paths):
        total = 0
        for p in paths:
            for q in (Path(p), Path(str(p) + ".1")):
                try:
                    total += q.stat().st_size
                except OSError:
                    pass
        return total

    def _quota_event_count(self):
        db = Path(self.cfg.quotas_db)
        if not db.exists():
            return 0
        import sqlite3
        try:
            con = sqlite3.connect(str(db), timeout=5)
            try:
                return con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            finally:
                con.close()
        except sqlite3.Error:
            return 0

    def _logs_info(self):
        act = self.activity
        return {
            "activity": {"lines": len(act.feed) if act else 0,
                         "bytes": self._fsize(self.cfg.activity_log)
                         if self.cfg.activity_log else 0},
            "security": {"lines": len(self.seclog.events),
                         "bytes": self._fsize(self.cfg.security_log)
                         if self.cfg.security_log else 0},
            "quotas": {"lines": self._quota_event_count(), "bytes": 0},
            "technical": {"lines": None, "bytes": self._fsize(*self._tech_files())},
        }

    async def logs_json(self, request):
        loop = asyncio.get_running_loop()
        return web.json_response(await loop.run_in_executor(None, self._logs_info))

    @staticmethod
    def _truncate(path):
        """Vide un fichier de journal (et sa copie .1)."""
        p = Path(path)
        if p.exists():
            with open(p, "r+", encoding="utf-8") as fh:
                fh.truncate(0)
        old = Path(str(p) + ".1")
        if old.exists():
            old.unlink()

    def _clear_logs(self, kinds):
        done, errors = [], []
        if "activity" in kinds:
            try:
                if self.activity is not None:
                    self.activity.feed.clear()
                    for c in list(self.activity.clients.values()):
                        c.events.clear()
                    with self.activity._log_lock:
                        if self.cfg.activity_log:
                            self._truncate(self.cfg.activity_log)
                elif self.cfg.activity_log:
                    self._truncate(self.cfg.activity_log)
                done.append("activité")
            except OSError as exc:
                errors.append("activité : %s" % exc)
        if "security" in kinds:
            try:
                self.attempts.clear()
                # les bannissements en cours restent (et survivent au redemarrage)
                active = set(self.guard.active_bans())
                keep = [e for e in list(self.seclog.events) if e.get("type") == "ban"
                        and (e.get("ban_key") or self.guard.key(e["ip"])) in active]
                with self.seclog._lock:
                    self.seclog.events.clear()
                    self.seclog.events.extend(keep)
                    if self.seclog.path:
                        p = Path(self.seclog.path)
                        p.write_text("".join(json.dumps(
                            {k: v for k, v in e.items() if k != "t"},
                            ensure_ascii=False) + "\n" for e in keep), encoding="utf-8")
                        old = Path(str(p) + ".1")
                        if old.exists():
                            old.unlink()
                done.append("sécurité")
            except OSError as exc:
                errors.append("sécurité : %s" % exc)
        if "quotas" in kinds:
            import sqlite3
            try:
                store = self.quota.store
                if store is not None:
                    inner = getattr(store, "_s", store)
                    with inner._lock:
                        inner.conn.execute("DELETE FROM events")
                        inner.conn.commit()
                elif Path(self.cfg.quotas_db).exists():
                    con = sqlite3.connect(str(self.cfg.quotas_db), timeout=10)
                    try:
                        con.execute("DELETE FROM events")
                        con.commit()
                    finally:
                        con.close()
                done.append("quotas")
            except (sqlite3.Error, OSError) as exc:
                errors.append("quotas : %s" % exc)
        if "technical" in kinds:
            try:
                handled = set()
                for h in log.handlers:
                    fn = getattr(h, "baseFilename", None)
                    if fn and getattr(h, "stream", None) is not None:
                        h.acquire()
                        try:
                            h.stream.flush()
                            h.stream.seek(0)
                            h.stream.truncate(0)
                        finally:
                            h.release()
                        handled.add(Path(fn))
                for p in self._tech_files():
                    if p not in handled:
                        self._truncate(p)
                done.append("technique")
            except OSError as exc:
                errors.append("technique : %s" % exc)
        return done, errors

    async def logs_clear(self, request):
        ip = request[CLIENT_IP]
        if not self.guard.is_local(ip):
            return web.json_response({"ok": False, "error": "Modification possible "
                                      "uniquement depuis le reseau local."}, status=403)
        data = await request.json()
        bad = self._confirm(request, data.get("password"))
        if bad:
            return bad
        kinds = [k for k in (data.get("logs") or []) if k in self.LOG_KINDS]
        if not kinds:
            return web.json_response({"ok": False, "error": "Aucune case cochée."},
                                     status=400)
        loop = asyncio.get_running_loop()
        done, errors = await loop.run_in_executor(None, self._clear_logs, kinds)
        if done:
            self.seclog.add("logs", ip, True, detail="journaux effaces : %s"
                            % ", ".join(done))
            log.warning("journaux effaces par %s : %s", ip, ", ".join(done))
        if errors:
            return web.json_response({"ok": False, "done": done,
                                      "error": " ; ".join(errors)}, status=500)
        return web.json_response({"ok": True, "done": done})

    async def restart_post(self, request):
        if not self.guard.is_local(request[CLIENT_IP]):
            return web.json_response({"ok": False, "error": "reseau local seulement"},
                                     status=403)
        log.warning("redemarrage demande par %s", request[CLIENT_IP])
        self.seclog.add("config", request[CLIENT_IP], True,
                        detail="redemarrage du proxy")
        f = Settings(self.cfg.path)
        asyncio.get_running_loop().call_later(0.5, self.restart_event.set)
        return web.json_response({"ok": True, "status_port": f.status_port or
                                  f.listen_port})

    async def security_json(self, request):
        snap = self.seclog.snapshot(self.guard)
        snap["blocklists"] = self.blocklists.snapshot()
        snap["downloads"] = self.dlquota.snapshot(
            self.cfg, self.activity.info.users if self.activity else {})
        return web.json_response(snap)

    async def blocklists_refresh(self, request):
        if not self.guard.is_local(request[CLIENT_IP]):
            return web.json_response({"ok": False, "error": "reseau local seulement"},
                                     status=403)
        await self.blocklists.refresh(self.session, force=True)
        return web.json_response({"ok": True, "blocklists": self.blocklists.snapshot()})

    async def attempts_json(self, request):
        snap = self.attempts.snapshot(self.guard)
        names = self.activity.info.users if self.activity else {}
        labels = {n: lbl for n, _k, lbl, _u in BUILTIN_BLOCKLISTS}
        for a in snap["attempts"]:
            a["accounts"] = [{"id": u, "name": names.get(u, "")} for u in a["uids"]]
            # adresse d'une liste : bloquee d'office, avant toute tentative
            lst = "" if a["local"] else self.blocklists.match(a["ip"])
            a["listed"] = labels.get(lst, lst) if lst else ""
        return web.json_response(snap)

    # -- appareils enregistres dans Emby (onglet Securite) ----------------
    @staticmethod
    def _emby_date(value):
        m = re.match(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)", str(value or ""))
        if not m:
            return 0
        import calendar
        return calendar.timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0))

    async def devices_json(self, request):
        if not self.cfg.api_key:
            return web.json_response({"ok": False, "devices": [], "error":
                                      "Cle API Emby requise : onglet Configuration."})
        cached = getattr(self, "_devices_cache", None)
        if cached and time.time() - cached[0] < 20 and not request.query.get("fresh"):
            return web.json_response(cached[1])
        try:
            async with self.session.get("%s/emby/Devices" % self.cfg.upstream,
                                        params={"api_key": self.cfg.api_key},
                                        timeout=ClientTimeout(total=15)) as r:
                raw = await r.read()
                if r.status != 200:
                    return web.json_response({"ok": False, "devices": [], "error":
                                              "Emby a repondu %d" % r.status})
                data = json.loads(_decode(raw, r.headers.get("Content-Encoding")))
        except (ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
            return web.json_response({"ok": False, "devices": [],
                                      "error": "Emby injoignable : %s" % exc})
        items = data.get("Items") if isinstance(data, dict) else data
        out = []
        for d in items or []:
            if not isinstance(d, dict) or not d.get("Id"):
                continue
            uid = str(d.get("LastUserId") or "").lower()
            if uid and d.get("LastUserName") and self.activity:
                self.activity.info.users.setdefault(uid, d["LastUserName"])
            out.append({"id": str(d["Id"]), "name": str(d.get("Name") or ""),
                        "app": str(d.get("AppName") or ""),
                        "version": str(d.get("AppVersion") or ""),
                        "user": str(d.get("LastUserName") or ""), "user_id": uid,
                        "last": self._emby_date(d.get("DateLastActivity"))})
        out.sort(key=lambda d: (d["user"].lower(), -d["last"]))
        res = {"ok": True, "devices": out}
        self._devices_cache = (time.time(), res)
        return web.json_response(res)

    async def devices_delete(self, request):
        ip = request[CLIENT_IP]
        if not self.guard.is_local(ip):
            return web.json_response({"ok": False, "error": "Modification possible "
                                      "uniquement depuis le reseau local."}, status=403)
        data = await request.json()
        bad = self._confirm(request, data.get("password"))
        if bad:
            return bad
        dev = str(data.get("id", ""))[:100]
        if not dev or not self.cfg.api_key:
            return web.json_response({"ok": False, "error": "appareil inconnu"},
                                     status=400)
        try:
            async with self.session.delete("%s/emby/Devices" % self.cfg.upstream,
                                           params={"Id": dev,
                                                   "api_key": self.cfg.api_key},
                                           timeout=ClientTimeout(total=15)) as r:
                ok = r.status < 300
                status = r.status
        except (ClientError, asyncio.TimeoutError, OSError) as exc:
            return web.json_response({"ok": False, "error": "Emby injoignable : %s"
                                      % exc}, status=502)
        if not ok:
            return web.json_response({"ok": False, "error": "Emby a repondu %d"
                                      % status}, status=502)
        label = str(data.get("label", ""))[:120]
        self.seclog.add("config", ip, True, detail="appareil Emby supprime : %s"
                        % (label or dev))
        log.warning("appareil Emby supprime par %s : %s", ip, label or dev)
        self._devices_cache = None
        return web.json_response({"ok": True})

    async def unban(self, request):
        data = await request.post()
        ip = str(data.get("ip", ""))[:64]
        ok = self.guard.unban(ip)
        self.attempts.unbanned(self.guard.key(ip) if "/" not in ip else ip)
        if ok:
            self.seclog.add("unban", ip, False, detail="par %s" % request[CLIENT_IP],
                            ban_key=self.guard.key(ip) if "/" not in ip else ip)
        return web.json_response({"ok": ok})

    async def login_page(self, request, error=""):
        lang = self.cfg.language
        if request.query.get("lang") in ("fr", "en"):
            lang = request.query["lang"]          # affichage seulement
        t = lambda x: _html_escape(tr(x, lang))      # noqa: E731
        other = "fr" if lang == "en" else "en"
        html = (LOGIN_HTML.replace("@@LANG@@", lang)
                .replace("@@VER@@", _html_escape(__version__))
                .replace("@@PH@@", t("Mot de passe"))
                .replace("@@BTN@@", t("Se connecter"))
                .replace("@@OTP@@", (
                    '<input name="code" inputmode="numeric" pattern="[0-9 ]*" maxlength="7" '
                    'autocomplete="one-time-code" placeholder="%s" style="margin-top:8px">'
                    % t("Code à 6 chiffres de l'appli")) if self.cfg.totp_secret else "")
                .replace("@@SUB@@", t("Mot de passe : section [status] du fichier "
                                      "emby_proxy.ini, ou bouton « Copier le mot "
                                      "de passe » de la fenetre du proxy."))
                .replace("@@OTHER@@", other)
                .replace("@@OTHERLBL@@", "Français" if other == "fr" else "English")
                .replace("@@ERR@@", t(error) if error else ""))
        return web.Response(text=html, content_type="text/html",
                            status=401 if error else 200,
                            headers={"Cache-Control": "no-store"})

    async def login_post(self, request):
        ip = request[CLIENT_IP]
        data = await request.post()
        given = str(data.get("password", ""))
        ok = hmac.compare_digest(given.encode("utf-8"),
                                 self.cfg.status_password.encode("utf-8"))
        mfa = bool(self.cfg.totp_secret)
        code_ok = True
        if mfa:                          # le code n'est essaye qu'avec le bon mot de passe
            code_ok = ok and self._totp_ok(data.get("code"))
        local = self.guard.is_local(ip)
        if not (ok and code_ok):
            self._attempt(request, ip, "admin_password",
                          what="page d'administration du proxy : %s" % (
                              "mot de passe faux" if not ok else
                              "code de double authentification faux"))
            self.seclog.add("status_fail", ip, local,
                            client=request.headers.get("User-Agent", "")[:60])
            if self.guard.login_result(ip, False):
                self.seclog.add("ban", ip, local, detail="page d'etat : %d mots de "
                                "passe faux" % self.cfg.login_max,
                                ban_key=self.guard.key(ip))
            return await self.login_page(
                request, "Mot de passe ou code incorrect." if mfa else
                "Mot de passe incorrect.")
        self.guard.login_result(ip, True)
        self.seclog.add("status_ok", ip, local,
                        client=request.headers.get("User-Agent", "")[:60])
        now = time.time()
        for k in [k for k, v in self.sessions.items() if v < now]:
            del self.sessions[k]
        tok = secrets.token_urlsafe(32)
        self.sessions[tok] = now + self.cfg.session_hours * 3600
        resp = web.Response(status=303, headers={"Location": "/__proxy/"})
        resp.set_cookie("epx_session", tok, path="/__proxy/", httponly=True,
                        samesite="Strict", secure=bool(self.cfg.tls_cert) or
                        self._public_origin(request)[0] == "https",
                        max_age=int(self.cfg.session_hours * 3600))
        return resp

    async def logout_post(self, request):
        self.sessions.pop(request.cookies.get("epx_session", ""), None)
        resp = web.Response(status=303, headers={"Location": "/__proxy/login"})
        resp.del_cookie("epx_session", path="/__proxy/")
        return resp

    async def purge(self, request):
        await asyncio.get_running_loop().run_in_executor(None, self.cache.clear)
        log.info("cache vide par %s", request[CLIENT_IP])
        return web.json_response({"ok": True})

    async def status_page(self, request):
        html = STATUS_HTML.replace("@@LANG@@", self.cfg.language) \
            .replace("@@VER@@", _html_escape(__version__)) \
            .replace("@@I18N@@", js_table())
        return web.Response(text=html, content_type="text/html")


LANDING_HTML = """<!doctype html><html lang="@@LANG@@"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Emby Proxy</title>
<style>body{font:15px system-ui,Segoe UI,sans-serif;background:#16181f;color:#e4e6ec;margin:0;
min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;box-sizing:border-box}
.c{background:#1f222b;border:1px solid #2e323d;border-radius:12px;padding:24px;width:100%;max-width:520px}
h1{font-size:21px;margin:0 0 4px}.sub{color:#9aa0aa;font-size:13px;margin-bottom:16px}
.ok{color:#2ecc71}.ko{color:#e05555}.mut{color:#9aa0aa}
table{width:100%;border-collapse:collapse;margin:6px 0 16px}th,td{text-align:left;padding:6px 4px;
border-bottom:1px solid #2e323d;font-size:14px;vertical-align:top}th{color:#9aa0aa;font-weight:500;width:42%}
h2{font-size:15px;margin:14px 0 6px}.row{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}
a.btn,button{display:inline-block;padding:10px 16px;border-radius:7px;border:0;font:inherit;cursor:pointer;
text-decoration:none}a.btn{background:#e94560;color:#fff}button{background:#2e323d;color:#e4e6ec}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#2ecc71;margin-right:8px}</style>
</head><body><div class="c">
<h1><span class="dot"></span>@@TITLE@@</h1><div class="sub">@@SUB@@</div>
<table>@@ROWS@@</table>
<h2>@@TEST@@</h2>
<table><tr><th>@@T_PROXY@@</th><td class="ok">&#10004; @@OK_PROXY@@</td></tr>
<tr><th>@@T_EMBY@@</th><td id="emby" class="mut">@@WAIT@@</td></tr></table>
<div class="row"><a class="btn" href="/web/index.html">@@GO@@</a><button id="retry">@@RETRY@@</button></div>
</div>
<script>
function test(){const e=document.getElementById('emby');e.className='mut';e.textContent='@@WAIT@@';
  const t0=performance.now();
  fetch('/emby/System/Info/Public',{cache:'no-store'}).then(r=>{if(!r.ok)throw new Error('HTTP '+r.status);return r.json()})
  .then(d=>{const ms=Math.round(performance.now()-t0);e.className='ok';
    e.textContent='\u2714 @@OK_EMBY@@ \u00b7 '+(d.ServerName||'Emby')+' \u00b7 @@VERSION@@ '+(d.Version||'?')+' \u00b7 '+ms+' ms'})
  .catch(x=>{e.className='ko';e.textContent='\u2716 @@KO_EMBY@@ ('+x.message+')'})}
document.getElementById('retry').onclick=test;test();
</script></body></html>"""


def _html_escape(txt):
    return (str(txt).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


DEVICE_HTML = """<!doctype html><html lang="@@LANG@@"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>@@TITLE@@</title><link rel="icon" href="data:,">
<style>body{font:15px system-ui,Segoe UI,sans-serif;background:#16181f;color:#e4e6ec;
display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px}
form{background:#1f222b;border:1px solid #2e323d;border-radius:10px;padding:24px;width:100%;max-width:380px}
h1{font-size:19px;margin:0 0 14px}input:not([type=checkbox]){width:100%;box-sizing:border-box;padding:9px;border-radius:6px;
border:1px solid #2e323d;background:#16181f;color:#e4e6ec;font:inherit;margin-top:8px}button{margin-top:12px;width:100%;
padding:9px;border:0;border-radius:6px;background:#e94560;color:#fff;font:inherit;cursor:pointer}
.err{color:#e05555;margin-top:10px;min-height:1em}.sub{color:#9aa0aa;font-size:13px;margin:8px 0}.ok{color:#2ecc71;margin-bottom:8px}
.qr{background:#fff;display:inline-block;padding:6px;border-radius:8px;margin:6px 0}code{display:block;word-break:break-all;user-select:all;margin-bottom:6px}
.go{display:block;text-align:center;margin-top:12px;color:#5aaaeb}.dv{display:flex;gap:10px;align-items:flex-start;border:1px solid #2e323d;border-radius:8px;padding:10px;margin-top:8px;cursor:pointer}small{color:#9aa0aa}</style>
</head><body><form method="post" action="/__gate"><h1>@@TITLE@@</h1>@@BODY@@<div class="err">@@ERR@@</div></form></body></html>"""

LOGIN_HTML = """<!doctype html><html lang="@@LANG@@"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Emby Proxy</title><link rel="icon" href="data:,">
<style>body{font:15px system-ui,Segoe UI,sans-serif;background:#16181f;color:#e4e6ec;
display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px}
form{background:#1f222b;border:1px solid #2e323d;border-radius:10px;padding:24px;width:100%;max-width:340px}
h1{font-size:19px;margin:0 0 14px}input{width:100%;box-sizing:border-box;padding:9px;border-radius:6px;
border:1px solid #2e323d;background:#16181f;color:#e4e6ec;font:inherit}button{margin-top:12px;width:100%;
padding:9px;border:0;border-radius:6px;background:#e94560;color:#fff;font:inherit;cursor:pointer}
.err{color:#e05555;margin-top:10px;min-height:1em}.sub{color:#9aa0aa;font-size:12px;margin-top:12px}
.lg{float:right;color:#9aa0aa;font-size:12px;text-decoration:none;border:1px solid #2e323d;border-radius:5px;padding:2px 7px}</style>
</head><body><form method="post" action="/__proxy/login"><a class="lg" href="?lang=@@OTHER@@">@@OTHERLBL@@</a><h1>Emby Proxy <small style="font-size:12px;font-weight:400;opacity:.7">v@@VER@@</small></h1>
<input type="password" name="password" placeholder="@@PH@@" autofocus autocomplete="current-password">
@@OTP@@
<button type="submit">@@BTN@@</button><div class="err">@@ERR@@</div>
<div class="sub">@@SUB@@</div></form></body></html>"""

STATUS_HTML = r"""<!doctype html><html lang="@@LANG@@"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Emby Proxy</title><link rel="icon" href="data:,"><style>
:root{--bg:#16181f;--card:#1f222b;--line:#2e323d;--fg:#e4e6ec;--mut:#9aa0aa;--acc:#e94560;--ok:#2ecc71;--warn:#eb8c14;--bad:#e05555;--info:#5aaaeb}
*{box-sizing:border-box}[hidden]{display:none!important}body{font:14px/1.45 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:18px 16px}
h1{font-size:19px;margin:0 0 12px}h2{font-size:15px;margin:22px 0 10px}
.tabs{display:flex;gap:6px;margin-bottom:14px}.tabs button{background:var(--card);color:var(--mut);border:1px solid var(--line);border-radius:6px;padding:7px 14px;cursor:pointer;font:inherit}
.tabs button.on{color:var(--fg);border-color:var(--acc)}
.g{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px}
.att .cat{display:inline-block;margin:3px 6px 0 0;padding:1px 7px;border-radius:10px;border:1px solid var(--line);font-size:12px}
.att .cat.robot,.att .cat.bad_key,.att .cat.password,.att .cat.admin_password{border-color:var(--bad);color:var(--bad)}
details.rq{margin-top:6px}details.rq summary{cursor:pointer;color:var(--mut);font-size:12px}
.att .tried,details.rq .tried{margin-top:6px;font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
.att .tried div{padding:1px 0;border-top:1px dashed var(--line)}.att .tried time{color:var(--mut);margin-right:6px}
.att .st{margin-top:6px}.att .st.ban{color:var(--bad)}.att .st.ok{color:var(--ok)}
.users{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:12px}
.c{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;min-width:0}
.l{color:var(--mut);font-size:12px}.v{font-size:21px;font-weight:600}
.name{font-size:16px;font-weight:600}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.sub{color:var(--mut);font-size:12px;word-break:break-word}.tag{font-size:11px;padding:1px 6px;border-radius:9px;margin-left:6px;border:1px solid var(--line)}
.play{margin-top:8px;padding:8px;border-radius:6px;background:#26303f}.bar{height:5px;background:#3a3f4d;border-radius:3px;margin-top:5px}.bar>i{display:block;height:100%;background:var(--acc);border-radius:3px}
.loc{margin-top:8px}.ev{margin-top:8px;max-height:220px;overflow:auto;border-top:1px solid var(--line);padding-top:6px}
.e{display:flex;gap:8px;font-size:12.5px;padding:1px 0}.e time{color:var(--mut);flex:none;width:58px}
.k-browse{color:var(--fg)}.k-search{color:var(--info)}.k-play,.k-pause,.k-stop{color:var(--ok)}.k-delete,.k-badpass,.k-refused{color:var(--bad)}.k-fav,.k-played,.k-download,.k-login,.k-logout,.k-quota{color:var(--warn)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
td,th{padding:6px 9px;border-bottom:1px solid var(--line);text-align:left;font-size:13px;vertical-align:top}th{color:var(--mut);font-weight:500}
.tw{overflow:auto;max-height:340px;border:1px solid var(--line);border-radius:8px}
.tw thead th{position:sticky;top:0;background:var(--card);z-index:1}
#attempts{max-height:640px;overflow-y:auto;padding-right:4px}
select,input{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;font:inherit}
.bar2{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}
button.red{margin-top:16px;background:var(--acc);color:#fff;border:0;border-radius:6px;padding:8px 14px;cursor:pointer}
pre{background:var(--card);padding:10px;border-radius:8px;white-space:pre-wrap}.empty{color:var(--mut);padding:10px}
button.ghost{background:none;border:1px solid var(--line);color:var(--mut);border-radius:6px;padding:6px 12px;cursor:pointer;font:inherit}
button.copy{float:right;margin-left:6px;font-size:12px}.copybar{overflow:hidden;margin:4px 0}
button.small{background:var(--card);border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:3px 10px;cursor:pointer;font:inherit}
.w{background:#3a2a12;border:1px solid var(--warn);color:#ffd9a0;border-radius:8px;padding:9px 12px;margin-bottom:10px;font-size:13px}
.t-login_fail,.t-status_fail,.t-ban,.t-config_fail{color:var(--bad)}.t-login_ok,.t-status_ok,.t-unban{color:var(--ok)}.t-refused,.t-config{color:var(--warn)}
.form{max-width:640px;display:flex;flex-direction:column;gap:6px}.form label{margin-top:8px}.form input:not([type=checkbox]){width:100%}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.row button{margin-top:0}
.confirm{margin-top:12px;padding:10px;border:1px solid var(--warn);border-radius:8px;background:#2a2316;display:flex;flex-direction:column;gap:8px}
.res{margin-top:12px;padding:10px;border-radius:8px;border:1px solid var(--line)}.res.ok{border-color:var(--ok)}.res.bad{border-color:var(--bad)}
.lock{color:var(--warn)}
.mfa{margin:6px 0;font-size:13px}
.qbar{height:6px;background:#3a3f4d;border-radius:3px;margin-top:3px;min-width:90px}.qbar>i{display:block;height:100%;border-radius:3px}
.qact button{margin:2px}textarea{width:100%;min-height:58px;background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;font:inherit}.fld{margin-top:6px}.fld .err{color:var(--bad);font-size:12px}
.fld label{display:block}.fld input:not([type=checkbox]),.fld select{width:100%;margin-top:3px}
.hdr{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}.hdr .row{margin:0;align-items:center}
button.adm{border-radius:6px;padding:6px 12px;cursor:pointer;font:inherit;background:var(--card)}
button.adm.on{border:1px solid var(--warn);color:var(--warn)}button.adm.off{border:1px solid var(--ok);color:var(--ok)}button.adm.view{border:1px solid var(--info);color:var(--info)}
.tabs{flex-wrap:wrap}h1 .ver{font-size:13px;font-weight:400;color:var(--mut);margin-left:6px}.lgk{display:flex;gap:8px;align-items:baseline;margin-top:6px}
</style></head><body>
<div class="hdr">
<h1>Emby Proxy <span class="ver" id="ver" data-v="@@VER@@"></span></h1><div class="row"><button class="adm" id="embyAdm" hidden></button><button class="ghost" id="langBtn" title="Langue / Language"></button><form method="post" action="/__proxy/logout"><button class="ghost">Se déconnecter</button></form></div></div>
<div id="warn"></div>
<div class="tabs"><button data-t="act" class="on">Activité</button><button data-t="sec">Sécurité</button><button data-t="quota">Quotas</button><button data-t="cache">Cache</button><button data-t="conf">Configuration</button><button data-t="logs">Journaux</button></div>

<section id="act">
  <div class="sub" id="summary"></div>
  <h2>Utilisateurs</h2>
  <label class="sub"><input type="checkbox" id="showIdle"> afficher aussi les inactifs</label>
  <div class="mfa" id="mfaSum"></div>
  <div class="users" id="users" style="margin-top:10px"></div>
  <h2>Tentatives suspectes</h2>
  <div class="sub">Robots, mots de passe faux, clés de session inventées, accès sans connexion, refus : une fiche par adresse, avec tout ce qui a été tenté.</div>
  <div class="bar2">
    <select id="aCat"><option value="">Toutes les tentatives</option>
      <option value="robot">Robots qui cherchent des failles</option>
      <option value="password">Mots de passe Emby faux</option>
      <option value="admin_password">Mots de passe de la page d'administration faux</option>
      <option value="bad_key">Clés de session refusées par Emby (périmées ou inventées)</option>
      <option value="anon">Accès sans connexion</option>
      <option value="admin">Administration d'Emby refusée</option>
      <option value="banned">Requêtes d'adresses bannies</option>
      <option value="blocklist">Adresses sur une liste de blocage</option>
      <option value="rate">Trop de requêtes</option>
      <option value="direct,refused">Autres refus</option></select>
    <select id="aNet"><option value="">Internet et réseau local</option><option value="net">Internet seulement</option><option value="local">Réseau local seulement</option></select>
    <select id="aBan"><option value="">Bannies ou non</option><option value="1">Bannies en ce moment</option></select>
    <input id="aText" placeholder="Filtrer (adresse, compte, adresse demandée...)">
    <button class="ghost" id="aBots">Masquer les robots</button>
  </div>
  <div class="sub" id="aSum" style="margin-top:6px"></div>
  <div class="users" id="attempts" style="margin-top:10px"></div>
  <h2>Journal d'activité</h2>
  <div class="bar2">
    <select id="fUser"><option value="">Tous les utilisateurs</option></select>
    <select id="fKind"><option value="">Toutes les actions</option>
      <option value="browse">Navigation</option><option value="search">Recherches</option>
      <option value="play,pause,stop">Lectures</option><option value="fav,played,download">Favoris, vus, téléchargements</option>
      <option value="delete,badpass,refused">Alertes (suppressions, mots de passe faux, refus)</option>
      <option value="login,logout">Connexions</option></select>
    <input id="fText" placeholder="Filtrer (titre, recherche...)">
  </div>
  <div class="tw"><table><thead><tr><th>Heure</th><th>Utilisateur</th><th>Appareil</th><th>Action</th></tr></thead><tbody id="feed"></tbody></table></div>
</section>

<section id="sec" hidden>
  <div class="g" id="secg"></div>
  <h2>Adresses bannies</h2>
  <div class="sub" id="blPre"></div>
  <div class="tw"><table><thead><tr><th>Adresse IP</th><th>Encore</th><th></th></tr></thead><tbody id="bans"></tbody></table></div>
  <h2>Listes d'adresses bloquées</h2>
  <div class="sub">Listes publiques d'adresses d'attaquants et d'hébergeurs, mises à jour toutes les 6 h. Choix des listes et exceptions : onglet Configuration, partie Sécurité.</div>
  <div class="bar2"><button class="ghost" id="blRefresh">Mettre à jour maintenant</button></div>
  <div class="tw"><table><thead><tr><th>Liste</th><th>Réseaux</th><th>Mise à jour</th><th>État</th></tr></thead><tbody id="bls"></tbody></table></div>
  <h2>Double authentification des comptes Emby</h2>
  <div class="sub" id="dtSum"></div>
  <div class="bar2"><button class="ghost" id="dtImport">Reprendre les appareils enregistrés dans Emby</button></div>
  <div id="dtOut"></div>
  <div class="tw"><table><thead><tr><th>Compte</th><th>QR code</th><th>Appareils validés</th><th>Refusés récemment (appareil inconnu)</th></tr></thead><tbody id="dts"></tbody></table></div>
  <div class="sub" id="dtShared"></div>
  <h2>Téléchargements de la période</h2>
  <div class="sub" id="dlSum"></div>
  <div class="tw"><table><thead><tr><th>Compte</th><th>Films téléchargés</th><th>Volume envoyé</th><th>État</th></tr></thead><tbody id="dls"></tbody></table></div>
  <h2 id="devH">Appareils enregistrés dans Emby</h2>
  <div class="sub">Chaque appareil qui s'est connecté à Emby, avec le compte et la dernière activité. Supprimer un appareil annule sa connexion : il devra retaper le mot de passe.</div>
  <div class="bar2"><select id="dUser"><option value="">Tous les comptes</option></select>
    <button class="ghost" id="dRefresh">Actualiser</button></div>
  <div class="sub" id="dErr"></div>
  <div class="confirm" id="dConfirm" hidden><span id="dWhat"></span>
    <input id="dPwd" type="password" placeholder="Mot de passe de la page d'état" autocomplete="current-password">
    <div class="row"><button id="dDo">Supprimer l'appareil</button><button class="ghost" id="dCancel">Annuler</button></div></div>
  <div class="tw"><table><thead><tr><th>Compte</th><th>Appareil</th><th>Application</th><th>Dernière activité</th><th></th></tr></thead><tbody id="devs"></tbody></table></div>
  <h2>Adresses avec le plus de mots de passe faux (24 h)</h2>
  <div class="sub" id="topfail">-</div>
  <h2>Tentatives de connexion et accès refusés</h2>
  <div class="bar2">
    <select id="sKind"><option value="">Tout</option>
      <option value="login_fail,status_fail">Mots de passe faux</option>
      <option value="login_ok,status_ok">Connexions réussies</option>
      <option value="ban,unban">Bannissements</option>
      <option value="refused">Accès refusés</option></select>
    <select id="sNet"><option value="">Toutes origines</option><option value="net">Internet seulement</option><option value="local">Réseau local seulement</option></select>
    <input id="sText" placeholder="Filtrer (nom, IP, appareil...)">
  </div>
  <div class="tw"><table><thead><tr><th>Date</th><th>Événement</th><th>Nom tapé</th><th>Adresse IP</th><th>Application / appareil</th><th>Détail</th></tr></thead><tbody id="sfeed"></tbody></table></div>
</section>

<section id="conf" hidden>
  <div class="sub" id="gFile"></div>
  <div id="gTop"></div>
  <div id="gForm"></div>
  <div class="c form" style="margin-top:14px">
    <div class="sub lock" id="gDirty" hidden>● Modifications non enregistrées</div>
    <div class="row">
      <button class="small" id="gTest">Tester la connexion à Emby</button>
      <button class="red" id="gSave">Enregistrer…</button>
      <button class="small" id="gReset">Annuler les modifications</button>
    </div>
    <div id="gConfirm" hidden class="confirm">
      <div>Pour confirmer, retape le mot de passe de cette page.</div>
      <input id="gPwd" type="password" placeholder="Mot de passe de la page d'état" autocomplete="current-password">
      <div class="row"><button class="red" id="gDo">Confirmer et enregistrer</button><button class="small" id="gCancel">Annuler</button></div>
    </div>
    <div id="gOut"></div>
  </div>
  <h2>Mot de passe de cette page</h2>
  <div class="c form">
    <label for="pOld">Mot de passe actuel</label><input id="pOld" type="password" autocomplete="current-password">
    <label for="pNew">Nouveau mot de passe (10 caractères minimum)</label><input id="pNew" type="password" autocomplete="new-password">
    <label for="pNew2">Nouveau mot de passe, encore</label><input id="pNew2" type="password" autocomplete="new-password">
    <div class="row"><button class="red" id="pDo">Changer le mot de passe</button></div>
    <div id="pOut"></div>
  </div>
  <h2>Double authentification de cette page</h2>
  <div class="c form">
    <div class="sub">En plus du mot de passe, un code à 6 chiffres donné par une application du téléphone (Google Authenticator, Microsoft Authenticator, Aegis, 2FAS…) est demandé à chaque connexion à cette page. Les comptes Emby ne sont pas concernés.</div>
    <div id="mState" style="margin:8px 0"></div>
    <div id="mOff" hidden>
      <label for="mPwd">Mot de passe de cette page</label><input id="mPwd" type="password" autocomplete="current-password">
      <div class="row"><button class="red" id="mSetup">Activer : afficher le QR code</button></div>
    </div>
    <div id="mScan" hidden>
      <div>1. Dans l'application du téléphone, ajoute un compte en scannant ce QR code :</div>
      <div id="mQr" style="background:#fff;display:inline-block;padding:6px;border-radius:8px;margin:8px 0"></div>
      <div class="sub">Sans appareil photo : tape cette clé dans l'application.</div>
      <div><code id="mKey" style="user-select:all;word-break:break-all"></code></div>
      <label for="mCode" style="margin-top:10px">2. Tape le code à 6 chiffres affiché par l'application</label><input id="mCode" inputmode="numeric" maxlength="7" autocomplete="one-time-code">
      <div class="row"><button class="red" id="mEnable">Vérifier le code et activer</button><button class="small" id="mCancel">Annuler</button></div>
    </div>
    <div id="mOn" hidden>
      <label for="mPwd2">Mot de passe de cette page</label><input id="mPwd2" type="password" autocomplete="current-password">
      <label for="mCode2">Code à 6 chiffres de l'application</label><input id="mCode2" inputmode="numeric" maxlength="7" autocomplete="one-time-code">
      <div class="row"><button class="red" id="mDisable">Désactiver la double authentification</button></div>
      <div class="sub">Téléphone perdu : sur la machine du proxy, vide la ligne totp_secret du fichier emby_proxy.ini (section [status]) puis redémarre le proxy.</div>
    </div>
    <div id="mOut"></div>
  </div>
</section>

<section id="quota" hidden>
  <div id="qStatus"></div>
  <h2>Utilisateurs</h2>
  <div class="tw"><table><thead><tr id="qHead"></tr></thead><tbody id="qUsers"></tbody></table></div>
  <h2>Lectures en cours</h2>
  <div class="tw"><table><thead><tr><th>Utilisateur</th><th>Appareil</th><th>État</th><th>Titre</th><th>Message possible</th></tr></thead><tbody id="qSessions"></tbody></table></div>
  <h2>Derniers événements des quotas</h2>
  <div class="tw"><table><thead><tr><th>Date</th><th>Utilisateur</th><th>Événement</th><th>Détail</th></tr></thead><tbody id="qEvents"></tbody></table></div>
  <h2>Quotas individuels</h2>
  <div class="c form">
    <div class="sub">Format jour/semaine/mois en minutes : <b>60/300/1200</b> ; <b>-</b> = valeur par défaut ; <b>0</b> = illimité. Ex. <b>-/120/-</b> = seulement 2 h par semaine.</div>
    <div class="tw"><table><thead><tr><th>Nom Emby</th><th>Quota</th><th></th></tr></thead><tbody id="qUq"></tbody></table></div>
    <div class="row"><button class="small" id="qUqAdd">Ajouter un utilisateur</button></div>
  </div>
  <div id="qForm"></div>
  <div class="c form" style="margin-top:14px">
    <div class="sub lock" id="qDirty" hidden>● Modifications non enregistrées</div>
    <div class="row">
      <button class="small" id="qPrev">Aperçu des messages</button>
      <button class="red" id="qSave">Enregistrer les réglages des quotas…</button>
      <button class="small" id="qReset">Annuler les modifications</button>
    </div>
    <div id="qConfirm" hidden class="confirm">
      <div>Pour confirmer, retape le mot de passe de cette page.</div>
      <input id="qPwd" type="password" placeholder="Mot de passe de la page d'état" autocomplete="current-password">
      <div class="row"><button class="red" id="qDo">Confirmer et enregistrer</button><button class="small" id="qCancel">Annuler</button></div>
    </div>
    <div id="qOut"></div>
  </div>
  <h2>Reprendre un emby_quota.ini existant</h2>
  <div class="c form">
    <div class="sub">Quotas, utilisateurs et messages sont repris ; la clé API qu'il contient est ignorée (le proxy utilise la sienne, chiffrée). L'ancien réglage est sauvegardé en .before-import.</div>
    <input type="file" id="qFile" accept=".ini,.txt">
    <input id="qImpPwd" type="password" placeholder="Mot de passe de la page d'état" autocomplete="current-password">
    <div class="row"><button class="red" id="qImp">Importer</button></div>
    <div id="qImpOut"></div>
  </div>
</section>

<section id="logs" hidden>
  <h2>Effacer des journaux</h2>
  <div class="c form">
    <div class="sub">Coche les journaux à effacer. Les bannissements en cours sont conservés.</div>
    <label class="lgk"><input type="checkbox" class="lgc" value="activity"><span>Journal d'activité (navigation, lectures, recherches…)</span><span class="sub" data-n="activity"></span></label>
    <label class="lgk"><input type="checkbox" class="lgc" value="security"><span>Journal de sécurité et tentatives suspectes (connexions, mots de passe faux, refus…)</span><span class="sub" data-n="security"></span></label>
    <label class="lgk"><input type="checkbox" class="lgc" value="quotas"><span>Événements des quotas</span><span class="sub" data-n="quotas"></span></label>
    <label class="lgk"><input type="checkbox" class="lgc" value="technical"><span>Journal technique (emby_proxy.log)</span><span class="sub" data-n="technical"></span></label>
    <div class="row"><button class="red" id="lSave">Effacer la sélection…</button></div>
    <div id="lConfirm" hidden class="confirm">
      <div>Pour confirmer, retape le mot de passe de cette page.</div>
      <input id="lPwd" type="password" placeholder="Mot de passe de la page d'état" autocomplete="current-password">
      <div class="row"><button class="red" id="lDo">Confirmer et effacer</button><button class="small" id="lCancel">Annuler</button></div>
    </div>
    <div id="lOut"></div>
  </div>
</section>

<section id="cache" hidden>
  <div class="sub" style="margin-bottom:10px;max-width:760px">Chaque appareil garde lui-même les vignettes qu'il a déjà affichées et ne les redemande pas. Le cache du proxy sert quand un autre appareil (ou un autre utilisateur) affiche les mêmes vignettes, ou quand Emby est en panne. Avec un seul appareil, « Vignettes servies du cache » reste donc à 0 : c'est normal.</div>
  <div class="g" id="g"></div>
  <button class="red" id="purge">Vider le cache</button>
</section>

<script>
// ---- langue : la page est ecrite en francais, T() traduit ce qui s'affiche
const LANG='@@LANG@@',I18N=@@I18N@@,LOC=LANG==='en'?'en-GB':'fr-FR';
const RX=I18N.rx.map(([p,r])=>[new RegExp(p),r]),has=k=>Object.prototype.hasOwnProperty.call(I18N.en,k);
function T(s){if(LANG!=='en'||s==null)return s;s=String(s);const k=s.trim();if(!k)return s;
  if(has(k))return s.replace(k,()=>I18N.en[k]);
  for(const [re,rep] of RX){const m=k.match(re);if(m)return s.replace(k,()=>rep.replace(/\{(\d)\}|\$(\d)/g,(x,a,b)=>a?T(m[+a]||''):(m[+b]||'')))}
  const parts=k.split(', ');if(parts.length>1&&parts.every(has))return s.replace(k,()=>parts.map(x=>I18N.en[x]).join(', '));
  return s}
function TF(k,...a){return (LANG==='en'&&has(k)?I18N.en[k]:k).replace(/\{(\d)\}/g,(x,i)=>a[+i]==null?'':String(a[+i]))}
function trDom(root){if(LANG!=='en')return;const w=document.createTreeWalker(root,NodeFilter.SHOW_TEXT),ns=[];
  while(w.nextNode())ns.push(w.currentNode);
  ns.forEach(n=>{const t=n.parentNode&&n.parentNode.tagName;if(t!=='SCRIPT'&&t!=='STYLE')n.nodeValue=T(n.nodeValue)});
  root.querySelectorAll('[placeholder]').forEach(e=>e.placeholder=T(e.placeholder))}
const $=id=>document.getElementById(id);
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=T(text);return e}
trDom(document.body);
$('langBtn').textContent=LANG==='en'?'Français':'English';
$('ver').textContent='v'+$('ver').dataset.v;
$('langBtn').onclick=()=>post('lang',{lang:LANG==='en'?'fr':'en'}).then(r=>{if(r.ok)location.reload();else alert('✖ '+T(r.error))});
const mo=b=>b>=1073741824?(b/1073741824).toFixed(2)+(LANG==='en'?' GB':' Go'):b>=1048576||!b?(b/1048576).toFixed(1)+(LANG==='en'?' MB':' Mo'):Math.max(1,Math.round(b/1024))+(LANG==='en'?' KB':' Ko');
const dur=s=>s<60?s+' s':s<3600?Math.floor(s/60)+' min':Math.floor(s/3600)+' h '+Math.floor(s%3600/60)+' min';
const ago=s=>s==null?'':TF('il y a {0}',dur(s));
const hm=t=>new Date(t*1000).toLocaleTimeString(LOC,{hour:'2-digit',minute:'2-digit',second:'2-digit'});
const day=t=>new Date(t*1000).toLocaleString(LOC,{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
const ok=m=>'✔ '+T(m),ko=m=>'✖ '+T(m);
document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.tabs button').forEach(x=>x.classList.toggle('on',x===b));
  ['act','sec','quota','cache','conf','logs'].forEach(t=>$(t).hidden=b.dataset.t!==t);
  if(b.dataset.t==='quota')loadQuota(true);
  if(b.dataset.t==='sec')loadDevices(false);
  if(b.dataset.t==='logs')loadLogs();
  if(b.dataset.t==='conf')loadConf();});

const openRq=new Set();
// ---- copier une fiche : selectionner a la souris deborde sur les colonnes voisines
function nodeText(n){if(n.nodeType===3)return n.nodeValue;if(n.nodeType!==1||n.tagName==='BUTTON')return '';
  let t='';n.childNodes.forEach(x=>t+=nodeText(x));
  if(n.tagName==='TIME')return t+' ';
  if(n.tagName==='BR')return '\n';
  return /^(DIV|DETAILS|SUMMARY|P|H\d|TR|LI)$/.test(n.tagName)?'\n'+t+'\n':/^(A|CODE|B|STRONG|I|EM)$/.test(n.tagName)?t:' '+t+' '}
function cleanText(t){return t.split('\n').map(x=>x.replace(/[ \t]+/g,' ').trim()).filter(Boolean).join('\n')+'\n'}
function copyText(t,b){const done=ok=>{if(!b)return;const o=b.textContent;b.textContent=T(ok?'Copié ✔':'Copie impossible');setTimeout(()=>b.textContent=o,1500)};
  const old=()=>{const a=document.createElement('textarea');a.value=t;a.setAttribute('readonly','');a.style.position='fixed';a.style.opacity='0';
    document.body.append(a);a.select();let ok=false;try{ok=document.execCommand('copy')}catch(e){}a.remove();done(ok)};
  if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(t).then(()=>done(true),old);else old()}
function copyBtn(label,get){const b=el('button','small copy',label);b.onclick=e=>{e.preventDefault();e.stopPropagation();copyText(get(),b)};return b}
function tableText(tb){const tab=tb.closest('table'),rows=[...tab.querySelectorAll('tr')].filter(r=>!r.hidden&&r.style.display!=='none');
  return rows.map(r=>[...r.children].map(c=>cleanText(nodeText(c)).trim().replace(/\n/g,' ')).join('\t')).join('\n')+'\n'}
['feed','sfeed','qEvents'].forEach(id=>{const tb=$(id);if(!tb)return;const w=tb.closest('.tw'),bar=el('div','copybar');
  bar.append(copyBtn('Copier le journal',()=>tableText(tb)));w.before(bar)});
function userCard(u){
  const c=el('div','c');c.append(copyBtn('Copier',()=>cleanText(nodeText(c))));
  const top=el('div');const dot=el('span','dot');dot.style.background=u.playing?'var(--ok)':u.active?'var(--info)':'#555';
  top.append(dot,el('span','name',u.user));
  const t=el('span','tag',u.local?'réseau local':'Internet');t.style.color=u.local?'var(--mut)':'var(--warn)';top.append(t);
  if(u.mfa){const m=el('span','tag',u.mfa.exempt?T('dispensé de double authentification'):u.mfa.qr?T('🔐 double authentification'):T('sans double authentification'));m.style.color=u.mfa.exempt?'var(--mut)':u.mfa.qr?'var(--ok)':'var(--warn)';top.append(m)}
  c.append(top);
  if(u.mfa&&!u.mfa.exempt)c.append(el('div','sub',u.mfa.dev?(u.mfa.emby?T('Appareil déjà enregistré dans Emby à l\'activation : pas de code demandé'):TF('Appareil validé jusqu\'au {0}',day(u.mfa.until).split(' ')[0]))
    :T('Appareil pas encore validé : code à 6 chiffres demandé à sa prochaine connexion')));
  c.append(el('div','sub',[u.client,u.device,u.version&&('v'+u.version)].filter(Boolean).join(' · ')||u.user_agent||T('application inconnue')));
  c.append(el('div','sub','IP '+u.ip+' · '+T('connecté depuis')+' '+day(u.first_seen)+' · '+T('dernière action')+' '+ago(u.idle_s)));
  c.append(el('div','sub',TF('{0} requêtes · {1} reçus',u.requests,mo(u.bytes_out))));
  if(u.playing){const p=u.playing,b=el('div','play');
    b.append(el('div',null,TF(p.paused?'⏸ En pause : {0}':'▶ Regarde : {0}',p.title)));
    b.append(el('div','sub',p.pos+(p.duration?' / '+p.duration:'')+(p.percent!=null?' ('+p.percent+' %)':'')+' · '+T(p.mode)+' · '+TF('depuis {0}',dur(p.since))));
    if(p.percent!=null){const bar=el('div','bar'),i=el('i');i.style.width=Math.min(100,p.percent)+'%';bar.append(i);b.append(bar)}
    c.append(b)}
  if(u.location){const l=el('div','loc');l.append(el('span','l',T('Où :')+' '),el('span',null,u.location),el('span','sub','  '+ago(u.location_s)));c.append(l)}
  if((u.recent||[]).length){const det=el('details','rq'),sm=el('summary',null,TF('Dernières requêtes ({0})',u.recent.length));det.append(sm);
    const box=el('div','tried');u.recent.forEach(r=>{const d=el('div');if(r.s>=400)d.style.color='var(--bad)';
      d.append(el('time',null,hm(r.t)));d.append(document.createTextNode(r.m+' '+r.p+' → '+(r.s==null?T('en cours depuis')+' '+Math.max(0,Math.round(Date.now()/1000-r.t))+' s':r.s==-1?T('abandonnée')+' ('+r.ms+' ms)':r.s+' ('+r.ms+' ms)')));box.append(d)});
    box.prepend(copyBtn('Copier ces requêtes',()=>cleanText((u.user||'')+' · '+(u.device||'')+'\n'+nodeText(box))));
    det.append(box);det.open=openRq.has(u.key);det.ontoggle=()=>det.open?openRq.add(u.key):openRq.delete(u.key);c.append(det)}
  if(u.events.length){const ev=el('div','ev');
    u.events.forEach(e=>{const r=el('div','e k-'+e.kind);r.append(el('time',null,hm(e.t)),el('span',null,e.text));ev.append(r)});c.append(ev)}
  return c}

const PERM=10*365*86400;
const banLeft=s=>s>PERM?T('définitif'):s>=86400?TF('{0} j',Math.ceil(s/86400)):s>=3600?TF('{0} h',Math.ceil(s/3600)):Math.ceil(s/60)+' min';
const ACAT={robot:'Robot (recherche de failles)',password:'Mot de passe Emby faux',
  admin_password:"Mot de passe de la page d'administration faux",bad_key:'Clé de session refusée par Emby (périmée ou inventée)',
  anon:'Accès sans connexion',admin:"Administration d'Emby refusée",banned:'Requête alors que bannie',
  rate:'Trop de requêtes',blocklist:'Adresse sur une liste de blocage',direct:'Connexion directe sans le relais HTTPS',refused:'Accès refusé'};
let lastDev=null,devDel=null;
function loadDevices(fresh){return fetch('devices.json'+(fresh?'?fresh=1':'')).then(r=>r.json()).then(d=>{lastDev=d;renderDevices();renderAtt()}).catch(()=>{})}
function devicesOf(uid,name){return ((lastDev&&lastDev.devices)||[]).filter(x=>(uid&&x.user_id===uid)||(!uid&&name&&x.user===name))}
function renderDevices(){
  const d=lastDev;if(!d)return;$('dErr').textContent=d.ok?'':ko(d.error);
  const sel=$('dUser'),cur=sel.value,names=[...new Set(d.devices.map(x=>x.user).filter(Boolean))].sort();
  sel.replaceChildren(el('option',null,'Tous les comptes'),...names.map(n=>{const o=el('option',null,n);o.value=n;return o}));
  sel.firstChild.value='';sel.value=names.includes(cur)?cur:'';
  const rows=d.devices.filter(x=>!sel.value||x.user===sel.value);
  $('devs').replaceChildren(...(rows.length?rows.map(x=>{const tr=el('tr'),b=el('button','small','Supprimer');
    b.onclick=()=>{devDel=x;$('dWhat').textContent=TF('Supprimer {0} ({1}) du compte {2} ?',x.name,x.app,x.user||'?');$('dConfirm').hidden=false;$('dPwd').value='';$('dPwd').focus()};
    const td=el('td');td.append(b);
    tr.append(el('td',null,x.user||'-'),el('td',null,x.name),el('td','sub',[x.app,x.version].filter(Boolean).join(' ')),el('td',null,x.last?day(x.last):'-'),td);return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty','Aucun appareil.');td.colSpan=5;tr.append(td);return tr})()]))}
$('blRefresh').onclick=()=>{$('blRefresh').disabled=true;post('blocklists/refresh',{}).then(()=>{$('blRefresh').disabled=false;tick()})};
$('dUser').onchange=renderDevices;$('dRefresh').onclick=()=>loadDevices(true);
$('dCancel').onclick=()=>{$('dConfirm').hidden=true;devDel=null};
$('dPwd').onkeydown=e=>{if(e.key==='Enter')$('dDo').click()};
$('dDo').onclick=()=>{if(!devDel)return;post('devices/delete',{id:devDel.id,label:devDel.name+' / '+devDel.app+' ('+(devDel.user||'?')+')',password:$('dPwd').value}).then(r=>{
  $('dConfirm').hidden=true;$('dErr').textContent=r.ok?T('✔ Appareil supprimé.'):ko(r.error);devDel=null;loadDevices(true);tick()})};
function showDevicesOf(name){document.querySelector('button[data-t=sec]').click();loadDevices(true).then(()=>{$('dUser').value=name;renderDevices();$('devH').scrollIntoView()})}

let lastAtt=null;const attOpen=new Set();
function attCard(a,full){
  const c=el('div','c att'),top=el('div');
  if(!full)c.append(copyBtn('Copier',()=>cleanText(nodeText(attCard(a,true)))));
  const dot=el('span','dot');dot.style.background=a.banned_s?'var(--bad)':a.ok_user?'var(--ok)':'var(--warn)';
  top.append(dot,el('span','name',a.ip));
  const t=el('span','tag',a.local?'réseau local':'Internet');t.style.color=a.local?'var(--mut)':'var(--warn)';top.append(t);
  c.append(top);
  if(a.ips.length>1)c.append(el('div','sub',TF('Autres adresses du même bloc : {0}',a.ips.filter(x=>x!==a.ip).join(', '))));
  c.append(el('div','sub',TF('{0} tentative(s) · première {1} · dernière {2}',a.total,day(a.first),day(a.last))));
  const cats=el('div');Object.entries(a.cats).sort((x,y)=>y[1]-x[1]).forEach(([k,n])=>cats.append(el('span','cat '+k,T(ACAT[k]||k)+' ×'+n)));c.append(cats);
  if(a.users.length)c.append(el('div','sub',TF('Comptes essayés : {0}',a.users.join(', '))));
  if(a.cats.bad_key&&a.keys_n)c.append(el('div','sub',a.keys_n===1?T('1 seule clé refusée, renvoyée plusieurs fois : une appli avec une ancienne session, à reconnecter avec le mot de passe.')
    :TF('{0} clés différentes refusées : quelqu\'un essaie d\'en deviner une (bannie dès 3).',a.keys_n)));
  (a.accounts||[]).forEach(u=>{const box=el('div','st');
    box.append(el('div',null,TF('Compte Emby visé : {0}',(u.name||T('nom inconnu'))+' ('+u.id.slice(0,8)+'…)')));
    const dv=devicesOf(u.id,u.name);
    if(lastDev&&lastDev.ok)box.append(el('div','sub',dv.length?TF('Ses appareils dans Emby : {0}',dv.slice(0,6).map(x=>x.name+' · '+x.app+' · '+(x.last?day(x.last):'?')).join(' | ')):T('Aucun appareil de ce compte dans Emby.')));
    if(u.name){const b=el('button','small','Voir ses appareils');b.onclick=()=>showDevicesOf(u.name);box.append(b)}
    c.append(box)});
  if(a.agents.length)c.append(el('div','sub',TF('Appareil / logiciel : {0}',a.agents.join(' | '))));
  if(a.listed)c.append(el('div','st ban',TF('⛔ Bloquée d\'office par la liste « {0} » : refusée dès sa première requête, sans limite de durée',T(a.listed))));
  if(a.banned_s){const st=el('div','st ban',(a.banned_s>PERM?T('⛔ Bannie définitivement'):TF('⛔ Bannie encore {0}',banLeft(a.banned_s)))+(a.ban?' — '+a.ban:''));
    const bt=el('button','small','Débannir');bt.style.marginLeft='8px';
    bt.onclick=()=>{if(confirm(TF('Débannir {0} ?',a.ip)))fetch('unban',{method:'POST',body:new URLSearchParams({ip:a.key.includes('/')?a.key:a.ip})}).then(tick)};
    st.append(bt);c.append(st)}
  else if(a.ban)c.append(el('div','st sub',TF('A été bannie : {0}',a.ban)));
  if(a.ok_user)c.append(el('div','st ok',TF('✔ S\'est ensuite connecté avec le compte {0}',a.ok_user)));
  if((a.seen||[]).length){const box=el('div','tried');
    box.append(el('div','sub',T('Ce qu\'elle a obtenu sans connexion (laissé passer par le proxy) :')));
    a.seen.slice(0,full?a.seen.length:10).forEach(x=>{const r=el('div');r.append(el('time',null,day(x.t)));r.append(document.createTextNode(x.what+(x.n>1?'  ×'+x.n:'')));box.append(r)});
    c.append(box)}
  if(a.tried.length){const box=el('div','tried'),open=full||attOpen.has(a.key),list=open?a.tried:a.tried.slice(0,8);
    box.append(el('div','sub',T('Ce qui a été tenté (le plus récent en premier) :')));
    list.forEach(x=>{const r=el('div');r.append(el('time',null,day(x.t)));r.append(document.createTextNode(T(x.what)+(x.n>1?'  ×'+x.n:'')));box.append(r)});
    if(a.tried.length>8){const b=el('button','small',open?T('Réduire'):TF('Tout voir ({0})',a.tried.length));
      b.onclick=()=>{open?attOpen.delete(a.key):attOpen.add(a.key);renderAtt()};box.append(b)}
    c.append(box)}
  return c}
// robots : recherche de failles, ou adresse d'une liste de blocage (jamais un compte connecte)
let hideBots=false;try{hideBots=localStorage.getItem('epxHideBots')==='1'}catch(e){}
function isBot(a){return !!(a.cats.robot||a.cats.blocklist||a.listed)&&!a.ok_user}
function renderAtt(d){
  if(d)lastAtt=d;if(!lastAtt)return;
  const k=$('aCat').value.split(',').filter(Boolean),nt=$('aNet').value,bn=$('aBan').value,q=$('aText').value.toLowerCase();
  const bots=all0=>all0.filter(isBot).length;
  $('aBots').textContent=hideBots?TF('Afficher les robots ({0})',bots(lastAtt.attempts)):T('Masquer les robots');
  const all=lastAtt.attempts,rows=all.filter(a=>!(hideBots&&isBot(a))).filter(a=>(!k.length||k.some(x=>a.cats[x]))&&(!nt||(nt==='local')===a.local)&&(!bn||a.banned_s>0||a.listed)&&
    (!q||[a.ip,a.ips.join(' '),a.users.join(' '),a.agents.join(' '),a.ban,a.ok_user,a.tried.map(x=>x.what).join(' ')].join(' ').toLowerCase().includes(q)));
  $('aSum').textContent=TF('{0} adresse(s) · {1} bannie(s) en ce moment · {2} tentative(s) au total',all.length,all.filter(a=>a.banned_s>0||a.listed).length,all.reduce((n,a)=>n+a.total,0));
  $('attempts').replaceChildren(...(rows.length?rows.slice(0,150).map(a=>attCard(a)):[el('div','empty','Aucune tentative suspecte.')]))}
$('aBots').onclick=()=>{hideBots=!hideBots;try{localStorage.setItem('epxHideBots',hideBots?'1':'0')}catch(e){}renderAtt()};
['aCat','aNet','aBan'].forEach(i=>$(i).onchange=()=>renderAtt());$('aText').oninput=()=>renderAtt();

let last=null;
function renderAct(d){
  last=d;const showIdle=$('showIdle').checked;
  const list=d.clients.filter(u=>showIdle||u.active||u.playing);
  const playing=d.clients.filter(u=>u.playing).length,active=d.clients.filter(u=>u.active).length;
  $('summary').textContent=TF('{0} connecté(s) · {1} en lecture · {2} vu(s) ces dernières heures',active,playing,d.clients.length);
  renderMfaSum(d.mfa);
  const box=$('users');box.replaceChildren(...(list.length?list.map(userCard):[el('div','empty',"Personne n'est connecté en ce moment.")]));
  const sel=$('fUser'),cur=sel.value,names=[...new Set(d.feed.map(f=>f.user))].sort();
  sel.replaceChildren(el('option',null,'Tous les utilisateurs'),...names.map(n=>{const o=el('option',null,n);o.value=n;return o}));
  sel.firstChild.value='';sel.value=names.includes(cur)?cur:'';
  renderFeed()}
function renderMfaSum(m){
  const box=$('mfaSum');if(!m){box.replaceChildren();return}
  if(!m.enabled){box.replaceChildren(el('div','sub',T('Double authentification des comptes Emby : désactivée (onglet Configuration).')));return}
  const ex=m.users.filter(u=>u.exempt),yes=m.users.filter(u=>u.qr&&!u.exempt),no=m.users.filter(u=>!u.qr&&!u.exempt);
  const a=el('div');a.append(el('b',null,T('Double authentification des comptes Emby :')+' '));
  const y=el('span',null,TF('✔ {0} compte(s) l\'utilisent',yes.length)+(yes.length?' ('+yes.map(u=>u.name).join(', ')+')':''));y.style.color='var(--ok)';
  const n=el('span',null,TF('✖ {0} pas encore',no.length)+(no.length?' ('+no.map(u=>u.name).join(', ')+')':''));n.style.color=no.length?'var(--warn)':'var(--mut)';
  a.append(y,document.createTextNode(' · '),n);
  if(ex.length){const e=el('span',null,TF('{0} dispensé(s)',ex.length)+' ('+ex.map(u=>u.name).join(', ')+')');e.style.color='var(--mut)';a.append(document.createTextNode(' · '),e)}
  box.replaceChildren(a,el('div','sub',m.local?T('Demandée aussi à la maison (réseau local).'):T('Pas demandée à la maison (réseau local) : un compte qui ne se connecte que de chez vous n\'a jamais à scanner le QR code.')))}
function renderFeed(){
  if(!last)return;const u=$('fUser').value,k=$('fKind').value.split(',').filter(Boolean),q=$('fText').value.toLowerCase();
  const rows=last.feed.filter(f=>(!u||f.user===u)&&(!k.length||k.includes(f.kind))&&(!q||f.text.toLowerCase().includes(q)));
  $('feed').replaceChildren(...(rows.length?rows.map(f=>{const tr=el('tr','k-'+f.kind);
    tr.append(el('td',null,day(f.t)),el('td',null,f.user),el('td','sub',f.device),el('td',null,f.text));return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty','Aucune action.');td.colSpan=4;tr.append(td);return tr})()]))}
['fUser','fKind'].forEach(i=>$(i).onchange=renderFeed);$('fText').oninput=renderFeed;$('showIdle').onchange=()=>last&&renderAct(last);

const F=[['Vignettes servies du cache','cache_hits'],['Demandées à Emby','cache_misses'],
['Taux de cache','hit_ratio',v=>v+' %'],['Économisé sur Emby','bytes_saved',mo],
['Vignettes en cache','cache_entries'],['Taille du cache','cache_bytes',mo],
['Périmées servies (Emby HS)','stale_served'],['Requêtes','requests'],
['Erreurs Emby','upstream_errors'],['WebSocket ouverts','websockets'],
['Utilisateurs actifs','active_users'],
['En service depuis','uptime_s',v=>Math.floor(v/3600)+' h '+Math.floor(v%3600/60)+' min']];
let autoConf=true;
function renderStats(d){
  if(autoConf){autoConf=false;if(d.emby_down)document.querySelector('button[data-t=conf]').click()}
  $('g').replaceChildren(...F.map(([l,k,f])=>{const c=el('div','c');c.append(el('div','l',l),el('div','v',f?f(d[k]):String(d[k])));return c}));
  $('warn').replaceChildren(...(d.warnings||[]).map(w=>el('div','w','⚠ '+T(w))));
  const a=$('embyAdm'),m=d.emby_admin_mode||(d.emby_admin_internet?'FULL':'NONE');a.hidden=false;a.dataset.mode=m;
  a.className='adm '+(m==='FULL'?'on':m==='VIEW'?'view':'off');
  a.textContent=T(ADM_LBL[m])}
const ADM_LBL={NONE:"Administration d'Emby depuis Internet : INTERDITE",VIEW:"Administration d'Emby depuis Internet : LECTURE SEULE",FULL:"Administration d'Emby depuis Internet : AUTORISÉE"};
const ADM_ASK={VIEW:"Administration d'Emby depuis Internet en LECTURE SEULE : le tableau de bord s'affiche, aucune modification possible. Continuer ?",
  FULL:"AUTORISER l'administration d'Emby depuis Internet (tableau de bord, réglages, utilisateurs, bibliothèques) ? Elle reste toujours possible depuis le réseau local.",
  NONE:"INTERDIRE l'administration d'Emby depuis Internet (tout le tableau de bord refusé) ? Elle reste possible depuis le réseau local."};
// interdite -> lecture seule -> autorisee -> interdite
$('embyAdm').onclick=()=>{const next={NONE:'VIEW',VIEW:'FULL',FULL:'NONE'}[$('embyAdm').dataset.mode||'NONE'];
  if(!confirm(T(ADM_ASK[next])))return;
  post('emby_admin',{mode:next}).then(r=>{if(!r.ok)alert(ko(r.error));tick()})};
$('purge').onclick=()=>{if(confirm(T('Vider le cache des vignettes ?')))fetch('purge',{method:'POST'}).then(tick)};

let lastSec=null;
function card(l,v,col){const c=el('div','c'),x=el('div','v',String(v));if(col)x.style.color=col;c.append(el('div','l',l),x);return c}
function renderSec(d){
  lastSec=d;const n=d.counts;
  $('secg').replaceChildren(card('Mots de passe faux (24 h)',n.login_fail,n.login_fail?'var(--bad)':''),
    card('Connexions réussies (24 h)',n.login_ok),card('Bannissements (24 h)',n.ban,n.ban?'var(--bad)':''),
    card('Accès refusés (24 h)',n.refused),card('Adresses bannies en ce moment',d.bans.length,d.bans.length?'var(--bad)':''));
  $('bans').replaceChildren(...(d.bans.length?d.bans.map(b=>{const tr=el('tr'),bt=el('button','small','Débannir');
    bt.onclick=()=>{if(confirm(TF('Débannir {0} ?',b.ip)))fetch('unban',{method:'POST',body:new URLSearchParams({ip:b.ip})}).then(tick)};
    const td=el('td');td.append(bt);tr.append(el('td',null,b.ip),el('td',null,banLeft(b.remaining_s)),td);return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty','Aucune adresse bannie.');td.colSpan=3;tr.append(td);return tr})()]));
  const bl=d.blocklists||[];
  {const n=bl.reduce((x,b)=>x+(b.count||0),0);
   $('blPre').textContent=n?TF('En plus des adresses ci-dessous, {0} réseaux des listes de blocage sont bloqués d\'office, avant toute tentative : chacune de leurs requêtes est refusée, sans limite de durée. Ils n\'apparaissent dans « Tentatives suspectes » que s\'ils essaient quelque chose.',n.toLocaleString(LOC)):''}
  $('bls').replaceChildren(...(bl.length?bl.map(b=>{const tr=el('tr');
    tr.append(el('td',null,T(b.label)),el('td',null,String(b.count)),el('td',null,b.updated?day(b.updated):'-'),
      el('td',b.error?'sub':'',b.error?ko(b.error):(b.count?T('✔ chargée'):T('en attente du téléchargement'))));return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty','Aucune liste choisie.');td.colSpan=4;tr.append(td);return tr})()]));
  const dq=d.downloads||{users:[]},go=b=>(b/1e9).toFixed(b<1e10?2:1)+' Go';
  $('dlSum').textContent=T({daily:'Période : la journée',weekly:'Période : la semaine',monthly:'Période : le mois'}[dq.period]||'')+' · '+
    (dq.max_count?TF('quota : {0} film(s)',dq.max_count):T('pas de quota en nombre'))+' · '+(dq.max_gb?TF('quota : {0} Go',dq.max_gb):T('pas de quota en Go'));
  $('dls').replaceChildren(...(dq.users.length?dq.users.map(u=>{const tr=el('tr');
    tr.append(el('td',null,u.user),el('td',null,u.count+(dq.max_count?' / '+dq.max_count:'')),el('td',null,go(u.bytes)+(dq.max_gb?' / '+dq.max_gb+' Go':'')),
      el('td',u.over?'':'sub',u.over?T('⛔ quota atteint'):T('dans le quota')));return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty','Aucun téléchargement sur la période.');td.colSpan=4;tr.append(td);return tr})()]));
  $('topfail').textContent=d.top_fail_ips.length?d.top_fail_ips.map(([ip,c])=>ip+' : '+c).join('   ·   '):T('aucune');
  renderSecFeed()}
function renderSecFeed(){
  if(!lastSec)return;const k=$('sKind').value.split(',').filter(Boolean),nt=$('sNet').value,q=$('sText').value.toLowerCase();
  const rows=lastSec.events.filter(e=>(!k.length||k.includes(e.type))&&(!nt||(nt==='local')===e.local)&&
    (!q||[e.user,e.ip,e.client,e.device,e.detail].join(' ').toLowerCase().includes(q)));
  $('sfeed').replaceChildren(...(rows.length?rows.slice(0,500).map(e=>{const tr=el('tr','t-'+e.type);
    const ip=el('td',null,e.ip);ip.append(el('span','tag',e.local?'local':'Internet'));
    tr.append(el('td',null,T(e.label)+(e.count>1?' ×'+e.count:'')),el('td',null,e.user||'-'),ip,
      el('td','sub',[e.client,e.device].filter(Boolean).join(' · ')||'-'),el('td','sub',e.type==='config'?TD(e.detail):e.detail||''));tr.prepend(el('td',null,day(e.t)));return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty','Aucun événement.');td.colSpan=6;tr.append(td);return tr})()]))}
// "Libelle : valeur ; ..." (reglages modifies) : libelles traduits, valeurs telles quelles
function TD(d){if(LANG!=='en'||!d)return d||'';const t=T(d);if(t!==d)return t;
  return d.split('; ').map(x=>{const i=x.indexOf(' : ');return i<0?T(x):T(x.slice(0,i))+': '+T(x.slice(i+3))}).join('; ')}
['sKind','sNet'].forEach(i=>$(i).onchange=renderSecFeed);$('sText').oninput=renderSecFeed;

// ---- Configuration : tous les reglages
// Jamais d'echec silencieux : toute erreur devient {ok:false, error:"..."}
function post(u,body){return fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
  .then(r=>{if(r.status===401){location.href='login';throw 0}
    return r.text().then(t=>{let j=null;try{j=JSON.parse(t)}catch(e){}
      if(j&&typeof j==='object')return j;
      return {ok:false,error:TF('Erreur {0} : {1}',r.status,T((t||r.statusText).slice(0,200)))}})},
    e=>{if(e===0)throw 0;return {ok:false,error:TF('Le proxy ne répond pas ({0}).',e)}})}
let G=null;
function probeBox(p){const d=el('div','res '+(p.ok&&p.key_ok!==false?'ok':'bad'));
  if(!p.ok){d.append(el('div',null,ko(p.error||'Échec')));return d}
  d.append(el('div',null,TF('✔ Emby joignable : « {0} », version {1}',p.server_name||'?',p.version||'?')+(p.latency_ms!=null?' ('+p.latency_ms+' ms)':'')));
  if(p.key_ok===true)d.append(el('div',null,'✔ Clé API acceptée'));
  if(p.key_ok===false)d.append(el('div',null,ko(p.key_error||'Clé API refusée')));
  return d}
function fieldEl(f,G){
  const k=f.sec+'.'+f.key,v=G.values[k],lock=G.locked.includes(k),w=el('div','fld');w.dataset.k=k;
  let inp;
  if(f.type==='bool'){const lb=el('label');inp=el('input');inp.type='checkbox';inp.checked=(v==='true');lb.append(inp,el('span',null,' '+f.label));w.append(lb)}
  else{w.append(el('label',null,f.label+(f.live?'':'  ')),);
    if(!f.live)w.lastChild.append(el('span','tag','au redémarrage'));
    if(f.type==='choice'){inp=el('select');f.choices.forEach((c,i)=>{const o=el('option',null,(f.choice_labels||[])[i]||c);o.value=c;inp.append(o)});inp.value=v}
    else{inp=el('input');inp.value=v;inp.spellcheck=false;inp.autocomplete='off';
      if(f.type==='secret'){inp.type='password';inp.placeholder=G.values[k+'.hint']?TF('enregistrée ({0}) : laisser vide pour la garder',G.values[k+'.hint']):T('aucune')}
      if(f.type==='int'||f.type==='float'){inp.inputMode='decimal'}
      if(f.type==='nets')inp.placeholder=T('ex. 192.168.1.0/24, 127.0.0.1/32');
      if(f.type==='url')inp.placeholder='http://192.168.1.234:8096';
      if(f.type==='urls')inp.placeholder='https://…/liste.txt'}
    w.append(inp)}
  inp.dataset.k=k;inp.dataset.orig=f.type==='bool'?String(v==='true'):(f.type==='secret'?'':v);
  inp.oninput=inp.onchange=dirty;
  if(lock){inp.disabled=true;w.append(el('div','sub lock','Fixé par une variable d\'environnement (docker-compose).'))}
  if(f.help)w.append(el('div','sub',f.help));
  if(f.type==='secret'&&G.secret_state&&G.secret_state[k]){const st=G.secret_state[k];
    w.append(el('div',st.startsWith('chiffr')?'sub':'sub lock',T('Dans le fichier :')+' '+(st==='vide'?T('non renseignée'):st.startsWith('chiffr')?'✔ '+T(st):'⚠ '+T(st))))}
  if(f.type==='secret'&&G.values[k+'.hint']){const lb=el('label','sub'),c=el('input');c.type='checkbox';c.dataset.clear=k;c.onchange=dirty;lb.append(c,el('span',null,' effacer la clé enregistrée'));w.append(lb)}
  w.append(el('div','err'));
  return w}
function inputs(){return [...document.querySelectorAll('#gForm [data-k]')].filter(i=>i.tagName!=='DIV')}
function val(i){return i.type==='checkbox'?String(i.checked):i.value}
function dirty(){const d=inputs().some(i=>val(i)!==i.dataset.orig)||[...document.querySelectorAll('#gForm [data-clear]')].some(c=>c.checked);$('gDirty').hidden=!d;return d}
function loadConf(){return fetch('settings.json').then(r=>{if(r.status===401){location.href='login';throw 0}return r.json()}).then(g=>{G=g;
  $('gFile').textContent=TF('Fichier de réglages : {0}  ·  ton adresse : {1}',g.config_file,g.your_ip);
  const top=[];
  if(g.restart_error)top.push(el('div','res bad',ko(g.restart_error)));
  (g.file_warnings||[]).forEach(w=>top.push(el('div','w','⚠ '+T(w))));
  if(g.restart_pending.length){const d=el('div','res bad');d.append(el('div',null,'Réglages enregistrés mais pas encore en service : un redémarrage du proxy est nécessaire.'));
    const b=el('button','red','Redémarrer le proxy maintenant');b.onclick=restart;d.append(b);top.push(d)}
  $('gTop').replaceChildren(...top);
  $('gForm').replaceChildren(...g.schema.map(grp=>{const box=el('div');box.append(el('h2',null,grp.title));const c=el('div','c form');
    grp.fields.forEach(f=>c.append(fieldEl(f,g)));
    if(grp.action){const out=el('div'),b=el('button','small',grp.action.label),r=el('div','row');
      b.onclick=()=>{out.replaceChildren(el('div','sub','En cours…'));post(grp.action.endpoint,{values:collect()}).then(x=>
        out.replaceChildren(el('div','res '+(x.ok?'ok':'bad'),x.ok?TF('✔ Mail envoyé à {0}. Vérifie la boîte de réception (et les indésirables).',x.to||'?'):ko(x.error))))};
      r.append(b);c.append(r,out)}
    box.append(c);return box}));
  dirty()}).catch(e=>{if(e!==0)$('gOut').replaceChildren(el('div','res bad','✖ '+TF('Lecture des réglages impossible : {0}',e)))})}
function collect(){const v={};inputs().forEach(i=>v[i.dataset.k]=val(i));return v}
$('gTest').onclick=()=>{const v=collect();$('gOut').replaceChildren(el('div','sub','Test en cours…'));
  post('config/test',{upstream:v['proxy.upstream'],api_key:v['emby.api_key']}).then(p=>{const b=el('div');b.append(probeBox(p));
    if(dirty())b.append(el('div','sub lock','Ce n\'est qu\'un test : rien n\'est encore enregistré.'));$('gOut').replaceChildren(b)}).catch(()=>{})};
$('gSave').onclick=()=>{$('gConfirm').hidden=false;$('gPwd').value='';$('gPwd').focus()};
$('gCancel').onclick=()=>{$('gConfirm').hidden=true};
$('gReset').onclick=()=>{loadConf();$('gOut').replaceChildren()};
$('gPwd').onkeydown=e=>{if(e.key==='Enter')$('gDo').click()};
$('gDo').onclick=()=>{const body={values:collect(),password:$('gPwd').value};
  document.querySelectorAll('#gForm [data-clear]').forEach(c=>{if(c.checked)body['clear_'+c.dataset.clear]=true});
  document.querySelectorAll('#gForm .err').forEach(e=>e.textContent='');
  post('settings',body).then(r=>{
    if(!r.ok){$('gOut').replaceChildren(el('div','res bad',ko(r.error)));
      Object.entries(r.errors||{}).forEach(([k,m])=>{const f=document.querySelector('#gForm div.fld[data-k="'+k+'"] .err');if(f)f.textContent=ko(m)});
      if(r.errors)$('gConfirm').hidden=true;return}
    $('gConfirm').hidden=true;const box=el('div');
    box.append(el('div','res '+(r.saved?'ok':'bad'),T(r.saved?'✔ Enregistré dans le fichier':'⚠ PAS enregistré dans le fichier')+(r.changed.length?(LANG==='en'?': ':' : ')+r.changed.map(TD).join(' ; '):'')));
    (r.notes||[]).forEach(n=>box.append(el('div','sub lock','⚠ '+T(n))));
    if(r.probe)box.append(probeBox(r.probe));
    $('gOut').replaceChildren(box);loadConf();tick()})};
function restart(){if(!confirm(T('Redémarrer le proxy ? Les lectures en cours seront coupées quelques secondes.')))return;
  post('restart',{}).then(r=>{if(!r.ok){$('gTop').prepend(el('div','res bad',ko(r.error)));return}
    const url=location.protocol+'//'+location.hostname+':'+r.status_port+'/__proxy/';
    $('gTop').replaceChildren(el('div','res ok','Redémarrage en cours…'));let n=0;
    const t=setInterval(()=>{n++;fetch(url.replace(/\/__proxy\/$/,'')+'/__proxy/settings.json',{credentials:'include'}).then(x=>{if(x.ok||x.status===401){clearInterval(t);location.href=url}}).catch(()=>{});
      if(n>40){clearInterval(t);$('gTop').replaceChildren(el('div','res bad',TF('Le proxy ne revient pas : regarde la console. Adresse attendue : {0}',url)))}},1000)})}
// ---- double authentification (QR code)
function mfaShow(on,scan){$('mOff').hidden=on||scan;$('mScan').hidden=!scan;$('mOn').hidden=!on||scan;
  const st=el('div','res '+(on?'ok':'bad'),on?'✔ Double authentification activée':'Double authentification désactivée');$('mState').replaceChildren(st)}
function mfaLoad(){fetch('mfa.json').then(r=>r.json()).then(d=>mfaShow(d.enabled,false)).catch(()=>{})}
function mfaMsg(r,okText){$('mOut').replaceChildren(el('div','res '+(r.ok?'ok':'bad'),r.ok?okText:ko(r.error)))}
$('mSetup').onclick=()=>{post('mfa/setup',{password:$('mPwd').value}).then(r=>{
  if(!r.ok){mfaMsg(r,'');return}
  $('mOut').replaceChildren();$('mPwd').value='';$('mKey').textContent=r.secret.replace(/(.{4})/g,'$1 ').trim();
  if(r.svg){const d=new DOMParser().parseFromString(r.svg,'image/svg+xml');$('mQr').replaceChildren(document.importNode(d.documentElement,true));$('mQr').hidden=false}
  else{$('mQr').replaceChildren();$('mQr').hidden=true}
  mfaShow(false,true);$('mCode').value='';$('mCode').focus()})};
$('mCancel').onclick=()=>{$('mOut').replaceChildren();mfaShow(false,false)};
$('mEnable').onclick=()=>{post('mfa/enable',{code:$('mCode').value}).then(r=>{
  mfaMsg(r,'✔ Double authentification activée. Les autres connexions à cette page ont été fermées.');if(r.ok){$('mQr').replaceChildren();$('mKey').textContent='';mfaShow(true,false)}})};
$('mDisable').onclick=()=>{post('mfa/disable',{password:$('mPwd2').value,code:$('mCode2').value}).then(r=>{
  mfaMsg(r,'✔ Double authentification désactivée.');if(r.ok){$('mPwd2').value='';$('mCode2').value='';mfaShow(false,false)}})};
mfaLoad();
$('pDo').onclick=()=>{post('password',{old:$('pOld').value,new:$('pNew').value,new2:$('pNew2').value}).then(r=>{
  $('pOut').replaceChildren(el('div','res '+(r.ok?'ok':'bad'),r.ok?'✔ Mot de passe changé. Les autres connexions à cette page ont été fermées.':ko(r.error)));
  if(r.ok)['pOld','pNew','pNew2'].forEach(i=>$(i).value='')})};

// ---- Quotas de lecture
let Q=null;
const hms=s=>{s=Math.max(0,Math.round(s||0));const h=Math.floor(s/3600),m=Math.round(s%3600/60);return h?h+' h '+String(m).padStart(2,'0'):m+' min'};
function qPost(body){return post('quotas/action',body).then(r=>{
  if(r.ok&&r.exempt_users!=null){const i=document.querySelector('#qForm [data-k="quota.exempt_users"]');
    if(i){i.value=r.exempt_users;i.dataset.orig=r.exempt_users}if(Q&&Q.values)Q.values['quota.exempt_users']=r.exempt_users;qDirty()}$('qOut').replaceChildren(el('div','res '+(r.ok?'ok':'bad'),(r.ok?'✔ ':'✖ ')+T(r.message||r.error)));loadQuota(false)})}
function qFieldEl(f,vals){
  const k=f.sec+'.'+f.key,v=vals[k]==null?'':vals[k],w=el('div','fld');w.dataset.k=k;let inp;
  if(f.type==='bool'){const lb=el('label');inp=el('input');inp.type='checkbox';inp.checked=(v==='true');lb.append(inp,el('span',null,' '+f.label));w.append(lb)}
  else{w.append(el('label',null,f.label));
    if(f.type==='choice'){inp=el('select');f.choices.forEach((c,i)=>{const o=el('option',null,(f.choice_labels||[])[i]||c);o.value=c;inp.append(o)});inp.value=v}
    else if(f.type==='textarea'){inp=el('textarea');inp.value=v}
    else{inp=el('input');inp.value=v;inp.spellcheck=false;inp.autocomplete='off'}
    w.append(inp)}
  inp.dataset.k=k;inp.dataset.orig=f.type==='bool'?String(v==='true'):v;inp.oninput=inp.onchange=qDirty;
  if(f.help)w.append(el('div','sub',f.help));w.append(el('div','err'));return w}
function qInputs(){return [...document.querySelectorAll('#qForm [data-k]')].filter(i=>i.tagName!=='DIV')}
function qUqRows(){return [...document.querySelectorAll('#qUq tr')].map(tr=>({name:tr.querySelector('.n').value,quota:tr.querySelector('.q').value}))}
function qDirty(){const d=qInputs().some(i=>val(i)!==i.dataset.orig)||JSON.stringify(qUqRows())!==JSON.stringify(Q?Q.user_quotas:[]);$('qDirty').hidden=!d;return d}
function qUqRow(u){const tr=el('tr'),n=el('input','n'),q=el('input','q'),x=el('button','small','Retirer'),e=el('div','err');
  n.value=u.name;q.value=u.quota;q.placeholder='60/300/1200';n.oninput=q.oninput=qDirty;x.onclick=()=>{tr.remove();qDirty()};
  const t1=el('td'),t2=el('td'),t3=el('td');t1.append(n);t2.append(q,e);t3.append(x);tr.append(t1,t2,t3);return tr}
$('qUqAdd').onclick=()=>{$('qUq').append(qUqRow({name:'',quota:''}));qDirty()};
function loadQuota(full){return fetch('quotas.json').then(r=>{if(r.status===401){location.href='login';throw 0}return r.json()}).then(d=>{
  if(full||!Q){Q=d;
    $('qForm').replaceChildren(...d.schema.map(grp=>{const box=el('div');box.append(el('h2',null,grp.title));const c=el('div','c form');
      grp.fields.forEach(f=>c.append(qFieldEl(f,d.values)));box.append(c);return box}));
    const ql=document.querySelector('#qForm select[data-k="daemon.language"]');
    if(ql&&d.default_texts)ql.addEventListener('change',()=>{const dt=d.default_texts,lg=d.legacy_texts||{};
      Object.keys(dt[ql.value]||{}).forEach(n=>{const i=document.querySelector('#qForm [data-k="enforcement.'+n+'"]:not(div)');if(!i)return;
        const v=i.value.trim();if(Object.values(dt).some(L=>(L[n]||'').trim()===v)||(lg[n]||[]).some(x=>x.trim()===v)){i.value=dt[ql.value][n]}});qDirty()});
    $('qUq').replaceChildren(...d.user_quotas.map(qUqRow));qDirty()}
  const st=[];
  if(!d.enabled)st.push(el('div','w','Les quotas sont désactivés : active-les dans l\'onglet Configuration, section « Quotas de lecture ». Tu peux déjà préparer les réglages ci-dessous.'));
  else if(d.running)st.push(el('div','res ok',T('✔ Surveillance des quotas en marche')+(d.dry_run?T(' — MODE À BLANC : rien n\'est envoyé ni coupé'):'')));
  if(d.error)st.push(el('div','res bad',ko(d.error)));
  if(!d.api_key_set)st.push(el('div','w','La clé API Emby est nécessaire aux quotas : renseigne-la dans l\'onglet Configuration.'));
  $('qStatus').replaceChildren(...st);
  const sc=d.scopes||[];
  $('qHead').replaceChildren(el('th',null,'Utilisateur'),...sc.map(s=>el('th',null,T(s.label)+(s.end?' '+TF('(jusqu\'au {0})',s.end):''))),el('th',null,'État'),el('th',null,'Actions'));
  $('qUsers').replaceChildren(...(d.users.length?d.users.map(u=>{const tr=el('tr');tr.append(el('td',null,u.name));
    sc.forEach(s=>{const v=u.scopes[s.id],td=el('td');
      if(u.exempt)td.append(el('span','sub','exempté'));
      else if(!v||!v.limited)td.append(el('span','sub',v?TF('{0} (illimité)',hms(v.used)):'-'));
      else{td.append(el('div',null,hms(v.used)+' / '+hms(v.allowed)),el('div','sub',TF('reste {0}',hms(v.remaining))+(v.bonus?' · bonus '+hms(v.bonus):'')));
        const b=el('div','qbar'),i=el('i');i.style.width=v.percent+'%';i.style.background=v.percent>=100?'var(--bad)':v.percent>=80?'var(--warn)':'var(--ok)';b.append(i);td.append(b)}
      tr.append(td)});
    tr.append(el('td',null,(u.exempt?TF('exempté : {0}',T(u.exempt)):T(u.state))+(u.disabled_until?T(' · compte désactivé'):'')));
    const a=el('td','qact');
    [15,30,60].forEach(m=>{const b=el('button','small','+'+m+' min');b.onclick=()=>qPost({action:'grant',user_id:u.id,user:u.name,minutes:m});a.append(b)});
    const r=el('button','small','Remise à zéro');r.onclick=()=>{if(confirm(TF('Remettre à zéro les compteurs de {0} ?',u.name)))qPost({action:'reset',user_id:u.id,user:u.name})};
    const g=el('button','small','Message maintenant');g.onclick=()=>qPost({action:'greet',user:u.name,user_id:u.id});
    const xb=el('button','small',u.exempt_list?T('Ne plus exempter'):T('Exempter'));
    xb.onclick=()=>{if(confirm(u.exempt_list?TF('{0} sera de nouveau limité par les quotas. Continuer ?',u.name):TF('Exempter {0} des quotas ? Son temps ne sera plus compté ni limité.',u.name)))qPost({action:u.exempt_list?'unexempt':'exempt',user:u.name,user_id:u.id})};
    if(!u.exempt||u.exempt_list)a.append(xb);
    a.append(r,g);tr.append(a);return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty',d.running?'Aucun utilisateur compté pour l\'instant.':'Surveillance arrêtée.');td.colSpan=sc.length+3;tr.append(td);return tr})()]));
  $('qSessions').replaceChildren(...(d.sessions.length?d.sessions.map(x=>{const tr=el('tr');
    tr.append(el('td',null,x.user),el('td','sub',[x.client,x.device].filter(Boolean).join(' · ')),el('td',null,T(x.state)+(x.detail?' ('+T(x.detail)+')':'')),el('td',null,x.item||'-'),el('td',null,x.can_message===false?'non':x.can_message?'oui':'?'));return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty','Aucune session ouverte.');td.colSpan=5;tr.append(td);return tr})()]));
  $('qEvents').replaceChildren(...d.events.slice(0,50).map(e=>{const tr=el('tr');tr.append(el('td',null,day(e.t)),el('td',null,e.user),el('td',null,QK[e.kind]||e.kind),el('td','sub',e.detail));return tr}));
}).catch(e=>{if(e!==0)$('qStatus').replaceChildren(el('div','res bad','✖ '+TF('Lecture des quotas impossible : {0}',e)))})}
const QK={login:'Connexion',start:'Début de lecture',tooshort:'Titre trop long',warn:'Avertissement',stop:'Coupure',stopped:'Coupure',disable:'Compte désactivé',enable:'Compte réactivé',grant:'Bonus',reset:'Remise à zéro',message:'Message'};
function qCollect(){const v={};qInputs().forEach(i=>v[i.dataset.k]=val(i));return v}
$('qPrev').onclick=()=>post('quotas/preview',{values:qCollect()}).then(r=>{
  if(!r.ok){$('qOut').replaceChildren(el('div','res bad',ko(r.error)));return}
  $('qOut').replaceChildren(...r.messages.map(m=>{const d=el('div','res');d.append(el('div','sub',m.label),el('b',null,m.header));
    m.text.split('\n').forEach(l=>d.append(el('div',null,l)));return d}))});
$('qSave').onclick=()=>{$('qConfirm').hidden=false;$('qPwd').value='';$('qPwd').focus()};
$('qCancel').onclick=()=>{$('qConfirm').hidden=true};
$('qReset').onclick=()=>{loadQuota(true);$('qOut').replaceChildren()};
$('qPwd').onkeydown=e=>{if(e.key==='Enter')$('qDo').click()};
$('qDo').onclick=()=>{document.querySelectorAll('#quota .err').forEach(e=>e.textContent='');
  post('quotas/settings',{values:qCollect(),users:qUqRows(),password:$('qPwd').value}).then(r=>{
    if(!r.ok){$('qOut').replaceChildren(el('div','res bad',ko(r.error)));
      Object.entries(r.errors||{}).forEach(([k,m])=>{let f;
        if(k.startsWith('users.'))f=document.querySelectorAll('#qUq tr')[+k.slice(6)].querySelector('.err');
        else f=document.querySelector('#qForm div.fld[data-k="'+k+'"] .err');if(f)f.textContent=ko(m)});
      if(r.errors)$('qConfirm').hidden=true;return}
    $('qConfirm').hidden=true;$('qOut').replaceChildren(el('div','res ok','✔ Réglages des quotas enregistrés et appliqués.'));loadQuota(true)})};
$('qImp').onclick=()=>{const f=$('qFile').files[0];if(!f){$('qImpOut').replaceChildren(el('div','res bad','✖ Choisis d\'abord ton fichier emby_quota.ini'));return}
  const rd=new FileReader();rd.onload=()=>post('quotas/import',{text:rd.result,password:$('qImpPwd').value}).then(r=>{
    $('qImpOut').replaceChildren(el('div','res '+(r.ok?'ok':'bad'),r.ok?TF('✔ Importé : {0} quota(s) individuel(s), {1} compte(s) exempté(s).',r.users,r.exempt):ko(r.error)));if(r.ok){$('qImpPwd').value='';loadQuota(true)}});rd.readAsText(f)};
setInterval(()=>{if(!$('quota').hidden&&!qDirty())loadQuota(false)},5000);

// ---- Journaux : effacement au choix
function loadLogs(){fetch('logs.json').then(r=>{if(r.status===401){location.href='login';throw 0}return r.json()}).then(d=>{
  document.querySelectorAll('[data-n]').forEach(s=>{const x=d[s.dataset.n];if(!x)return;
    s.textContent='('+[x.lines!=null?TF('{0} ligne(s)',x.lines):'',x.bytes?mo(x.bytes):''].filter(Boolean).join(' · ')+')'})}).catch(()=>{})}
$('lSave').onclick=()=>{if(!document.querySelectorAll('.lgc:checked').length){$('lOut').replaceChildren(el('div','res bad',ko('Aucune case cochée.')));return}
  $('lConfirm').hidden=false;$('lPwd').value='';$('lPwd').focus()};
$('lCancel').onclick=()=>{$('lConfirm').hidden=true};
$('lPwd').onkeydown=e=>{if(e.key==='Enter')$('lDo').click()};
$('lDo').onclick=()=>{const logs=[...document.querySelectorAll('.lgc:checked')].map(c=>c.value);
  post('logs/clear',{logs,password:$('lPwd').value}).then(r=>{$('lConfirm').hidden=true;
    const box=el('div');if(r.done&&r.done.length)box.append(el('div','res ok',TF('✔ Effacé : {0}',r.done.map(T).join(', '))));
    if(!r.ok)box.append(el('div','res bad',ko(r.error)));$('lOut').replaceChildren(box);
    if(r.ok)document.querySelectorAll('.lgc').forEach(c=>c.checked=false);loadLogs();tick()})};

let tickN=0;
// ---- validation des nouveaux appareils (onglet Securite)
function dtAct(body,ask){if(ask&&!confirm(ask))return;post('devtrust/action',body).then(r=>{
  $('dtOut').replaceChildren(el('div','res '+(r.ok?'ok':'bad'),r.ok?(r.info||'✔ Fait.'):ko(r.error)));loadDt()})}
function dtDev(x){return (x.name||'?')+(x.app?' · '+x.app:'')}
function renderDt(d){
  $('dtSum').textContent=!d.enabled?T('Désactivée. Pour l\'activer : onglet Configuration, partie « Double authentification des comptes Emby ».')
    :!d.imported?T('Activée, mais pas encore appliquée : les appareils déjà enregistrés dans Emby doivent d\'abord être repris (clé API Emby nécessaire).')
    :TF('Activée : QR code à la première connexion, puis code à 6 chiffres depuis un appareil inconnu ; un appareil validé n\'est plus interrogé pendant {0} jours.',d.days);
  $('dts').replaceChildren(...(d.users.length?d.users.map(u=>{const tr=el('tr'),q=el('td'),a=el('td'),w=el('td');
    if(u.exempt){const x=el('div');x.style.color='var(--mut)';x.textContent=T('dispensé : mot de passe seul');q.append(x)}
    else q.append(el('div',u.qr?'':'sub',u.qr?T('✔ créé'):T('pas encore (à sa prochaine connexion)')));
    if(u.qr&&!u.exempt){const b=el('button','small','Réinitialiser');b.onclick=()=>dtAct({action:'reset',uid:u.id},TF('Réinitialiser le QR code de {0} ? Il devra en scanner un nouveau.',u.name));q.append(b)}
    {const b=el('button','small',u.exempt?T('Exiger'):T('Exempter'));b.style.marginLeft='4px';
     b.onclick=()=>dtAct({action:u.exempt?'require':'exempt',uid:u.id},u.exempt?TF('Exiger de nouveau la double authentification pour {0} ?',u.name):TF('Dispenser {0} de double authentification ? Il se connectera partout avec son seul mot de passe.',u.name));q.append(b)}
    u.devices.forEach(x=>{const r=el('div');if(x.expired)r.style.color='var(--mut)';r.append(document.createTextNode(dtDev(x)+' · '+(x.expired?T('délai dépassé'):TF('jusqu\'au {0}',day(x.until).split(' ')[0]))+' '));
      const b=el('button','small','Retirer');b.onclick=()=>dtAct({action:'revoke',uid:u.id,dev:x.dev},TF('Retirer {0} ? Il devra être validé de nouveau.',dtDev(x)));r.append(b);a.append(r)});
    if(!u.devices.length)a.append(el('span','sub','-'));
    u.pending.forEach(x=>{const r=el('div');r.style.color='var(--warn)';r.append(document.createTextNode(dtDev(x)+' · '+x.ip+' · '+hm(x.t)+' '));
      const b=el('button','small','Autoriser');b.onclick=()=>dtAct({action:'approve',uid:u.id,dev:x.dev},TF('Autoriser {0} pour {1} ?',dtDev(x),u.name));r.append(b);w.append(r)});
    if(!u.pending.length)w.append(el('span','sub','-'));
    tr.append(el('td',null,u.name),q,a,w);return tr})
    :[(()=>{const tr=el('tr'),td=el('td','empty','Aucun compte connu pour l\'instant.');td.colSpan=4;tr.append(td);return tr})()]));
  $('dtShared').textContent=d.shared.length?TF('{0} appareil(s) déjà enregistrés dans Emby à l\'activation, validés pour tous les comptes.',d.shared.length):''}
function loadDt(){fetch('devtrust.json').then(r=>r.json()).then(renderDt).catch(()=>{})}
$('dtImport').onclick=()=>dtAct({action:'import'});
function tick(){
  const j=u=>fetch(u).then(r=>{if(r.status===401){location.href='login';throw 0}return r.json()});
  j('activity.json').then(renderAct).catch(()=>{});
  j('security.json').then(renderSec).catch(()=>{});
  j('attempts.json').then(renderAtt).catch(()=>{});
  if(!(tickN++%10))loadDevices(false);
  if(!(tickN%5))loadDt();
  j('stats.json').then(renderStats).catch(()=>{})}
tick();setInterval(tick,3000);
</script></body></html>
"""


# =====================================================================
#  LANCEMENT
# =====================================================================
def setup_logging(cfg, to_console=True):
    # service Windows : le journal va dans son fichier, pas en double dans les
    # journaux du service (que le bouton "effacer" ne peut pas vider)
    if os.environ.get("EMBY_PROXY_SERVICE") and cfg.log_file:
        to_console = False
    log.setLevel(getattr(logging, cfg.log_level, logging.INFO))
    log.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s",
                            "%Y-%m-%d %H:%M:%S")
    if to_console and sys.stderr:
        h = logging.StreamHandler()
        h.setFormatter(fmt)
        log.addHandler(h)
    if cfg.log_file:
        try:
            fh = logging.FileHandler(cfg.log_file, encoding="utf-8")
            fh.setFormatter(fmt)
            log.addHandler(fh)
        except OSError:
            pass
    # le moteur de quotas ecrit dans le meme journal
    qlog = logging.getLogger("emby_quota")
    qlog.handlers = list(log.handlers)
    qlog.setLevel(log.level)
    qlog.propagate = False


def ssl_context(cfg):
    if not (cfg.tls_cert and cfg.tls_key):
        return None
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cfg.tls_cert), str(cfg.tls_key))
    return ctx


async def serve(proxy, stop_event=None):
    """Demarre le serveur et attend stop_event (ou indefiniment)."""
    ctx = ssl_context(proxy.cfg)
    runner = web.AppRunner(proxy.build_app(), access_log=None)
    await runner.setup()
    runners = [runner]
    site = web.TCPSite(runner, proxy.cfg.listen_host, proxy.cfg.listen_port,
                       ssl_context=ctx)
    await site.start()
    if proxy.cfg.status_port:
        admin = web.AppRunner(proxy.build_admin_app(), access_log=None)
        await admin.setup()
        runners.append(admin)
        try:
            await web.TCPSite(admin, proxy.cfg.status_host, proxy.cfg.status_port,
                              ssl_context=ctx).start()
        except OSError:
            for r in runners:
                await r.cleanup()
            raise
        log.info("page d'etat : %s://%s:%d/__proxy/", "https" if ctx else "http",
                 proxy.cfg.status_host, proxy.cfg.status_port)
    else:
        proxy.warnings["same_port"] = (
            "La page d'etat partage le port des utilisateurs (status.port = 0) : "
            "mets-la sur un port a part (8098 par defaut).")
    lan = lan_address()
    print("\n  PAGE D'ADMINISTRATION : %s://%s:%d/\n" % (
        "https" if ctx else "http", lan, proxy.cfg.status_port or proxy.cfg.listen_port),
        flush=True) if sys.stdout else None
    try:
        while not proxy.restart_event.is_set() and \
                not (stop_event is not None and stop_event.is_set()):
            await asyncio.sleep(0.3)
    finally:
        for r in reversed(runners):
            await r.cleanup()


def run_with_restarts(cfg, stop_event=None, holder=None):
    """Fait tourner le proxy ; le bouton Redemarrer de la page relance avec les
    reglages du fichier. Si les nouveaux reglages empechent de demarrer (port
    pris...), on repart avec les anciens et on le signale sur la page."""
    proxy = EmbyProxy(cfg)
    while True:
        if holder is not None:
            holder["proxy"] = proxy
        asyncio.run(serve(proxy, stop_event))
        if not proxy.restart_event.is_set():
            return
        old = proxy
        try:
            new_cfg = Settings(cfg.path)
            new_cfg.status_password = new_cfg.status_password or old.cfg.status_password
            proxy = EmbyProxy(new_cfg, previous=old)
            setup_logging(new_cfg, to_console=bool(sys.stderr) and holder is None)
            # essai de demarrage ; en cas d'echec on revient aux anciens reglages
            try:
                asyncio.run(_try_bind(new_cfg))
            except OSError as exc:
                log.error("redemarrage impossible avec les nouveaux reglages : %s", exc)
                proxy = EmbyProxy(old.cfg, previous=old)
                proxy.restart_error = ("Redemarrage impossible avec les nouveaux "
                                       "reglages (%s) : anciens reglages remis en "
                                       "service." % exc)
                proxy.warnings["restart"] = proxy.restart_error
        except Exception as exc:
            log.exception("redemarrage")
            proxy = EmbyProxy(old.cfg, previous=old)
            proxy.restart_error = "Redemarrage impossible : %s" % exc
            proxy.warnings["restart"] = proxy.restart_error
        log.info("proxy redemarre")


async def _try_bind(cfg):
    """Verifie que les ports et le certificat sont utilisables."""
    ssl_context(cfg)
    for host, port in ((cfg.listen_host, cfg.listen_port),
                       (cfg.status_host, cfg.status_port)):
        if port and not port_free(host, port):
            raise OSError("port %d deja utilise" % port)


def run_gui(cfg):
    """Petite fenetre de suivi (tkinter) ; le proxy tourne dans un thread."""
    import tkinter as tk
    from tkinter import messagebox

    holder = {"proxy": None}
    stop = threading.Event()
    _t = lambda x: tr(x, cfg.language)          # noqa: E731
    errors = []

    def worker():
        try:
            run_with_restarts(cfg, stop, holder)
        except OSError as exc:            # port deja pris, certificat absent...
            if exc.errno in (98, 10048):
                errors.append("port %d deja utilise par un autre programme"
                              % cfg.listen_port)
            else:
                errors.append(str(exc))
            log.exception("arret du proxy")
        except Exception as exc:
            errors.append(str(exc))
            log.exception("arret du proxy")

    threading.Thread(target=worker, daemon=True).start()
    for _ in range(50):                  # le proxy est cree dans le thread
        if holder["proxy"] is not None:
            break
        time.sleep(0.05)

    class _P:                            # toujours le proxy en service
        def __getattr__(self, name):
            return getattr(holder["proxy"], name)
    proxy = _P()

    scheme = "https" if cfg.tls_cert else "http"
    def status_url():
        c = holder["proxy"].cfg if holder["proxy"] else cfg
        return "%s://127.0.0.1:%d/__proxy/" % (scheme, c.status_port or c.listen_port)
    root = tk.Tk()
    root.title("Emby Proxy " + __version__)
    root.configure(bg="#16181f")
    root.resizable(False, False)
    fg, mut, bg = "#e4e6ec", "#9aa0aa", "#16181f"
    tk.Label(root, text="Emby Proxy", fg=fg, bg=bg,
             font=("Segoe UI", 14, "bold")).grid(row=0, column=0, columnspan=2,
                                                 sticky="w", padx=14, pady=(12, 2))
    head = tk.Label(root, text="", fg=mut, bg=bg)
    head.grid(row=1, column=0, columnspan=2, sticky="w", padx=14)
    rows = [(_t("Etat"), "state"), (_t("Utilisateurs actifs"), "users"),
            (_t("Mots de passe faux (24 h)"), "fails"), (_t("Adresses bannies"), "bans"),
            (_t("Vignettes servies du cache"), "hits"),
            (_t("Demandees a Emby"), "misses"), (_t("Taux de cache"), "ratio"),
            (_t("Economise sur Emby"), "saved"), (_t("Cache sur disque"), "cache"),
            (_t("Requetes bloquees"), "blocked")]
    vals = {}
    for i, (lbl, k) in enumerate(rows):
        tk.Label(root, text=lbl, fg=mut, bg=bg).grid(row=2 + i, column=0,
                                                     sticky="w", padx=14)
        vals[k] = tk.Label(root, text="-", fg=fg, bg=bg, font=("Segoe UI", 10, "bold"),
                           wraplength=330, justify="left")
        vals[k].grid(row=2 + i, column=1, sticky="w", padx=(10, 14))
    warn = tk.Label(root, text="", fg="#ffb347", bg=bg, wraplength=470, justify="left")
    warn.grid(row=19, column=0, columnspan=2, sticky="w", padx=14, pady=(8, 0))
    bar = tk.Frame(root, bg=bg)
    bar.grid(row=20, column=0, columnspan=2, pady=12, padx=14, sticky="w")

    def copy_pwd():
        root.clipboard_clear()
        root.clipboard_append(holder["proxy"].cfg.status_password)
        messagebox.showinfo("Emby Proxy", "Mot de passe de la page d'etat copie.\n"
                            "Colle-le dans la page qui s'ouvre.")

    def purge():
        if messagebox.askyesno("Emby Proxy", "Vider le cache des vignettes ?"):
            threading.Thread(target=proxy.cache.clear, daemon=True).start()

    def quit_():
        stop.set()
        root.after(600, root.destroy)

    tk.Button(bar, text=_t("Activite / page d'etat"),
              command=lambda: webbrowser.open(status_url())).pack(side="left")
    tk.Button(bar, text=_t("Copier le mot de passe"), command=copy_pwd).pack(side="left",
                                                                         padx=(8, 0))
    tk.Button(bar, text=_t("Vider le cache"), command=purge).pack(side="left", padx=8)
    tk.Button(bar, text=_t("Arreter"), command=quit_).pack(side="left")
    root.protocol("WM_DELETE_WINDOW", quit_)

    def refresh():
        try:
            _refresh()
        except Exception:                 # jamais d'arret du rafraichissement
            log.exception("fenetre de suivi")
        root.after(1500, refresh)

    def _refresh():
        d = proxy.snapshot()
        if errors:
            vals["state"].config(text=_t("ARRETE : %s" % errors[0]), fg="#e05555")
        else:
            vals["state"].config(text=_t("en service"), fg="#2ecc71")
        c = holder["proxy"].cfg
        head.config(text="%s://%s:%d  ->  %s" % (scheme, c.listen_host,
                                                  c.listen_port, c.upstream))
        vals["users"].config(text=str(d["active_users"]))
        fails = sum(1 for e in list(proxy.seclog.events)
                    if e["type"] == "login_fail" and time.time() - e["t"] < 86400)
        vals["fails"].config(text=str(fails), fg="#e05555" if fails else fg)
        warn.config(text="\n".join(_t("Attention : " + w) for w in d["warnings"]))
        vals["hits"].config(text=str(d["cache_hits"]))
        vals["misses"].config(text=str(d["cache_misses"]))
        vals["ratio"].config(text="%s %%" % d["hit_ratio"])
        vals["saved"].config(text="%.1f Mo" % (d["bytes_saved"] / 1048576))
        vals["cache"].config(text="%d vignettes, %.1f / %.0f Mo" % (
            d["cache_entries"], d["cache_bytes"] / 1048576,
            d["cache_max_bytes"] / 1048576))
        vals["blocked"].config(text=str(d["blocked"]))
        vals["bans"].config(text=", ".join(d["bans"]) or _t("aucune"),
                            fg="#e05555" if d["bans"] else fg)

    refresh()
    root.mainloop()
    stop.set()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Proxy securise pour Emby, "
                                             "avec cache des vignettes.")
    ap.add_argument("--version", action="version", version="Emby Proxy " + __version__)
    ap.add_argument("--config", default=os.environ.get("EMBY_PROXY_CONFIG",
                                                       str(DEFAULT_CONFIG)))
    ap.add_argument("--gui", action="store_true",
                    help="petite fenetre de suivi (Windows)")
    ap.add_argument("--password", metavar="MOT_DE_PASSE",
                    help="change le mot de passe de la page d'administration")
    ap.add_argument("--emby", metavar="ADRESSE",
                    help="adresse du serveur Emby a enregistrer dans les reglages, "
                         "ex. --emby http://192.168.1.234:8096")
    args = ap.parse_args(argv)

    cfg_path = Path(args.config)
    created = False
    if not cfg_path.exists():
        try:
            write_example_config(cfg_path)
            created = True
        except OSError:
            pass
    emby = args.emby
    # question seulement dans une vraie fenetre de console : un service
    # Windows (WinSW) presente une entree "interactive" mais personne n'y
    # repond, et le proxy resterait bloque sans jamais demarrer
    interactive = all(f is not None and hasattr(f, "isatty") and f.isatty()
                      for f in (sys.stdin, sys.stdout))
    if not emby and created and not args.gui and interactive \
            and not os.environ.get("EMBY_PROXY_NO_PROMPT"):
        # premier lancement en console : on demande tout de suite l'adresse
        try:
            emby = input("Adresse de ton serveur Emby (ex. http://192.168.1.234:8096), "
                         "Entree = plus tard : ").strip()
        except (EOFError, KeyboardInterrupt):
            emby = ""
    if emby:
        url = normalize_upstream(emby)
        if not url:
            print("Adresse invalide : %s  (exemple : http://192.168.1.234:8096)" % emby)
            return 2
        update_ini(cfg_path, "proxy", "upstream", url)
        check = Settings(cfg_path).upstream
        print("Adresse d'Emby enregistree dans %s : upstream = %s%s" % (
            cfg_path, check, "" if check == url else "  /!\\ relue differente"))
    if args.password:
        if len(args.password) < 10 or re.search(r"[\s;#]", args.password):
            print("Mot de passe refuse : 10 caracteres minimum, sans espace, ; ni #.")
            return 2
        update_ini(cfg_path, "status", "password", args.password)
        print("Mot de passe de la page d'administration change dans %s" % cfg_path)
    renamed = migrate_file_names(cfg_path)
    revealed = reveal_status_password(cfg_path)
    migrated = migrate_plain_secrets(cfg_path)
    cfg = Settings(cfg_path)
    setup_logging(cfg, to_console=not args.gui)
    if revealed:
        log.info("mot de passe de la page d'administration remis lisible dans %s, "
                 "section [status]", cfg_path)
    if migrated:
        log.info("secrets chiffres dans %s : %s", cfg_path, ", ".join(migrated))
    if renamed:
        log.info("fichiers renommes : %s", ", ".join(renamed))
    log.info("cle API Emby : %s", secret_state(cfg_path, "emby", "api_key"))
    if ensure_status_password(cfg_path, cfg):
        # jamais le mot de passe lui-meme dans le journal (on le partage
        # parfois pour demander de l'aide)
        log.warning("mot de passe de la page d'etat cree : voir %s, section [status] "
                    "(ou bouton Copier le mot de passe de la fenetre)", cfg_path)
    if args.gui:
        return run_gui(cfg)
    try:
        run_with_restarts(cfg)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
