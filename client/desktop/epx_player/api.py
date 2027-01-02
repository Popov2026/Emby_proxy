# -*- coding: utf-8 -*-
"""Dialogue avec le serveur, a travers Emby Proxy : connexion (avec la double
authentification du proxy), catalogue, lecture et compte rendu de lecture
(qui fait tourner les quotas), etat du compte (quota restant...)."""
import platform
import time
import uuid
from urllib.parse import urlencode, urlsplit

import requests

from . import __version__

APP_NAME = "Emby Proxy Player"
TICKS = 10_000_000                     # Emby compte le temps en 1/10 000 000 s


class ApiError(Exception):
    def __init__(self, message, status=0):
        super().__init__(message)
        self.status = status


class DeviceNotValidated(ApiError):
    """Le proxy demande la double authentification pour cet appareil."""


def normalize_server(url):
    url = (url or "").strip().rstrip("/")
    if url and "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ApiError("Adresse du serveur invalide (exemple : https://emby.exemple.fr)")
    path = parts.path.rstrip("/")
    if path.lower().endswith("/emby"):
        path = path[:-5]
    return "%s://%s%s" % (parts.scheme, parts.netloc, path)


def new_device_id():
    return "epx-" + uuid.uuid4().hex


class EmbyApi:
    def __init__(self, server, device_id, device_name=None, timeout=20):
        self.server = normalize_server(server)
        self.base = self.server + "/emby"
        self.device_id = device_id
        self.device_name = device_name or platform.node() or "PC"
        self.token = ""
        self.user_id = ""
        self.user_name = ""
        self.timeout = timeout
        self.http = requests.Session()

    # -- en-tetes ---------------------------------------------------------
    def auth_header(self):
        h = ('MediaBrowser Client="%s", Device="%s", DeviceId="%s", Version="%s"'
             % (APP_NAME, self.device_name.replace('"', "'"), self.device_id, __version__))
        if self.token:
            h += ', Token="%s"' % self.token
        return h

    def headers(self):
        h = {"X-Emby-Authorization": self.auth_header(), "Accept": "application/json"}
        if self.token:
            h["X-Emby-Token"] = self.token
        return h

    def _req(self, method, path, params=None, json=None, base=None, ok=(200, 204)):
        url = (base or self.base) + path
        try:
            r = self.http.request(method, url, params=params, json=json,
                                  headers=self.headers(), timeout=self.timeout)
        except requests.RequestException as exc:
            raise ApiError("Serveur injoignable : %s" % exc)
        if r.status_code not in ok:
            if r.headers.get("X-Application-Error-Code") == "DeviceNotValidated":
                raise DeviceNotValidated(r.text or "Double authentification demandée",
                                         r.status_code)
            msg = (r.text or "").strip()[:300] or "erreur %d" % r.status_code
            if r.status_code == 401:
                msg = "Nom ou mot de passe incorrect" if "Authenticate" in path else \
                    "Session expirée : reconnecte-toi"
            elif r.status_code == 429:
                msg = msg or "Limite atteinte"
            raise ApiError(msg, r.status_code)
        if r.status_code == 204 or not r.content:
            return None
        try:
            return r.json()
        except ValueError:
            return r.text

    # -- connexion ----------------------------------------------------------
    def server_info(self):
        return self._req("GET", "/System/Info/Public")

    def login(self, user, password):
        d = self._req("POST", "/Users/AuthenticateByName",
                      json={"Username": user, "Pw": password})
        self.token = d["AccessToken"]
        self.user_id = str(d["User"]["Id"])
        self.user_name = str(d["User"].get("Name") or user)
        return d

    def restore(self, token, user_id, user_name=""):
        self.token, self.user_id, self.user_name = token, user_id, user_name
        return self._req("GET", "/Users/%s" % user_id)

    def logout(self):
        try:
            self._req("POST", "/Sessions/Logout")
        except ApiError:
            pass
        self.token = ""

    def gate(self, step, **kw):
        """Double authentification du proxy (QR code, code a 6 chiffres).
        -> dict : ok, step (enroll | code), ticket, svg, secret, error."""
        body = dict(kw, step=step, device_id=self.device_id, device=self.device_name,
                    app=APP_NAME)
        try:
            r = self.http.post(self.server + "/__gate/api", json=body,
                               headers={"Accept": "application/json"}, timeout=self.timeout)
        except requests.RequestException as exc:
            raise ApiError("Serveur injoignable : %s" % exc)
        try:
            d = r.json()
        except ValueError:
            raise ApiError("Ce serveur ne propose pas la double authentification "
                           "d'Emby Proxy (version trop ancienne ?)", r.status_code)
        if r.status_code >= 400 and not d.get("step"):
            raise ApiError(d.get("error") or "erreur %d" % r.status_code, r.status_code)
        return d

    def capabilities(self):
        """Messages du proxy (quota, bienvenue) et commande d'arret recus."""
        self._req("POST", "/Sessions/Capabilities/Full", json={
            "PlayableMediaTypes": ["Video", "Audio"],
            "SupportedCommands": ["DisplayMessage", "SetVolume", "ToggleMute"],
            "SupportsMediaControl": True})

    def account_status(self):
        """Quota restant, telechargements, double authentification (proxy)."""
        try:
            return self._req("GET", "/__client/status", params={"uid": self.user_id.lower()},
                             base=self.server)
        except ApiError:
            return None

    # -- catalogue ----------------------------------------------------------
    FIELDS = ("Overview,Genres,ProductionYear,RunTimeTicks,UserData,PrimaryImageAspectRatio,"
              "OfficialRating,CommunityRating,MediaStreams,SeriesName,ParentIndexNumber,"
              "IndexNumber,ChildCount")

    def views(self):
        return (self._req("GET", "/Users/%s/Views" % self.user_id) or {}).get("Items", [])

    def items(self, **params):
        p = {"Fields": self.FIELDS, "EnableImageTypes": "Primary,Backdrop,Thumb",
             "ImageTypeLimit": 1}
        p.update({k: v for k, v in params.items() if v is not None})
        return self._req("GET", "/Users/%s/Items" % self.user_id, params=p) or {}

    def library(self, parent_id, start=0, limit=100, sort="SortName", order="Ascending",
                types=None):
        return self.items(ParentId=parent_id, StartIndex=start, Limit=limit, SortBy=sort,
                          SortOrder=order, Recursive="true",
                          IncludeItemTypes=types or "Movie,Series,Video,MusicVideo,BoxSet")

    def resume(self, limit=20):
        return self._req("GET", "/Users/%s/Items/Resume" % self.user_id, params={
            "Limit": limit, "MediaTypes": "Video", "Fields": self.FIELDS}) or {}

    def latest(self, parent_id=None, limit=20):
        return self._req("GET", "/Users/%s/Items/Latest" % self.user_id, params={
            "Limit": limit, "ParentId": parent_id, "Fields": self.FIELDS}) or []

    def search(self, term, limit=60):
        return self.items(SearchTerm=term, Recursive="true", Limit=limit,
                          IncludeItemTypes="Movie,Series,Episode,Video,MusicVideo")

    def item(self, item_id):
        return self._req("GET", "/Users/%s/Items/%s" % (self.user_id, item_id),
                         params={"Fields": self.FIELDS})

    def seasons(self, series_id):
        return (self._req("GET", "/Shows/%s/Seasons" % series_id, params={
            "UserId": self.user_id, "Fields": self.FIELDS}) or {}).get("Items", [])

    def episodes(self, series_id, season_id):
        return (self._req("GET", "/Shows/%s/Episodes" % series_id, params={
            "UserId": self.user_id, "SeasonId": season_id,
            "Fields": self.FIELDS}) or {}).get("Items", [])

    def set_played(self, item_id, played=True):
        self._req("POST" if played else "DELETE",
                  "/Users/%s/PlayedItems/%s" % (self.user_id, item_id))

    def set_favorite(self, item_id, fav=True):
        self._req("POST" if fav else "DELETE",
                  "/Users/%s/FavoriteItems/%s" % (self.user_id, item_id))

    def image_url(self, item, kind="Primary", height=300):
        iid = item.get("Id")
        tag = (item.get("ImageTags") or {}).get(kind)
        if kind == "Primary" and not tag and item.get("SeriesPrimaryImageTag"):
            iid, tag = item.get("SeriesId"), item["SeriesPrimaryImageTag"]
        if kind == "Backdrop":
            tags = item.get("BackdropImageTags") or item.get("ParentBackdropImageTags") or []
            tag = tags[0] if tags else None
            if not item.get("BackdropImageTags") and item.get("ParentBackdropItemId"):
                iid = item["ParentBackdropItemId"]
        if not tag:
            return None
        return "%s/Items/%s/Images/%s?%s" % (self.base, iid, kind, urlencode(
            {"maxHeight": height, "tag": tag, "quality": 90}))

    def image(self, url):
        try:
            r = self.http.get(url, headers=self.headers(), timeout=self.timeout)
        except requests.RequestException:
            return None
        return r.content if r.status_code == 200 else None

    # -- lecture --------------------------------------------------------------
    def playback_info(self, item_id):
        return self._req("POST", "/Items/%s/PlaybackInfo" % item_id,
                         params={"UserId": self.user_id},
                         json={"DeviceProfile": {"MaxStreamingBitrate": 200_000_000}}) or {}

    def stream_url(self, item_id, source_id, play_session):
        """Flux original tel quel : VLC lit tous les formats, rien a convertir
        sur le serveur."""
        return "%s/Videos/%s/stream?%s" % (self.base, item_id, urlencode({
            "Static": "true", "MediaSourceId": source_id, "PlaySessionId": play_session,
            "DeviceId": self.device_id, "api_key": self.token}))

    def _report(self, path, item_id, source_id, play_session, pos_s, paused=False,
                event=None):
        body = {"ItemId": item_id, "MediaSourceId": source_id,
                "PlaySessionId": play_session, "PositionTicks": int(max(0, pos_s) * TICKS),
                "IsPaused": bool(paused), "CanSeek": True, "PlayMethod": "DirectStream"}
        if event:
            body["EventName"] = event
        self._req("POST", path, json=body)

    def report_start(self, *a, **kw):
        self._report("/Sessions/Playing", *a, **kw)

    def report_progress(self, *a, **kw):
        self._report("/Sessions/Playing/Progress", *a, **kw)

    def report_stop(self, *a, **kw):
        self._report("/Sessions/Playing/Stopped", *a, **kw)

    def websocket_url(self):
        ws = "wss" if self.server.startswith("https") else "ws"
        return "%s://%s/embywebsocket?%s" % (ws, self.server.split("://", 1)[1], urlencode(
            {"api_key": self.token, "deviceId": self.device_id}))


def fmt_duration(seconds):
    seconds = int(max(0, seconds or 0))
    h, m = seconds // 3600, seconds % 3600 // 60
    if h:
        return "%d h %02d" % (h, m)
    return "%d min" % m


def fmt_clock(seconds):
    seconds = int(max(0, seconds or 0))
    return "%d:%02d:%02d" % (seconds // 3600, seconds % 3600 // 60, seconds % 60)


def now():
    return time.time()
