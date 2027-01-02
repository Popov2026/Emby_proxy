# -*- coding: utf-8 -*-
"""Essai complet de l'appli, sans ecran : faux serveur Emby derriere le VRAI
Emby Proxy (double authentification exigee), vraie video lue par VLC.

Connexion -> QR code -> code -> catalogue -> fiche -> lecture (compte rendu
au serveur) -> message du proxy affiche -> ordre d'arret du proxy."""
import asyncio
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EPX_VLC_DUMMY"] = "1"

ROOT = Path(__file__).resolve().parents[3]          # depot : emby_proxy.py
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import emby_proxy as ep                             # noqa: E402
from aiohttp import web                             # noqa: E402

UID = "c0ffee00c0ffee00c0ffee00c0ffee00"
MOVIE = {"Id": "m1", "Name": "Le Film d'essai", "Type": "Movie", "ProductionYear": 2024,
         "RunTimeTicks": 20 * 10_000_000, "Overview": "Un film pour les essais.",
         "ImageTags": {"Primary": "t1"}, "UserData": {"PlaybackPositionTicks": 0}}


def _video(tmp):
    f = tmp / "film.mp4"
    subprocess.run(["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i",
                    "testsrc=duration=20:size=320x240:rate=25", "-f", "lavfi", "-i",
                    "sine=duration=20", "-shortest", "-c:v", "libx264", "-c:a", "aac",
                    str(f)], check=True)
    subprocess.run(["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i",
                    "testsrc=size=300x450", "-frames:v", "1", str(tmp / "poster.png")],
                   check=True)
    return f


class Servers:
    """Faux Emby + vrai proxy, dans leur propre boucle asyncio."""

    def __init__(self, tmp):
        self.tmp, self.calls, self.ws = tmp, [], []
        self.video = _video(tmp)
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()
        assert self.ready.wait(20)

    def _emby(self):
        r = web.RouteTableDef()
        tok = {"v": ""}

        def note(request):
            self.calls.append((request.method, request.path))

        @r.post("/emby/Users/AuthenticateByName")
        async def auth(request):
            d = await request.json()
            note(request)
            if d.get("Username") == "bob" and d.get("Pw") == "secret":
                tok["v"] = "TOK%d" % len(self.calls)
                return web.json_response({"AccessToken": tok["v"],
                                          "User": {"Id": UID, "Name": "bob", "Policy": {}}})
            return web.Response(status=401)

        @r.get("/embywebsocket")
        async def ws(request):
            s = web.WebSocketResponse()
            await s.prepare(request)
            self.ws.append(s)
            async for _ in s:
                pass
            return s

        @r.get("/emby/Devices")
        async def devices(request):
            return web.json_response({"Items": []})

        @r.get("/emby/Videos/{id}/stream")
        async def stream(request):
            note(request)
            return web.FileResponse(self.video)

        @r.get("/emby/Items/{id}/Images/{kind}")
        async def img(request):
            return web.FileResponse(self.tmp / "poster.png")

        @r.route("*", "/{tail:.*}")
        async def other(request):
            note(request)
            p = request.path
            if p.startswith("/emby/Sessions/Playing") or p.endswith("/Capabilities/Full") \
                    or p.endswith("/Logout"):
                if request.can_read_body:
                    self.calls.append(("BODY", p, await request.json()))
                return web.Response(status=204)
            if p.endswith("/PlaybackInfo"):
                return web.json_response({"PlaySessionId": "ps1", "MediaSources": [
                    {"Id": "ms1", "RunTimeTicks": MOVIE["RunTimeTicks"]}]})
            if p.endswith("/Views"):
                return web.json_response({"Items": [{"Id": "lib1", "Name": "Films",
                                                     "CollectionType": "movies"}]})
            if p.endswith("/Items/Resume"):
                return web.json_response({"Items": []})
            if p.endswith("/Items/Latest"):
                return web.json_response([MOVIE])
            if p.endswith("/Items/m1"):
                return web.json_response(MOVIE)
            if p.endswith("/Items"):
                return web.json_response({"Items": [MOVIE], "TotalRecordCount": 1})
            if p == "/emby/Users/%s" % UID:
                return web.json_response({"Id": UID, "Name": "bob"}) \
                    if request.headers.get("X-Emby-Token") == tok["v"] else \
                    web.Response(status=401)
            if p.endswith("/System/Info/Public"):
                return web.json_response({"ServerName": "Essai", "Version": "4.8.0.0"})
            return web.json_response({})
        app = web.Application()
        app.add_routes(r)
        return app

    def _run(self):
        asyncio.set_event_loop(self.loop)

        async def boot():
            self.emby = web.AppRunner(self._emby())
            await self.emby.setup()
            site = web.TCPSite(self.emby, "127.0.0.1", 0)
            await site.start()
            eport = site._server.sockets[0].getsockname()[1]
            ini = self.tmp / "emby_proxy.ini"
            ep.write_example_config(ini)
            for (sec, k), v in {("proxy", "upstream"): "http://127.0.0.1:%d" % eport,
                                ("cache", "dir"): str(self.tmp / "c"), ("log", "file"): "",
                                ("status", "port"): "0", ("emby", "api_key"): "KEY",
                                ("security", "device_validation"): "true",
                                ("security", "device_validation_local"): "true"}.items():
                ep.update_ini(ini, sec, k, v)
            cfg = ep.Settings(ini)
            ep.ensure_status_password(ini, cfg)
            self.proxy = ep.EmbyProxy(cfg)
            self.prun = web.AppRunner(self.proxy.build_app())
            await self.prun.setup()
            psite = web.TCPSite(self.prun, "127.0.0.1", 0)
            await psite.start()
            self.port = psite._server.sockets[0].getsockname()[1]
            for _ in range(100):
                if self.proxy.devtrust.imported:
                    break
                await asyncio.sleep(0.05)
            self.ready.set()
        self.loop.run_until_complete(boot())
        self.loop.run_forever()

    def push(self, msg):
        import json

        async def send():
            for s in list(self.ws):
                if not s.closed:
                    await s.send_str(json.dumps(msg))
        asyncio.run_coroutine_threadsafe(send(), self.loop).result(5)

    def posted(self, path):
        return [c for c in self.calls if c[0] == "BODY" and c[1] == path]


def wait(app, cond, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def qt(tmp_path, monkeypatch):
    from PySide6.QtCore import QCoreApplication, QSettings
    from PySide6.QtWidgets import QApplication
    QSettings.setDefaultFormat(QSettings.IniFormat)
    QSettings.setPath(QSettings.IniFormat, QSettings.UserScope, str(tmp_path / "cfg"))
    app = QApplication.instance() or QApplication([])
    QCoreApplication.setOrganizationName("EmbyProxyTest")
    return app


def test_parcours_complet(qt, tmp_path):
    from PySide6.QtWidgets import QApplication
    from epx_player import app as A
    srv = Servers(tmp_path)
    qt.setStyleSheet(A.STYLE)
    win = A.MainWindow()
    win.show()
    lp = win.login
    lp.server.setText("http://127.0.0.1:%d" % srv.port)
    lp.user.setText("bob")
    lp.pw.setText("secret")
    seen = {}

    def answer_dialog():
        d = QApplication.activeModalWidget()
        if isinstance(d, A.GateDialog):
            seen["step"] = d.data["step"]
            seen["svg"] = "<svg" in d.data.get("svg", "")
            d.code.setText(ep.totp_code(d.data["secret"], int(time.time() // 30)))
            d.check()
        else:
            from PySide6.QtCore import QTimer
            QTimer.singleShot(100, answer_dialog)
    from PySide6.QtCore import QTimer
    QTimer.singleShot(100, answer_dialog)
    lp.go()
    # premiere connexion : QR code, code verifie, puis connexion a Emby
    assert wait(qt, lambda: win.stack.currentWidget() is win.main), lp.err.text()
    assert seen == {"step": "enroll", "svg": True}
    assert srv.proxy.devtrust.is_trusted(UID, win.device_id())
    assert wait(qt, lambda: srv.posted("/emby/Sessions/Capabilities/Full"))
    caps = srv.posted("/emby/Sessions/Capabilities/Full")[0][2]
    assert "DisplayMessage" in caps["SupportedCommands"]
    # accueil : derniers ajouts
    assert wait(qt, lambda: win.home.lay.count() >= 2)
    # fiche puis lecture
    win.open_item(MOVIE)
    assert wait(qt, lambda: win.detail.item is not None)
    win.play(win.detail.item, False)
    assert win.content.currentWidget() is win.player
    assert wait(qt, lambda: srv.posted("/emby/Sessions/Playing"), 30)
    start = srv.posted("/emby/Sessions/Playing")[0][2]
    assert start["ItemId"] == "m1" and start["PlaySessionId"] == "ps1"
    assert ("GET", "/emby/Videos/m1/stream") in srv.calls
    # message du proxy (quota...) : affiche par-dessus la video
    assert wait(qt, lambda: srv.ws)
    srv.push({"MessageType": "GeneralCommand", "Data": {"Name": "DisplayMessage",
              "Arguments": {"Header": "Quota", "Text": "Il te reste 5 min",
                            "TimeoutMs": 5000}}})
    assert wait(qt, lambda: win.toast.isVisible() and "5 min" in win.toast.text())
    assert wait(qt, lambda: win.player.position() > 2, 30), win.player.position()
    # ordre d'arret (quota epuise) : lecture arretee, fin signalee
    srv.push({"MessageType": "Playstate", "Data": {"Command": "Stop"}})
    assert wait(qt, lambda: srv.posted("/emby/Sessions/Playing/Stopped"))
    assert win.player.item is None and win.content.currentWidget() is win.detail
    stop = srv.posted("/emby/Sessions/Playing/Stopped")[0][2]
    assert stop["PositionTicks"] > 0
    # etat du compte (route du proxy pour l'appli)
    d = win.api.account_status()
    assert d and d["mfa"]["qr"] is True
    win.close()
