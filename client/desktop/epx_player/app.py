# -*- coding: utf-8 -*-
"""Fenetre principale : connexion (double authentification du proxy avec QR
code), catalogue, fiches, lecture VLC, quota restant et messages du proxy."""
import json
import sys

from PySide6.QtCore import (QByteArray, QObject, QRunnable, QSettings, QSize, Qt,
                            QThreadPool, QTimer, QUrl, Signal)
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtSvgWidgets import QSvgWidget
from PySide6.QtWebSockets import QWebSocket
from PySide6.QtWidgets import (QApplication, QDialog, QFormLayout, QFrame, QHBoxLayout,
                               QLabel, QLineEdit, QListWidget, QListWidgetItem,
                               QMainWindow, QMessageBox, QPushButton, QScrollArea,
                               QStackedWidget, QVBoxLayout, QWidget)

from . import __version__
from .api import (APP_NAME, ApiError, DeviceNotValidated, EmbyApi, fmt_duration,
                  new_device_id)
from .player import PlayerView

STYLE = """
* { font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 14px; }
QMainWindow, QWidget#page, QDialog { background: #14161c; color: #e6e8ee; }
QLabel { color: #e6e8ee; }
QLabel#h1 { font-size: 24px; font-weight: 600; }
QLabel#h2 { font-size: 17px; font-weight: 600; margin-top: 10px; }
QLabel#sub { color: #9aa1b2; }
QLabel#err { color: #ff7b72; }
QLabel#quota { color: #9ad0ff; padding: 0 10px; }
QLabel#quota[low="true"] { color: #ffb86b; }
QLabel#quota[over="true"] { color: #ff7b72; }
QLabel#toast { background: #2b3242; color: #fff; border: 1px solid #5b8def;
               border-radius: 10px; padding: 12px 16px; font-size: 15px; }
QLabel#playerTitle { background: #000; color: #ddd; padding: 6px 10px; }
QLineEdit { background: #1e222b; color: #e6e8ee; border: 1px solid #343a48;
            border-radius: 6px; padding: 7px 9px; }
QPushButton { background: #252a35; color: #e6e8ee; border: 1px solid #343a48;
              border-radius: 6px; padding: 7px 12px; }
QPushButton:hover { border-color: #5b8def; }
QPushButton#primary { background: #3b6fd8; border-color: #3b6fd8; font-weight: 600; }
QPushButton#nav { background: transparent; border: none; padding: 6px 10px; }
QPushButton#nav:checked { color: #8fb4ff; border-bottom: 2px solid #5b8def; }
QListWidget { background: transparent; border: none; color: #e6e8ee; }
QListWidget::item { border-radius: 8px; padding: 4px; }
QListWidget::item:hover { background: #1e2330; }
QListWidget::item:selected { background: #26324a; }
QFrame#topbar { background: #1a1d25; border-bottom: 1px solid #2a2f3b; }
QScrollArea { border: none; background: transparent; }
QSlider::groove:horizontal { height: 6px; background: #343a48; border-radius: 3px; }
QSlider::handle:horizontal { width: 14px; margin: -5px 0; background: #8fb4ff;
                             border-radius: 7px; }
QSlider::sub-page:horizontal { background: #5b8def; border-radius: 3px; }
"""

POSTER = QSize(150, 225)


# ---------------------------------------------------------------------------
#  travail en arriere-plan (le reseau ne fige jamais la fenetre)
# ---------------------------------------------------------------------------
class _Sig(QObject):
    done = Signal(object)
    fail = Signal(object)


class _Job(QRunnable):
    def __init__(self, fn, args, kw):
        super().__init__()
        self.fn, self.args, self.kw, self.sig = fn, args, kw, _Sig()

    def run(self):
        try:
            res = self.fn(*self.args, **self.kw)
        except Exception as exc:                       # noqa: BLE001
            self.sig.fail.emit(exc)
        else:
            self.sig.done.emit(res)


_jobs = set()


def run_async(fn, *args, on_done=None, on_fail=None, **kw):
    job = _Job(fn, args, kw)
    _jobs.add(job.sig)

    def done(res):
        _jobs.discard(job.sig)
        if on_done:
            on_done(res)

    def fail(exc):
        _jobs.discard(job.sig)
        if on_fail:
            on_fail(exc)
    job.sig.done.connect(done)
    job.sig.fail.connect(fail)
    QThreadPool.globalInstance().start(job)


def label(text="", name=None, wrap=False):
    w = QLabel(text)
    if name:
        w.setObjectName(name)
    w.setWordWrap(wrap)
    return w


# ---------------------------------------------------------------------------
#  double authentification (QR code la premiere fois, puis code a 6 chiffres)
# ---------------------------------------------------------------------------
class GateDialog(QDialog):
    def __init__(self, api, data, parent=None):
        super().__init__(parent)
        self.api, self.data = api, data
        self.setWindowTitle("Double authentification")
        lay = QVBoxLayout(self)
        enroll = data.get("step") == "enroll"
        if enroll:
            lay.addWidget(label("Première connexion : mise en place de la double "
                                "authentification.", "h2", True))
            lay.addWidget(label("1. Installe Google Authenticator sur ton téléphone "
                                "(App Store ou Google Play), touche « + » puis "
                                "« Scanner un code QR » et vise ce QR code :", wrap=True))
            svg = QSvgWidget()
            svg.load(QByteArray(data.get("svg", "").encode("utf-8")))
            svg.setFixedSize(240, 240)
            svg.setStyleSheet("background:#fff")
            lay.addWidget(svg, 0, Qt.AlignHCenter)
            sec = data.get("secret", "")
            key = label("Sans appareil photo, tape cette clé dans l'application : "
                        + " ".join(sec[i:i + 4] for i in range(0, len(sec), 4)), "sub", True)
            key.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lay.addWidget(key)
            lay.addWidget(label("2. Code à 6 chiffres affiché par l'application :"))
        else:
            lay.addWidget(label("Nouvel appareil : ouvre Google Authenticator sur ton "
                                "téléphone et tape le code à 6 chiffres du compte Emby.",
                                wrap=True))
        self.code = QLineEdit()
        self.code.setPlaceholderText("123456")
        self.code.setMaxLength(7)
        lay.addWidget(self.code)
        self.err = label("", "err", True)
        lay.addWidget(self.err)
        ok = QPushButton("Vérifier le code")
        ok.setObjectName("primary")
        ok.clicked.connect(self.check)
        self.code.returnPressed.connect(self.check)
        lay.addWidget(ok)
        self.setMinimumWidth(420)

    def check(self):
        code = self.code.text().strip().replace(" ", "")
        try:
            d = self.api.gate(self.data["step"], ticket=self.data["ticket"], code=code)
        except ApiError as exc:
            self.err.setText(str(exc))
            return
        if d.get("ok"):
            self.accept()
        else:
            self.err.setText(d.get("error") or "Code refusé")
            self.code.selectAll()


# ---------------------------------------------------------------------------
#  pages
# ---------------------------------------------------------------------------
class LoginPage(QWidget):
    logged = Signal()

    def __init__(self, win):
        super().__init__()
        self.win = win
        self.setObjectName("page")
        box = QWidget()
        box.setMaximumWidth(460)
        form = QVBoxLayout(box)
        form.addWidget(label(APP_NAME, "h1"))
        form.addWidget(label("Connexion à ton serveur Emby à travers Emby Proxy.", "sub", True))
        f = QFormLayout()
        s = win.settings
        self.server = QLineEdit(s.value("server", ""))
        self.server.setPlaceholderText("https://emby.exemple.fr")
        self.user = QLineEdit(s.value("last_user", ""))
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.Password)
        f.addRow("Serveur", self.server)
        f.addRow("Compte", self.user)
        f.addRow("Mot de passe", self.pw)
        form.addLayout(f)
        self.err = label("", "err", True)
        form.addWidget(self.err)
        self.btn = QPushButton("Se connecter")
        self.btn.setObjectName("primary")
        self.btn.clicked.connect(self.go)
        self.pw.returnPressed.connect(self.go)
        form.addWidget(self.btn)
        outer = QVBoxLayout(self)
        outer.addStretch(1)
        outer.addWidget(box, 0, Qt.AlignHCenter)
        outer.addStretch(2)

    def go(self):
        self.err.setText("")
        try:
            api = EmbyApi(self.server.text(), self.win.device_id())
        except ApiError as exc:
            self.err.setText(str(exc))
            return
        user, pw = self.user.text().strip(), self.pw.text()
        self.btn.setEnabled(False)
        self.btn.setText("Connexion…")

        def finish(_=None):
            self.btn.setEnabled(True)
            self.btn.setText("Se connecter")

        def ok(_):
            finish()
            self.pw.clear()
            s = self.win.settings
            s.setValue("server", api.server)
            s.setValue("last_user", user)
            self.win.set_api(api)
            self.logged.emit()

        def fail(exc):
            finish()
            if isinstance(exc, DeviceNotValidated):
                self._gate(api, user, pw)
            else:
                self.err.setText(str(exc))
        run_async(api.login, user, pw, on_done=ok, on_fail=fail)

    def _gate(self, api, user, pw):
        """Le proxy ne connait pas encore cet appareil : QR code ou code."""
        try:
            d = api.gate("login", user=user, pw=pw)
        except ApiError as exc:
            self.err.setText(str(exc))
            return
        if not d.get("ok"):
            if d.get("error"):
                self.err.setText(d["error"])
                return
            if GateDialog(api, d, self).exec() != QDialog.Accepted:
                return
        self.go()                                  # appareil valide : connexion


_placeholder = {}


def placeholder():
    """Affiche en attendant l'image (ou quand le titre n'en a pas)."""
    if "pm" not in _placeholder:
        from PySide6.QtGui import QColor, QPainter
        pm = QPixmap(POSTER)
        pm.fill(QColor("#232835"))
        p = QPainter(pm)
        p.setPen(QColor("#4a5266"))
        f = p.font()
        f.setPointSize(40)
        p.setFont(f)
        p.drawText(pm.rect(), Qt.AlignCenter, "🎬")
        p.end()
        _placeholder["pm"] = QIcon(pm)
    return _placeholder["pm"]


class PosterGrid(QListWidget):
    opened = Signal(dict)

    def __init__(self, win, rows=None):
        super().__init__()
        self.win = win
        self.setViewMode(QListWidget.IconMode)
        self.setIconSize(POSTER)
        self.setGridSize(QSize(POSTER.width() + 22, POSTER.height() + 58))
        self.setResizeMode(QListWidget.Adjust)
        self.setMovement(QListWidget.Static)
        self.setWordWrap(True)
        self.setUniformItemSizes(True)
        if rows == 1:                             # une rangee qui defile de cote
            self.setFlow(QListWidget.LeftToRight)
            self.setWrapping(False)
            self.setFixedHeight(POSTER.height() + 80)
            self.setHorizontalScrollMode(QListWidget.ScrollPerPixel)
        self.itemActivated.connect(lambda it: self.opened.emit(it.data(Qt.UserRole)))
        self.itemClicked.connect(lambda it: self.opened.emit(it.data(Qt.UserRole)))

    def fill(self, items, append=False):
        if not append:
            self.clear()
        for it in items:
            name = it.get("Name") or "?"
            if it.get("Type") == "Episode" and it.get("SeriesName"):
                name = "%s\nS%02dE%02d" % (it["SeriesName"], it.get("ParentIndexNumber") or 0,
                                          it.get("IndexNumber") or 0)
            elif it.get("ProductionYear"):
                name += "\n%s" % it["ProductionYear"]
            ud = it.get("UserData") or {}
            if ud.get("PlayedPercentage"):
                name += "  ·  %d %%" % ud["PlayedPercentage"]
            elif ud.get("Played"):
                name += "  ✔"
            w = QListWidgetItem(placeholder(), name)
            w.setData(Qt.UserRole, it)
            w.setTextAlignment(Qt.AlignHCenter | Qt.AlignTop)
            w.setSizeHint(self.gridSize())
            self.addItem(w)
            self.win.load_image(self.win.api.image_url(it, "Primary", POSTER.height() * 2),
                                lambda pm, w=w: w.setIcon(QIcon(pm)))


class HomeView(QScrollArea):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.setWidgetResizable(True)
        self.inner = QWidget()
        self.inner.setObjectName("page")
        self.lay = QVBoxLayout(self.inner)
        self.setWidget(self.inner)

    def load(self):
        while self.lay.count():
            w = self.lay.takeAt(0).widget()
            if w:
                w.deleteLater()
        api = self.win.api

        def row(title, items):
            if not items:
                return
            self.lay.addWidget(label(title, "h2"))
            g = PosterGrid(self.win, rows=1)
            g.opened.connect(self.win.open_item)
            g.fill(items)
            self.lay.addWidget(g)

        def got(res):
            resume, views, latest = res
            row("Reprendre", resume)
            for v, items in zip(views, latest):
                row("Derniers ajouts · %s" % v.get("Name", ""), items)
            self.lay.addStretch(1)

        def fetch():
            views = [v for v in api.views() if v.get("CollectionType") in
                     (None, "movies", "tvshows", "homevideos", "musicvideos", "mixed")]
            return ((api.resume().get("Items") or []), views,
                    [api.latest(v["Id"]) for v in views])
        run_async(fetch, on_done=got, on_fail=self.win.error)


class GridView(QWidget):
    PAGE = 120

    def __init__(self, win):
        super().__init__()
        self.win = win
        self.setObjectName("page")
        self.title = label("", "h2")
        self.grid = PosterGrid(win)
        self.grid.opened.connect(win.open_item)
        self.more = QPushButton("Afficher la suite")
        self.more.clicked.connect(self.next_page)
        lay = QVBoxLayout(self)
        lay.addWidget(self.title)
        lay.addWidget(self.grid, 1)
        lay.addWidget(self.more)
        self.fetcher = None

    def show_library(self, view):
        self.title.setText(view.get("Name", ""))
        self.fetcher = lambda start: self.win.api.library(view["Id"], start=start,
                                                          limit=self.PAGE)
        self.start = 0
        self.next_page(first=True)

    def show_search(self, term):
        self.title.setText("Recherche : %s" % term)
        self.fetcher = lambda start: self.win.api.search(term) if start == 0 else {"Items": []}
        self.start = 0
        self.next_page(first=True)

    def next_page(self, first=False):
        start = self.start

        def got(d):
            items = d.get("Items") or []
            self.grid.fill(items, append=not first)
            self.start = start + len(items)
            total = d.get("TotalRecordCount") or 0
            self.more.setVisible(bool(items) and self.start < total)
            if first and not items:
                self.title.setText(self.title.text() + " — aucun résultat")
        run_async(self.fetcher, start, on_done=got, on_fail=self.win.error)


class DetailView(QScrollArea):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.setWidgetResizable(True)
        self.item = None

    def show_item(self, item):
        self.item = item
        inner = QWidget()
        inner.setObjectName("page")
        lay = QVBoxLayout(inner)
        top = QHBoxLayout()
        poster = QLabel()
        poster.setFixedSize(POSTER * 1.3)
        poster.setScaledContents(True)
        self.win.load_image(self.win.api.image_url(item, "Primary", 600), poster.setPixmap)
        top.addWidget(poster, 0, Qt.AlignTop)
        info = QVBoxLayout()
        info.addWidget(label(item.get("Name", ""), "h1", True))
        facts = [str(x) for x in (item.get("ProductionYear"), item.get("OfficialRating"),
                                  ", ".join(item.get("Genres") or [])) if x]
        if item.get("RunTimeTicks"):
            facts.append(fmt_duration(item["RunTimeTicks"] / 1e7))
        if item.get("CommunityRating"):
            facts.append("★ %.1f" % item["CommunityRating"])
        info.addWidget(label("  ·  ".join(facts), "sub", True))
        info.addWidget(label(item.get("Overview") or "", wrap=True))
        btns = QHBoxLayout()
        ud = item.get("UserData") or {}
        if item.get("Type") in ("Movie", "Episode", "Video", "MusicVideo"):
            pos = (ud.get("PlaybackPositionTicks") or 0) / 1e7
            if pos > 30:
                b = QPushButton("▶ Reprendre à %s" % fmt_duration(pos))
                b.setObjectName("primary")
                b.clicked.connect(lambda: self.win.play(item, True))
                btns.addWidget(b)
            b = QPushButton("▶ Lire depuis le début" if pos > 30 else "▶ Lire")
            if pos <= 30:
                b.setObjectName("primary")
            b.clicked.connect(lambda: self.win.play(item, False))
            btns.addWidget(b)
            seen = QPushButton("Marquer non vu" if ud.get("Played") else "Marquer vu")
            seen.clicked.connect(lambda: run_async(self.win.api.set_played, item["Id"],
                                                   not ud.get("Played"),
                                                   on_done=lambda _: self.reload(),
                                                   on_fail=self.win.error))
            btns.addWidget(seen)
        fav = QPushButton("♥ Favori" if ud.get("IsFavorite") else "♡ Favori")
        fav.clicked.connect(lambda: run_async(self.win.api.set_favorite, item["Id"],
                                              not ud.get("IsFavorite"),
                                              on_done=lambda _: self.reload(),
                                              on_fail=self.win.error))
        btns.addWidget(fav)
        btns.addStretch(1)
        info.addLayout(btns)
        info.addStretch(1)
        top.addLayout(info, 1)
        lay.addLayout(top)
        if item.get("Type") == "Series":
            self.seasons_box = QVBoxLayout()
            lay.addLayout(self.seasons_box)
            run_async(self.win.api.seasons, item["Id"], on_done=self._seasons,
                      on_fail=self.win.error)
        lay.addStretch(1)
        self.setWidget(inner)

    def reload(self):
        if self.item:
            run_async(self.win.api.item, self.item["Id"], on_done=self.show_item,
                      on_fail=self.win.error)

    def _seasons(self, seasons):
        for s in seasons:
            self.seasons_box.addWidget(label(s.get("Name", ""), "h2"))
            g = PosterGrid(self.win, rows=1)
            g.opened.connect(self.win.open_item)
            self.seasons_box.addWidget(g)
            run_async(self.win.api.episodes, self.item["Id"], s["Id"],
                      on_done=g.fill, on_fail=self.win.error)


# ---------------------------------------------------------------------------
#  fenetre
# ---------------------------------------------------------------------------
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.settings = QSettings("EmbyProxy", "Player")
        self.api = None
        self.images = {}
        self.setWindowTitle(APP_NAME)
        self.resize(1280, 800)

        self.stack = QStackedWidget()
        self.login = LoginPage(self)
        self.login.logged.connect(self.start)
        self.main = QWidget()
        self.main.setObjectName("page")
        self._build_main()
        self.stack.addWidget(self.login)
        self.stack.addWidget(self.main)
        self.setCentralWidget(self.stack)

        self.toast = label("", "toast", True)
        self.toast.setParent(self)
        self.toast.setMaximumWidth(560)
        self.toast.hide()
        self.toast_timer = QTimer(self)
        self.toast_timer.setSingleShot(True)
        self.toast_timer.timeout.connect(self.toast.hide)

        self.ws = QWebSocket()
        self.ws.textMessageReceived.connect(self.on_ws)
        self.ws.disconnected.connect(lambda: self.api and QTimer.singleShot(
            15000, self.connect_ws))
        self.keepalive = QTimer(self)
        self.keepalive.timeout.connect(
            lambda: self.ws.sendTextMessage(json.dumps({"MessageType": "KeepAlive"})))
        self.quota_timer = QTimer(self)
        self.quota_timer.timeout.connect(self.refresh_status)
        QTimer.singleShot(0, self.try_restore)

    def device_id(self):
        dev = self.settings.value("device_id", "")
        if not dev:
            dev = new_device_id()
            self.settings.setValue("device_id", dev)
        return dev

    def _build_main(self):
        top = QFrame()
        top.setObjectName("topbar")
        bar = QHBoxLayout(top)
        bar.addWidget(label(APP_NAME, "h2"))
        self.nav = QHBoxLayout()
        bar.addLayout(self.nav)
        bar.addStretch(1)
        self.quota = label("", "quota")
        bar.addWidget(self.quota)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Rechercher…")
        self.search.setFixedWidth(240)
        self.search.returnPressed.connect(
            lambda: self.search.text().strip() and self.show_search(self.search.text().strip()))
        bar.addWidget(self.search)
        self.who = QPushButton()
        self.who.clicked.connect(self.logout)
        bar.addWidget(self.who)
        self.top = top
        self.content = QStackedWidget()
        self.home = HomeView(self)
        self.grid = GridView(self)
        self.detail = DetailView(self)
        self.player = PlayerView(lambda: self.api)
        self.player.closed.connect(self.after_play)
        self.player.message.connect(self.show_toast)
        for w in (self.home, self.grid, self.detail, self.player):
            self.content.addWidget(w)
        lay = QVBoxLayout(self.main)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(top)
        lay.addWidget(self.content, 1)

    # -- session ----------------------------------------------------------------
    def set_api(self, api):
        self.api = api
        s = self.settings
        s.setValue("token", api.token)
        s.setValue("user_id", api.user_id)
        s.setValue("user_name", api.user_name)

    def try_restore(self):
        s = self.settings
        if not (s.value("server") and s.value("token") and s.value("user_id")):
            return
        try:
            api = EmbyApi(s.value("server"), self.device_id())
        except ApiError:
            return

        def ok(_):
            self.api = api
            self.start()
        run_async(api.restore, s.value("token"), s.value("user_id"), s.value("user_name", ""),
                  on_done=ok, on_fail=lambda e: None)

    def start(self):
        self.stack.setCurrentWidget(self.main)
        self.who.setText("%s · Se déconnecter" % self.api.user_name)
        run_async(self.api.capabilities, on_fail=lambda e: None)
        self.connect_ws()
        self.refresh_status()
        self.quota_timer.start(60_000)
        self._nav()
        self.show_home()

    def _nav(self):
        while self.nav.count():
            w = self.nav.takeAt(0).widget()
            if w:
                w.deleteLater()
        b = QPushButton("Accueil")
        b.setObjectName("nav")
        b.clicked.connect(self.show_home)
        self.nav.addWidget(b)

        def got(views):
            for v in views:
                if v.get("CollectionType") not in (None, "movies", "tvshows", "homevideos",
                                                   "musicvideos", "mixed"):
                    continue
                b = QPushButton(v.get("Name", ""))
                b.setObjectName("nav")
                b.clicked.connect(lambda _=False, v=v: self.show_library(v))
                self.nav.addWidget(b)
        run_async(self.api.views, on_done=got, on_fail=self.error)

    def logout(self):
        if QMessageBox.question(self, APP_NAME, "Se déconnecter ?") != QMessageBox.Yes:
            return
        self.player.stop()
        run_async(self.api.logout)
        self.api = None
        self.ws.close()
        self.quota_timer.stop()
        for k in ("token", "user_id", "user_name"):
            self.settings.remove(k)
        self.stack.setCurrentWidget(self.login)

    # -- navigation ---------------------------------------------------------------
    def show_home(self):
        self.content.setCurrentWidget(self.home)
        self.home.load()

    def show_library(self, view):
        self.content.setCurrentWidget(self.grid)
        self.grid.show_library(view)

    def show_search(self, term):
        self.content.setCurrentWidget(self.grid)
        self.grid.show_search(term)

    def open_item(self, item):
        if item.get("IsFolder") and item.get("Type") not in ("Series",):
            self.content.setCurrentWidget(self.grid)
            self.grid.show_library(item)
            return
        self.content.setCurrentWidget(self.detail)
        run_async(self.api.item, item["Id"], on_done=self.detail.show_item, on_fail=self.error)

    def play(self, item, resume):
        self.content.setCurrentWidget(self.player)
        self.top.hide()
        err = self.player.play(item, resume)
        if err:
            self.after_play()
            self.error(err)

    def after_play(self):
        self.top.show()
        self.content.setCurrentWidget(self.detail)
        self.detail.reload()
        self.refresh_status()

    # -- images -------------------------------------------------------------------
    def load_image(self, url, setter):
        if not url:
            return
        if url in self.images:
            setter(self.images[url])
            return

        def got(data):
            if not data:
                return
            pm = QPixmap()
            if pm.loadFromData(data):
                self.images[url] = pm
                try:
                    setter(pm)
                except RuntimeError:           # fiche deja refermee
                    pass
        run_async(self.api.image, url, on_done=got)

    # -- etat du compte (proxy) : quota restant ------------------------------
    def refresh_status(self):
        if not self.api:
            return
        run_async(self.api.account_status, on_done=self.show_status)

    def show_status(self, d):
        text, low, over = "", False, False
        q = (d or {}).get("quota") or {}
        if q.get("enabled"):
            if q.get("exempt"):
                text = "⏱ Pas de limite de temps"
            else:
                parts = []
                for s in q.get("scopes") or []:
                    if not s.get("limited"):
                        continue
                    rem = s.get("remaining", 0)
                    parts.append("%s : %s" % (s.get("label", ""), fmt_duration(rem)))
                    low = low or rem < 900
                    over = over or rem <= 0
                if parts:
                    text = "⏱ Reste · " + " · ".join(parts)
        self.quota.setText(text)
        self.quota.setProperty("low", low and not over)
        self.quota.setProperty("over", over)
        self.quota.style().unpolish(self.quota)
        self.quota.style().polish(self.quota)

    # -- messages du serveur (quota, bienvenue, arret) ------------------------
    def connect_ws(self):
        if self.api:
            self.ws.open(QUrl(self.api.websocket_url()))
            self.keepalive.start(30_000)

    def on_ws(self, text):
        try:
            msg = json.loads(text)
        except ValueError:
            return
        kind, data = msg.get("MessageType"), msg.get("Data") or {}
        if kind == "GeneralCommand" and data.get("Name") == "DisplayMessage":
            a = data.get("Arguments") or {}
            body = "\n".join(x for x in (a.get("Header"), a.get("Text")) if x)
            self.show_toast(body, int(a.get("TimeoutMs") or 8000))
            self.refresh_status()
        elif kind == "Playstate" and data.get("Command") == "Stop":
            self.player.stop()
        elif kind == "Playstate" and data.get("Command") in ("Pause", "PlayPause"):
            self.player.toggle_pause()
        elif kind == "ForceKeepAlive":
            self.keepalive.start(max(5, int(data or 30) // 2) * 1000)

    def show_toast(self, text, ms=8000):
        self.toast.setText(text)
        self.toast.adjustSize()
        self.toast.move((self.width() - self.toast.width()) // 2, 60)
        self.toast.raise_()
        self.toast.show()
        self.toast_timer.start(max(3000, min(ms, 30000)))

    def error(self, exc):
        self.show_toast("⚠ %s" % exc, 8000)

    def closeEvent(self, e):
        if self.player.item is not None:
            self.player.stop()
        super().closeEvent(e)


def main(argv=None):
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setStyleSheet(STYLE)
    win = MainWindow()
    win.show()
    return app.exec()
