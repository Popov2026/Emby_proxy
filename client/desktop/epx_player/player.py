# -*- coding: utf-8 -*-
"""Lecteur video : libVLC (la bibliotheque de VLC) dans la fenetre de l'appli.
Pistes audio, sous-titres, avance, plein ecran, reprise ; compte rendu de
lecture envoye au serveur toutes les 10 s (quotas du proxy, reprise)."""
import os
import sys

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QMenu, QPushButton,
                               QSlider, QVBoxLayout, QWidget)

from .api import ApiError, fmt_clock


def _load_vlc():
    """libVLC livree avec l'appli (Windows, Mac) ou celle du systeme."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    for d in (os.path.join(base, "vlc"), base):
        lib = os.path.join(d, "libvlc.dll" if os.name == "nt" else
                           "libvlc.dylib" if sys.platform == "darwin" else "libvlc.so.5")
        if os.path.exists(lib):
            os.environ.setdefault("PYTHON_VLC_LIB_PATH", lib)
            os.environ.setdefault("PYTHON_VLC_MODULE_PATH", os.path.join(d, "plugins"))
            if os.name == "nt":
                os.add_dll_directory(d)
            break
    import vlc                                      # noqa: E402
    return vlc


try:
    vlc = _load_vlc()
    VLC_ERROR = ""
except Exception as exc:                            # VLC absent : l'appli s'ouvre quand meme
    vlc, VLC_ERROR = None, str(exc)


class VideoFrame(QFrame):
    doubleClicked = Signal()

    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:#000")
        self.setAttribute(Qt.WA_NativeWindow)
        self.setAttribute(Qt.WA_DontCreateNativeAncestors)

    def mouseDoubleClickEvent(self, e):
        self.doubleClicked.emit()


class PlayerView(QWidget):
    closed = Signal()                  # lecture terminee (retour au catalogue)
    message = Signal(str)

    REPORT_S = 10

    def __init__(self, api_getter, parent=None):
        super().__init__(parent)
        self.api_getter = api_getter
        self.item = None
        self.source_id = self.play_session = ""
        self.started = False
        self.duration = 0.0
        self.start_pos = 0.0
        self.instance = None
        self.mp = None
        if vlc is not None:
            args = ["--no-video-title-show", "--quiet"]
            if os.environ.get("EPX_VLC_DUMMY"):                  # essais automatiques
                args += ["--vout=dummy", "--aout=dummy"]
            self.instance = vlc.Instance(args)
            self.mp = self.instance.media_player_new()

        self.video = VideoFrame()
        self.video.doubleClicked.connect(self.toggle_fullscreen)
        self.title = QLabel()
        self.title.setObjectName("playerTitle")
        self.pos = QSlider(Qt.Horizontal)
        self.pos.setRange(0, 1000)
        self.pos.sliderReleased.connect(self._seek_slider)
        self.clock = QLabel("0:00:00 / 0:00:00")
        self.btn_play = QPushButton("⏸")
        self.btn_play.clicked.connect(self.toggle_pause)
        back = QPushButton("⏪ 10 s")
        back.clicked.connect(lambda: self.skip(-10))
        fwd = QPushButton("30 s ⏩")
        fwd.clicked.connect(lambda: self.skip(30))
        self.btn_audio = QPushButton("Audio")
        self.btn_audio.clicked.connect(lambda: self._tracks_menu("audio"))
        self.btn_sub = QPushButton("Sous-titres")
        self.btn_sub.clicked.connect(lambda: self._tracks_menu("spu"))
        self.vol = QSlider(Qt.Horizontal)
        self.vol.setRange(0, 100)
        self.vol.setValue(80)
        self.vol.setFixedWidth(110)
        self.vol.valueChanged.connect(lambda v: self.mp and self.mp.audio_set_volume(v))
        full = QPushButton("⛶")
        full.clicked.connect(self.toggle_fullscreen)
        stop = QPushButton("■ Arrêter")
        stop.clicked.connect(self.stop)

        self.controls = QWidget()
        bar = QHBoxLayout(self.controls)
        for w in (self.btn_play, back, fwd, self.clock):
            bar.addWidget(w)
        bar.addWidget(self.pos, 1)
        for w in (self.btn_audio, self.btn_sub, QLabel("🔊"), self.vol, full, stop):
            bar.addWidget(w)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.title)
        lay.addWidget(self.video, 1)
        lay.addWidget(self.controls)

        self.tick = QTimer(self)
        self.tick.timeout.connect(self._update)
        self.report = QTimer(self)
        self.report.timeout.connect(self._report_progress)
        for key, fn in ((Qt.Key_Space, self.toggle_pause), (Qt.Key_Escape, self._escape),
                        (Qt.Key_Left, lambda: self.skip(-10)),
                        (Qt.Key_Right, lambda: self.skip(30)), (Qt.Key_F, self.toggle_fullscreen)):
            QShortcut(QKeySequence(key), self, activated=fn)

    # -- lecture ---------------------------------------------------------------
    def play(self, item, resume=True):
        """-> "" si la lecture demarre, sinon le message d'erreur."""
        if self.mp is None:
            return "VLC est introuvable : %s" % (VLC_ERROR or "bibliothèque absente")
        api = self.api_getter()
        try:
            info = api.playback_info(item["Id"])
        except ApiError as exc:
            return str(exc)
        sources = info.get("MediaSources") or []
        if not sources:
            return info.get("ErrorCode") or "Aucune source lisible pour ce titre"
        self.item = item
        self.source_id = sources[0].get("Id") or item["Id"]
        self.play_session = info.get("PlaySessionId") or ""
        self.duration = (sources[0].get("RunTimeTicks") or item.get("RunTimeTicks") or 0) / 1e7
        start = 0.0
        if resume:
            start = ((item.get("UserData") or {}).get("PlaybackPositionTicks") or 0) / 1e7
        media = self.instance.media_new(api.stream_url(item["Id"], self.source_id,
                                                       self.play_session))
        media.add_option(":network-caching=3000")
        if start > 5:
            media.add_option(":start-time=%.1f" % start)
        self.mp.set_media(media)
        self._attach_window()
        name = item.get("Name") or ""
        if item.get("SeriesName"):
            name = "%s — S%02dE%02d %s" % (item["SeriesName"], item.get("ParentIndexNumber") or 0,
                                          item.get("IndexNumber") or 0, name)
        self.title.setText(name)
        self.mp.audio_set_volume(self.vol.value())
        if self.mp.play() < 0:
            return "VLC n'a pas pu ouvrir le flux"
        self.started = False
        self.start_pos = start
        self.btn_play.setText("⏸")
        self.tick.start(500)
        self.report.start(self.REPORT_S * 1000)
        return ""

    def _attach_window(self):
        wid = int(self.video.winId())
        if sys.platform.startswith("linux"):
            self.mp.set_xwindow(wid)
        elif os.name == "nt":
            self.mp.set_hwnd(wid)
        elif sys.platform == "darwin":
            self.mp.set_nsobject(wid)

    def position(self):
        if self.mp is None:
            return 0.0
        t = self.mp.get_time()
        return max(0.0, t / 1000.0) if t and t > 0 else self.start_pos if not self.started else 0.0

    def is_paused(self):
        return self.mp is not None and self.mp.get_state() == vlc.State.Paused

    def _args(self):
        return (self.item["Id"], self.source_id, self.play_session, self.position())

    def _update(self):
        if self.mp is None or self.item is None:
            return
        st = self.mp.get_state()
        if not self.started and st == vlc.State.Playing:
            self.started = True
            try:
                self.api_getter().report_start(*self._args())
            except ApiError as exc:
                self.message.emit("Lecture non signalée au serveur : %s" % exc)
        if st in (vlc.State.Ended, vlc.State.Error):
            if st == vlc.State.Error:
                self.message.emit("Erreur de lecture (flux refusé ou coupé)")
            self.stop(ended=st == vlc.State.Ended)
            return
        length = self.mp.get_length() / 1000.0 if self.mp.get_length() > 0 else self.duration
        pos = self.position()
        if length and not self.pos.isSliderDown():
            self.pos.setValue(int(1000 * pos / length))
        self.clock.setText("%s / %s" % (fmt_clock(pos), fmt_clock(length)))

    def _report_progress(self):
        if self.item is None or not self.started:
            return
        try:
            self.api_getter().report_progress(*self._args(), paused=self.is_paused(),
                                              event="TimeUpdate")
        except ApiError:
            pass

    def toggle_pause(self):
        if self.mp is None or self.item is None:
            return
        self.mp.pause()
        QTimer.singleShot(300, self._after_pause)

    def _after_pause(self):
        paused = self.is_paused()
        self.btn_play.setText("▶" if paused else "⏸")
        try:
            self.api_getter().report_progress(*self._args(), paused=paused,
                                              event="Pause" if paused else "Unpause")
        except ApiError:
            pass

    def skip(self, seconds):
        if self.mp is not None and self.item is not None:
            self.mp.set_time(int(max(0, self.position() + seconds) * 1000))

    def _seek_slider(self):
        if self.mp is None or self.item is None:
            return
        length = self.mp.get_length() / 1000.0 or self.duration
        if length:
            self.mp.set_time(int(length * self.pos.value() / 1000 * 1000))

    def _tracks_menu(self, kind):
        if self.mp is None:
            return
        menu = QMenu(self)
        if kind == "audio":
            tracks, cur = self.mp.audio_get_track_description(), self.mp.audio_get_track()
            setter = self.mp.audio_set_track
        else:
            tracks, cur = self.mp.video_get_spu_description(), self.mp.video_get_spu()
            setter = self.mp.video_set_spu
        for tid, name in tracks or []:
            label = name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name)
            if kind == "spu" and tid == -1:
                label = "Aucun"
            act = menu.addAction(label)
            act.setCheckable(True)
            act.setChecked(tid == cur)
            act.triggered.connect(lambda _=False, t=tid: setter(t))
        if menu.isEmpty():
            menu.addAction("(aucune piste)").setEnabled(False)
        menu.exec((self.btn_audio if kind == "audio" else self.btn_sub).mapToGlobal(
            self.btn_audio.rect().topLeft()))

    def toggle_fullscreen(self):
        win = self.window()
        if win.isFullScreen():
            win.showNormal()
            self.controls.show()
            self.title.show()
        else:
            win.showFullScreen()

    def _escape(self):
        if self.window().isFullScreen():
            self.toggle_fullscreen()
        else:
            self.stop()

    def stop(self, ended=False):
        """Arret (bouton, fin du film ou ordre du serveur : quota epuise)."""
        self.tick.stop()
        self.report.stop()
        if self.item is not None:
            pos = self.duration if ended and self.duration else self.position()
            try:
                self.api_getter().report_stop(self.item["Id"], self.source_id,
                                              self.play_session, pos)
            except ApiError:
                pass
        if self.mp is not None:
            self.mp.stop()
        self.item = None
        if self.window().isFullScreen():
            self.window().showNormal()
        self.closed.emit()
