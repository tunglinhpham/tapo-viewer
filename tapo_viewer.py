"""
Tapo Viewer - a small Windows app for watching TP-Link Tapo cameras over RTSP.

Tapo cameras expose:
    rtsp://<user>:<pass>@<camera-ip>:554/stream1   (high quality)
    rtsp://<user>:<pass>@<camera-ip>:554/stream2   (low quality)

The user/pass is the *Camera Account* you create in the Tapo phone app
(Camera > Settings > Advanced Settings > Camera Account), not your TP-Link login.

One RTSP connection per camera (PyAV / FFmpeg) supplies:
  * video frames for the live view,
  * audio for live listening (Tapo sends 8 kHz G.711 A-law),
  * packets for recording to MP4 (video copied as-is, audio converted to AAC).
"""

import base64
import ctypes
import ctypes.wintypes as wt
import io
import json
import logging
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from datetime import datetime
from fractions import Fraction
from pathlib import Path
from tkinter import messagebox, ttk
from urllib.parse import quote, urlparse

import av
import av.video.reformatter
from PIL import ImageTk

from motion_alerts import MotionListener, Notifier

try:
    import sounddevice as sd
except Exception:  # no audio device / PortAudio missing: app still works without sound
    sd = None

APP_NAME = "Tapo Viewer"
DATA_DIR = Path(os.environ.get("APPDATA", Path.home())) / "TapoViewer"
CONFIG_FILE = DATA_DIR / "cameras.json"
SNAPSHOT_DIR = Path.home() / "Pictures" / "TapoViewer"
RECORD_DIR = Path.home() / "Videos" / "TapoViewer"

RTSP_OPTIONS = {
    "rtsp_transport": "tcp",   # far fewer smeared/grey frames over Wi-Fi
    "fflags": "nobuffer",
    "flags": "low_delay",
}

AUDIO_RATE = 16000  # live playback and recording sample rate (mono)

LOG_FILE = DATA_DIR / "tapo_viewer.log"
log = logging.getLogger("tapo_viewer")

# Up to the last "@" of the word: hiding too much is fine, leaking part of a password isn't.
_CRED_URL_RE = re.compile(r"((?:rtsps?|https?)://)\S*@", re.IGNORECASE)
_NON_WIN_WARNED = False


def redact(text: str) -> str:
    """Hide credentials in URLs like rtsp://user:pass@host."""
    return _CRED_URL_RE.sub(r"\1***@", str(text))


class _RedactingFormatter(logging.Formatter):
    def format(self, record):
        return redact(super().format(record))


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def setup_logging():
    _ensure_private_dir(DATA_DIR)
    from logging.handlers import RotatingFileHandler
    h = RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=2, encoding="utf-8")
    h.setFormatter(_RedactingFormatter("%(asctime)s %(levelname)s %(threadName)s: %(message)s"))
    log.addHandler(h)
    log.setLevel(logging.INFO)


# --------------------------------------------------------------------------
# Password protection with Windows DPAPI (tied to your Windows user account)
# --------------------------------------------------------------------------
_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> _DataBlob:
    buf = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


def _dpapi(data: bytes, encrypt: bool) -> bytes:
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    if encrypt:
        fn = crypt32.CryptProtectData
        fn.argtypes = [ctypes.POINTER(_DataBlob), wt.LPCWSTR, ctypes.POINTER(_DataBlob),
                       wt.LPVOID, wt.LPVOID, wt.DWORD, ctypes.POINTER(_DataBlob)]
    else:
        fn = crypt32.CryptUnprotectData
        fn.argtypes = [ctypes.POINTER(_DataBlob), ctypes.POINTER(wt.LPWSTR), ctypes.POINTER(_DataBlob),
                       wt.LPVOID, wt.LPVOID, wt.DWORD, ctypes.POINTER(_DataBlob)]
    fn.restype = wt.BOOL
    kernel32.LocalFree.argtypes = [wt.HLOCAL]
    kernel32.LocalFree.restype = wt.HLOCAL

    inp, out = _blob(data), _DataBlob()
    try:
        if not fn(ctypes.byref(inp), None, None, None, None, _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
            err = ctypes.get_last_error()
            raise OSError(f"DPAPI call failed (Windows error {err})")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            if not encrypt and out.pbData and out.cbData:
                ctypes.memset(out.pbData, 0, out.cbData)
            if out.pbData:
                kernel32.LocalFree(out.pbData)
    finally:
        if encrypt and inp.pbData and inp.cbData:
            ctypes.memset(inp.pbData, 0, inp.cbData)


def protect(text: str) -> str:
    global _NON_WIN_WARNED
    if not text:
        return ""
    if sys.platform != "win32":
        if not _NON_WIN_WARNED:
            _NON_WIN_WARNED = True
            log.warning("Non-Windows platform: credentials in %s are not DPAPI-encrypted; "
                        "restricting file permissions to owner only.", CONFIG_FILE)
        return base64.b64encode(text.encode("utf-8")).decode("ascii")
    return base64.b64encode(_dpapi(text.encode("utf-8"), True)).decode("ascii")


def unprotect(token: str) -> str:
    if not token:
        return ""
    raw = base64.b64decode(token)
    if sys.platform != "win32":
        return raw.decode("utf-8")
    return _dpapi(raw, False).decode("utf-8")


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
def load_cameras() -> list[dict]:
    if not CONFIG_FILE.exists():
        return []
    try:
        raw_cams = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        if not isinstance(raw_cams, list):
            raise ValueError("cameras.json must contain a list")
    except Exception as e:
        messagebox.showwarning(APP_NAME, f"Could not read saved cameras:\n{e}")
        return []

    cams = []
    failed = []
    needs_migration = False
    for idx, c in enumerate(raw_cams):
        if not isinstance(c, dict):
            continue
        cam = dict(c)
        name = cam.get("name") or cam.get("ip") or f"Camera #{idx + 1}"
        try:
            cam["password"] = unprotect(cam.pop("password_enc", ""))
        except Exception as e:
            log.warning("Could not decrypt password for %s: %s", name, e)
            cam["password"] = ""
            failed.append(name)
        if "custom_url_enc" in cam:
            try:
                cam["custom_url"] = unprotect(cam.pop("custom_url_enc", ""))
            except Exception as e:
                log.warning("Could not decrypt custom URL for %s: %s", name, e)
                cam["custom_url"] = ""
                if name not in failed:
                    failed.append(name)
        elif cam.get("custom_url"):
            # Legacy plaintext custom_url: migrate to encrypted storage.
            needs_migration = True
        cams.append(cam)

    if failed:
        messagebox.showwarning(
            APP_NAME,
            "Could not decrypt saved credentials for:\n"
            + "\n".join(f"• {n}" for n in failed)
            + "\n\nOther cameras were loaded normally. Edit the affected camera(s) to re-enter credentials.",
        )
    if needs_migration and not failed:
        try:
            save_cameras(cams)
        except Exception:
            log.exception("Could not migrate legacy custom_url to encrypted storage")
    return cams


def save_cameras(cams: list[dict]) -> None:
    _ensure_private_dir(DATA_DIR)
    out = []
    for c in cams:
        d = {k: v for k, v in c.items() if k not in ("password", "custom_url")}
        d["password_enc"] = protect(c.get("password", ""))
        if c.get("custom_url"):
            d["custom_url_enc"] = protect(c["custom_url"])
        out.append(d)
    payload = json.dumps(out, indent=2)
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR, prefix="cameras_", suffix=".tmp")
    try:
        if sys.platform != "win32":
            os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, CONFIG_FILE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _format_host(host: str) -> str:
    host = host.strip()
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def rtsp_url(cam: dict) -> str:
    if cam.get("custom_url"):
        return cam["custom_url"]
    user = quote(cam.get("username", ""), safe="")
    pw = quote(cam.get("password", ""), safe="")
    port = cam.get("port") or 554
    stream = "stream1" if cam.get("quality", "HD") == "HD" else "stream2"
    return f"rtsp://{user}:{pw}@{_format_host(cam['ip'])}:{port}/{stream}"


def open_stream(url: str):
    return av.open(url, options=RTSP_OPTIONS, timeout=(10, 5))


def safe_name(text: str) -> str:
    cleaned = "".join(ch if ch.isalnum() else "_" for ch in text)[:64]
    return cleaned or "camera"


def _unique_path(directory: Path, stem: str, ext: str) -> Path:
    """Return a non-colliding path like stem.ext, stem_1.ext, ..."""
    path = directory / f"{stem}.{ext}"
    n = 1
    while path.exists():
        path = directory / f"{stem}_{n}.{ext}"
        n += 1
    return path


# --------------------------------------------------------------------------
# Keep Windows from sleeping while recording or watching for motion
# --------------------------------------------------------------------------
_ES_CONTINUOUS = 0x80000000
_ES_SYSTEM_REQUIRED = 0x00000001


def set_keep_awake(on: bool) -> bool:
    """Block (or allow again) automatic system sleep. The screen may still turn off.

    The request belongs to the calling thread, so always call this from the UI
    thread; Windows also drops it automatically if the app exits or crashes.
    """
    if sys.platform != "win32":
        return False
    flags = _ES_CONTINUOUS | (_ES_SYSTEM_REQUIRED if on else 0)
    return ctypes.windll.kernel32.SetThreadExecutionState(ctypes.c_uint(flags)) != 0


# --------------------------------------------------------------------------
# Live audio output (one shared speaker; only one camera is audible at a time)
# --------------------------------------------------------------------------
class AudioPlayer:
    PREBUFFER = int(AUDIO_RATE * 2 * 0.15)   # 150 ms of s16 mono before playing
    MAX_BUFFER = int(AUDIO_RATE * 2 * 0.6)   # drop old audio beyond 600 ms (keeps latency low)

    def __init__(self):
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._primed = False
        self._active = False
        self._silence = bytes(AUDIO_RATE * 2 // 10)  # preallocated 100 ms silence buffer
        self.stream = sd.RawOutputStream(samplerate=AUDIO_RATE, channels=1, dtype="int16",
                                         callback=self._callback, latency="low")

    def set_active(self, on: bool):
        if on == self._active:
            return
        if on:
            self.clear()
            self.stream.start()
            self._active = True
        else:
            self.stream.stop()
            self._active = False
            self.clear()

    def feed(self, pcm: bytes):
        with self._lock:
            self._buf += pcm
            if len(self._buf) > self.MAX_BUFFER:
                del self._buf[:len(self._buf) - self.PREBUFFER]

    def clear(self):
        with self._lock:
            self._buf.clear()
            self._primed = False

    def _callback(self, outdata, frames, time_info, status):
        need = frames * 2
        if len(self._silence) < need:
            self._silence = bytes(need)
        with self._lock:
            if not self._primed and len(self._buf) < self.PREBUFFER:
                outdata[:] = self._silence[:need]
                return
            self._primed = True
            avail = min(need, len(self._buf))
            if avail:
                outdata[:avail] = self._buf[:avail]
                del self._buf[:avail]
            if avail < need:  # underrun: wait for a new prebuffer
                self._primed = False
                outdata[avail:need] = self._silence[:need - avail]

    def close(self):
        if self._active:
            self.stream.stop()
            self._active = False
        self.stream.close()


# --------------------------------------------------------------------------
# MP4 recorder: copies the camera's H.264/H.265 video, converts audio to AAC
# (runs entirely inside the camera's stream thread)
# --------------------------------------------------------------------------
class Recorder:
    def __init__(self, path: Path, in_video, in_audio):
        self.path = path
        # Fragmented MP4 writes moof/mdat fragments per keyframe so recordings remain
        # playable up to the last keyframe even if power fails or the app crashes.
        self.out = av.open(
            str(path), "w", format="mp4",
            options={"movflags": "frag_keyframe+empty_moov+default_base_moof", "flush_packets": "1"},
        )
        self.vout = self.out.add_stream_from_template(in_video)
        self.aout = None
        if in_audio is not None:
            self.aout = self.out.add_stream("aac", rate=AUDIO_RATE, layout="mono")
            self.resampler = av.AudioResampler(format="fltp", layout="mono", rate=AUDIO_RATE)
            self.fifo = av.AudioFifo()
        self.started = False   # True once the first keyframe has been written
        self.t0 = None         # first keyframe time, seconds
        self.samples = None    # audio samples written so far (= next audio pts)

        # Our own monotonic video timeline. RTSP timestamps from cameras are not
        # reliable: they may repeat, step backwards, or jump ahead. Tapo cameras
        # (e.g. C230) jump ~0.4 s forward every ~1.4 s even though no frames are
        # missing, which stretched 43 s of video to 61 s and left the (correct,
        # sample-counted) audio running out of sync and ending early.
        # So any unusual step is checked against the real time between packet
        # arrivals, and the smaller of the two is used.
        self.tb = float(in_video.time_base)
        rate = in_video.average_rate or in_video.guessed_rate or 25
        self.frame_dur = max(1, round(1 / (float(rate) * self.tb)))
        self.last_in_dts = None
        self.last_out_dts = None
        self.last_arrival = None
        self.errors = 0        # consecutive mux errors

    def video_packet(self, pkt, arrival: float | None = None):
        """arrival: time.monotonic() when the packet was received."""
        if arrival is None:
            arrival = time.monotonic()
        if pkt.size == 0:
            return
        if pkt.pts is None and pkt.dts is None:
            if self.last_in_dts is None:
                return
            pkt.dts = self.last_in_dts + self.frame_dur
        pts = pkt.pts if pkt.pts is not None else pkt.dts
        dts = pkt.dts if pkt.dts is not None else pts

        if not self.started:
            if not pkt.is_keyframe:      # a file must start on a keyframe to be playable
                return
            self.started = True
            self.t0 = float(pts * pkt.time_base)
            out_dts = 0
        else:
            delta = dts - self.last_in_dts
            if delta <= 0:
                delta = self.frame_dur   # repeated/backward timestamp: next frame
            elif delta > self.frame_dur * 3:
                # Big step: a real gap (frames lost) shows up in arrival time too;
                # a bogus timestamp jump doesn't.
                wall = round((arrival - self.last_arrival) / self.tb)
                delta = max(self.frame_dur, min(delta, wall))
            else:
                # track the real frame interval (cameras vary fps with light levels)
                self.frame_dur = max(1, round(self.frame_dur * 0.95 + delta * 0.05))
            out_dts = self.last_out_dts + delta
        self.last_in_dts = dts
        self.last_out_dts = out_dts
        self.last_arrival = arrival

        pkt.dts = out_dts
        pkt.pts = out_dts + max(0, pts - dts)  # keep B-frame reordering, never pts < dts
        pkt.stream = self.vout
        self._mux(pkt)

    def _mux(self, pkt):
        try:
            self.out.mux(pkt)
            self.errors = 0
        except Exception as e:
            # Skip a bad packet rather than ending the recording; give up only
            # if muxing keeps failing.
            if self.errors == 0:
                log.warning("Skipped packet in %s: %s", self.path.name, e)
            self.errors += 1
            if self.errors >= 50:
                raise

    def audio_frame(self, frame):
        if self.aout is None or self.t0 is None:
            return
        if self.samples is None:
            t = float(frame.pts * frame.time_base) - self.t0 if frame.pts is not None else 0.0
            if t < -0.05:                # audio from before the first video keyframe
                return
            self.samples = int(max(0.0, t) * AUDIO_RATE)
        for rf in self.resampler.resample(frame):
            rf.pts = None
            self.fifo.write(rf)
        self._drain(1024)

    def _drain(self, size):
        while self.fifo.samples >= size:
            f = self.fifo.read(size)
            self._encode(f)

    def _encode(self, f):
        f.pts = self.samples
        f.time_base = Fraction(1, AUDIO_RATE)
        self.samples += f.samples
        for p in self.aout.encode(f):
            self._mux(p)

    def close(self):
        try:
            if self.aout is not None and self.samples is not None:
                if self.fifo.samples:
                    self._encode(self.fifo.read())
                for p in self.aout.encode(None):
                    self._mux(p)
        finally:
            self.out.close()
        if not self.started:  # never got a keyframe: don't leave an empty file
            self.path.unlink(missing_ok=True)


# --------------------------------------------------------------------------
# Streaming worker: one connection, keeps only the newest video frame
# --------------------------------------------------------------------------
class StreamWorker(threading.Thread):
    def __init__(self, cam: dict, app: "TapoViewerApp"):
        super().__init__(daemon=True)
        self.cam, self.app = cam, app
        self.url = rtsp_url(cam)
        self._lock = threading.Lock()
        self._frame = None
        self._halt = threading.Event()
        self.status = "Connecting…"
        self.fps = 0.0
        self.has_audio = None      # unknown until connected
        self.audio_on = False      # set by the UI
        self.want_record = False   # set by the UI
        self.visible = True        # False when minimized or another tile is focused
        self._pending = []         # packets not decoded yet while hidden (worker thread only)
        self._frame_wanted = threading.Event()
        self._frame_ready = threading.Condition()
        self._frames_served = 0
        self.recorder: Recorder | None = None
        self.rec_started = 0.0     # time.monotonic() when current recording began
        self.last_error = ""

    # ---- recording control (called inside the thread) ----
    def _sync_recorder(self, v, a):
        if self.want_record and self.recorder is None:
            RECORD_DIR.mkdir(parents=True, exist_ok=True)
            stem = f"{safe_name(self.cam['name'])}_{datetime.now():%Y%m%d_%H%M%S}"
            path = _unique_path(RECORD_DIR, stem, "mp4")
            try:
                rec = Recorder(path, v, a)
                # Set rec_started before exposing recorder to the UI thread.
                self.rec_started = time.monotonic()
                self.recorder = rec
                self.app.post_status(f"Recording {self.cam['name']} → {path}")
            except Exception as e:
                self.want_record = False
                self.app.post_status(f"Could not start recording: {e}")
        elif not self.want_record and self.recorder is not None:
            self._close_recorder()

    def _close_recorder(self):
        rec, self.recorder = self.recorder, None
        if rec is None:
            return
        try:
            rec.close()
            if rec.path.exists():
                self.app.post_status(f"Saved recording: {rec.path}")
        except Exception as e:
            self.app.post_status(f"Recording error: {e}")

    def _record_safely(self, fn, *args):
        try:
            fn(*args)
        except Exception as e:
            # Persistent failure: finish this file; a fresh one starts on the next
            # packet because want_record stays on (only the user turns it off).
            log.exception("%s: recording error", self.cam["name"])
            self.app.post_status(f"Recording problem ({self.cam['name']}): {e} – starting a new file")
            self._close_recorder()

    def _decode(self, pkt):
        """Decode, tolerating corrupt packets (common on Wi-Fi) instead of reconnecting."""
        try:
            return pkt.decode()
        except av.error.InvalidDataError:
            return []

    # ---- saving CPU while hidden ----
    # Video frames build on each other, so skipping some would damage the following ones
    # until the next keyframe (2 s on a C230). Instead, the packets since the last keyframe
    # are kept and decoded only when a picture is needed: an alert, a snapshot, or the
    # camera being shown again. That picture is then current and undamaged.
    MAX_PENDING = 300

    def _hold(self, pkt):
        if pkt.size == 0:
            return
        if pkt.is_keyframe:
            self._pending.clear()
        copy = av.Packet(bytes(pkt))  # the recorder modifies the original
        copy.pts, copy.dts, copy.time_base = pkt.pts, pkt.dts, pkt.time_base
        copy.is_keyframe = pkt.is_keyframe
        self._pending.append(copy)

    def _catch_up(self, codec):
        """Decode the held packets and publish only the newest picture."""
        pending, self._pending = self._pending, []
        newest = None
        for pkt in pending:
            try:
                for newest in codec.decode(pkt):
                    pass
            except av.error.InvalidDataError:
                pass
        if newest is not None:
            with self._lock:
                self._frame = newest

    def fresh_frame(self, timeout=3.0):
        """The current picture, even while hidden. Waits, so don't call it from the UI thread."""
        if not self.visible and self.status == "Live":
            with self._frame_ready:
                served = self._frames_served
                self._frame_wanted.set()
                self._frame_ready.wait_for(lambda: self._frames_served != served, timeout)
        return self.latest()

    def run(self):
        backoff = 2
        while not self._halt.is_set():
            self.status = "Connecting…"
            try:
                container = open_stream(self.url)
            except Exception as e:
                self.last_error = redact(e)
                self.status = f"Cannot connect – retrying in {backoff}s"
                self._halt.wait(backoff)
                backoff = min(backoff * 2, 30)
                continue

            try:
                if not container.streams.video:
                    raise RuntimeError("no video stream")
                v = container.streams.video[0]
                v.thread_type = "AUTO"
                v.thread_count = 2  # avoid spawning N*cpu_count threads across camera grids
                a = container.streams.audio[0] if container.streams.audio else None
                self.has_audio = a is not None
                play_resampler = None
                self._pending = []
                hidden = False
                backoff = 2
                self.status = "Live"
                frames, t0 = 0, time.monotonic()

                for pkt in container.demux(*(s for s in (v, a) if s is not None)):
                    arrival = time.monotonic()
                    if self._halt.is_set():
                        break
                    self._sync_recorder(v, a)
                    rec = self.recorder

                    if pkt.stream is v:
                        if self.visible:
                            if hidden:
                                hidden = False
                                self._catch_up(v.codec_context)
                                frames, t0 = 0, arrival
                            for fr in self._decode(pkt):
                                with self._lock:
                                    self._frame = fr
                                frames += 1
                            if (dt := arrival - t0) >= 1.0:
                                self.fps, frames, t0 = frames / dt, 0, arrival
                        else:
                            hidden = True
                            self.fps = 0.0
                            self._hold(pkt)
                            if self._frame_wanted.is_set() or len(self._pending) >= self.MAX_PENDING:
                                self._catch_up(v.codec_context)
                        if self._frame_wanted.is_set():
                            self._frame_wanted.clear()
                            with self._frame_ready:
                                self._frames_served += 1
                                self._frame_ready.notify_all()
                        if rec:
                            self._record_safely(rec.video_packet, pkt, arrival)
                    else:
                        player = self.app.audio_player
                        want_audio = self.audio_on and player is not None
                        if want_audio or rec:
                            for fr in self._decode(pkt):
                                if want_audio:
                                    if play_resampler is None:
                                        play_resampler = av.AudioResampler(
                                            format="s16", layout="mono", rate=AUDIO_RATE
                                        )
                                    for r in play_resampler.resample(fr):
                                        player.feed(bytes(r.planes[0])[:r.samples * 2])
                                if rec:
                                    self._record_safely(rec.audio_frame, fr)
                if not self._halt.is_set():
                    self.status = "Stream ended – reconnecting"
            except Exception as e:
                self.last_error = redact(e)
                self.status = "Stream lost – reconnecting"
                log.warning("%s: stream lost: %s", self.cam["name"], e)
            finally:
                # Finalize the file on disconnect; a new one starts on reconnect if still recording.
                self._close_recorder()
                container.close()
            self._halt.wait(1)
        self._close_recorder()

    def latest(self):
        with self._lock:
            return self._frame

    def stop(self):
        self.want_record = False
        self._halt.set()


# --------------------------------------------------------------------------
# One video tile in the grid
# --------------------------------------------------------------------------
BAR_BG, BAR_FG = "#1e1e1e", "#ddd"


def bar_button(parent, text, command):
    return tk.Button(parent, text=text, command=command, relief="flat", bd=0, padx=8,
                     bg="#2d2d2d", fg=BAR_FG, activebackground="#3d3d3d", activeforeground="white",
                     font=("Segoe UI", 9), cursor="hand2")


class CameraTile(tk.Frame):
    def __init__(self, master, cam: dict, app: "TapoViewerApp"):
        super().__init__(master, bg="#111", highlightthickness=1, highlightbackground="#333")
        self.cam, self.app = cam, app
        self.worker = StreamWorker(cam, app)
        self.worker.start()
        self._photo: ImageTk.PhotoImage | None = None
        self._photo_size = (0, 0)
        self._last_frame = None
        self._last_size = (0, 0)
        self._last_label = (None, None)
        self._last_btn_state = None
        self._last_canvas_text = None
        self._showing_image = False
        self._reformatter = av.video.reformatter.VideoReformatter()

        self.canvas = tk.Canvas(self, bg="black", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self._img_id = self.canvas.create_image(0, 0, anchor="center", state="hidden")
        self._txt_id = self.canvas.create_text(0, 0, text="", fill="#888", font=("Segoe UI", 11))

        bar = tk.Frame(self, bg=BAR_BG)
        bar.pack(fill="x")
        self.label = tk.Label(bar, anchor="w", bg=BAR_BG, fg=BAR_FG, font=("Segoe UI", 9))
        self.label.pack(side="left", fill="x", expand=True)
        self.rec_btn = bar_button(bar, "⏺ Record", self.toggle_record)
        self.rec_btn.pack(side="right", padx=(2, 4), pady=2)
        self.sound_btn = bar_button(bar, "🔇 Sound", lambda: app.toggle_audio(self))
        self.sound_btn.pack(side="right", padx=2, pady=2)
        self.alert_btn = bar_button(bar, "🔕 Alerts", self.toggle_alerts)
        self.alert_btn.pack(side="right", padx=2, pady=2)
        self.listener: MotionListener | None = None
        if cam.get("alerts"):
            self._start_alerts()

        for w in (self.canvas, self.label):
            w.bind("<Double-Button-1>", lambda e: app.toggle_focus(self))
            w.bind("<Button-3>", self._context_menu)

    @property
    def recording(self):
        return self.worker.want_record

    def toggle_record(self):
        self.set_recording(not self.recording)

    def set_recording(self, on: bool):
        self.worker.want_record = on
        self.update_buttons()

    # ---- motion alerts ----
    @property
    def alerting(self):
        return self.listener is not None

    def toggle_alerts(self):
        if self.alerting:
            self.listener.stop()
            self.listener = None
        elif not self._start_alerts():
            return
        self.cam["alerts"] = self.alerting  # remembered for the next start
        save_cameras(self.app.cameras)
        self.update_buttons()

    def _start_alerts(self) -> bool:
        if not self.app.ensure_notifier():
            return False
        self.listener = MotionListener(self.cam, self._on_motion, self._on_alert_health)
        self.listener.start()
        return True

    def _on_motion(self):  # listener thread
        name, image = self.cam["name"], None
        try:
            frame = self.worker.fresh_frame() if self.worker.status == "Live" else None
            if frame is not None:
                tw = 728
                th = max(2, round(frame.height * tw / frame.width)) & ~1
                pil_img = frame.reformat(width=tw, height=th, format="rgb24").to_image()
                buf = io.BytesIO()
                pil_img.save(buf, format="JPEG", quality=85)
                image = self.app.notifier.save_image(safe_name(name), buf.getvalue())
        except Exception:  # never lose the alert because of its picture
            log.exception("%s: no picture for the motion alert", name)
        self.app.notify(f"Motion: {name}", f"Movement detected at {datetime.now():%H:%M:%S}", image)

    def _on_alert_health(self, ok: bool, reason: str):  # listener thread
        name = self.cam["name"]
        if ok:
            self.app.notify(f"Motion alerts working again: {name}", "The app can reach the camera's motion detector.")
        else:
            self.app.notify(f"⚠ Motion alerts NOT working: {name}",
                            "You won't be told about movement until this is fixed. Still trying to reconnect.")

    def update_buttons(self):
        alert_state = None if not self.alerting else self.listener.state
        state = (alert_state, self.recording, self.worker.has_audio, self.worker.audio_on)
        if state == self._last_btn_state:
            return
        self._last_btn_state = state

        if alert_state is None:
            self.alert_btn.config(text="🔕 Alerts", bg="#2d2d2d")
        elif alert_state == "ok":
            self.alert_btn.config(text="🔔 Alerts on", bg="#1f6f3f")
        elif alert_state == "connecting":
            self.alert_btn.config(text="🔔 Connecting…", bg="#8a6d1a")
        else:
            self.alert_btn.config(text="⚠ Alerts not working", bg="#b3261e")
        if self.recording:
            self.rec_btn.config(text="⏹ Stop", bg="#b3261e", activebackground="#d0342c")
        else:
            self.rec_btn.config(text="⏺ Record", bg="#2d2d2d", activebackground="#3d3d3d")
        if self.worker.has_audio is False:
            self.sound_btn.config(text="No audio", state="disabled")
        else:
            self.sound_btn.config(state="normal",
                                  text="🔊 Sound" if self.worker.audio_on else "🔇 Sound",
                                  bg="#1f6f3f" if self.worker.audio_on else "#2d2d2d")

    def _context_menu(self, event):
        m = tk.Menu(self, tearoff=0)
        m.add_command(label="Snapshot", command=self.snapshot)
        m.add_command(label="Stop recording" if self.recording else "Start recording",
                      command=self.toggle_record)
        m.add_command(label="Sound off" if self.worker.audio_on else "Sound on",
                      command=lambda: self.app.toggle_audio(self))
        m.add_command(label="Motion alerts off" if self.alerting else "Motion alerts on",
                      command=self.toggle_alerts)
        m.add_command(label="Focus / unfocus  (double-click)", command=lambda: self.app.toggle_focus(self))
        m.add_separator()
        m.add_command(label="Open recordings folder", command=self.app.open_recordings)
        m.add_command(label="Edit camera…", command=lambda: self.app.edit_camera(self.cam))
        m.add_command(label="Remove camera", command=lambda: self.app.remove_camera(self.cam))
        m.tk_popup(event.x_root, event.y_root)

    def refresh(self):
        frame = self.worker.latest()
        w, h = self.canvas.winfo_width(), self.canvas.winfo_height()
        status = self.worker.status
        if status == "Live":
            status = f"Live  {self.worker.fps:4.1f} fps"
        rec_active = self.worker.recorder is not None
        if rec_active:
            secs = max(0, int(time.monotonic() - self.worker.rec_started))
            status += f"   ● REC {secs // 3600:d}:{secs // 60 % 60:02d}:{secs % 60:02d}"
        label_state = (f"  {self.cam['name']}   ·   {status}", "#ff6b6b" if rec_active else BAR_FG)
        if label_state != self._last_label:
            self.label.config(text=label_state[0], fg=label_state[1])
            self._last_label = label_state
        self.update_buttons()

        if frame is None or w < 10 or h < 10:
            if self._showing_image:
                self.canvas.itemconfigure(self._img_id, state="hidden")
                self.canvas.itemconfigure(self._txt_id, state="normal")
                self._showing_image = False
            if (w, h) != self._last_size:
                self.canvas.coords(self._txt_id, w // 2, h // 2)
                self._last_size = (w, h)
            if self.worker.status != self._last_canvas_text:
                self.canvas.itemconfigure(self._txt_id, text=self.worker.status)
                self._last_canvas_text = self.worker.status
            return

        if frame is self._last_frame and (w, h) == self._last_size and self._showing_image:
            return

        scale = min(w / frame.width, h / frame.height)
        nw, nh = max(2, int(frame.width * scale)) & ~1, max(2, int(frame.height * scale)) & ~1
        pil_img = self._reformatter.reformat(frame, width=nw, height=nh, format="rgb24").to_image()
        if self._photo is None or self._photo_size != (nw, nh):
            self._photo = ImageTk.PhotoImage(pil_img)
            self._photo_size = (nw, nh)
            self.canvas.itemconfigure(self._img_id, image=self._photo)
        else:
            self._photo.paste(pil_img)
        if (w, h) != self._last_size or not self._showing_image:
            self.canvas.coords(self._img_id, w // 2, h // 2)
        if not self._showing_image:
            self.canvas.itemconfigure(self._txt_id, state="hidden")
            self.canvas.itemconfigure(self._img_id, state="normal")
            self._showing_image = True
        self._last_frame = frame
        self._last_size = (w, h)

    def snapshot(self, quiet: bool = False):
        worker, cam_name = self.worker, self.cam["name"]
        if worker.latest() is None:
            if not quiet:
                messagebox.showinfo(APP_NAME, "No frame available yet.")
            return

        def _save():
            try:
                frame = worker.fresh_frame()
                SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
                stem = f"{safe_name(cam_name)}_{datetime.now():%Y%m%d_%H%M%S}"
                path = _unique_path(SNAPSHOT_DIR, stem, "jpg")
                frame.to_image().save(path, format="JPEG", quality=92)
                self.app.post_status(f"Snapshot saved: {path}")
            except Exception as e:
                log.exception("%s: snapshot failed", cam_name)
                self.app.post_status(f"Snapshot failed ({cam_name}): {e}")

        threading.Thread(target=_save, daemon=True, name=f"snapshot-{safe_name(cam_name)}").start()

    def close(self):
        self.worker.stop()
        if self.listener:
            self.listener.stop()
        self.destroy()


# --------------------------------------------------------------------------
# Add / edit dialog
# --------------------------------------------------------------------------
class CameraDialog(tk.Toplevel):
    def __init__(self, master, cam: dict | None = None):
        super().__init__(master)
        self.title("Edit camera" if cam else "Add camera")
        self.resizable(False, False)
        self.transient(master)
        self.result = None
        self._testing = False
        cam = cam or {}

        self.vars = {
            "name": tk.StringVar(value=cam.get("name", "")),
            "ip": tk.StringVar(value=cam.get("ip", "")),
            "port": tk.StringVar(value=str(cam.get("port", 554))),
            "username": tk.StringVar(value=cam.get("username", "")),
            "password": tk.StringVar(value=cam.get("password", "")),
            "quality": tk.StringVar(value=cam.get("quality", "HD")),
            "custom_url": tk.StringVar(value=cam.get("custom_url", "")),
        }

        f = ttk.Frame(self, padding=14)
        f.pack(fill="both", expand=True)
        rows = [
            ("Name", "name", {}),
            ("Camera IP", "ip", {}),
            ("RTSP port", "port", {}),
            ("Camera account user", "username", {}),
            ("Camera account password", "password", {"show": "•"}),
        ]
        for r, (label, key, kw) in enumerate(rows):
            ttk.Label(f, text=label).grid(row=r, column=0, sticky="w", pady=3)
            e = ttk.Entry(f, textvariable=self.vars[key], width=34, **kw)
            e.grid(row=r, column=1, sticky="ew", pady=3)
            if r == 0:
                e.focus_set()

        r = len(rows)
        ttk.Label(f, text="Quality").grid(row=r, column=0, sticky="w", pady=3)
        q = ttk.Frame(f)
        q.grid(row=r, column=1, sticky="w")
        ttk.Radiobutton(q, text="HD (stream1)", value="HD", variable=self.vars["quality"]).pack(side="left")
        ttk.Radiobutton(q, text="SD (stream2)", value="SD", variable=self.vars["quality"]).pack(side="left", padx=8)

        r += 1
        ttk.Label(f, text="Custom RTSP URL\n(optional, overrides above)").grid(row=r, column=0, sticky="w", pady=3)
        ttk.Entry(f, textvariable=self.vars["custom_url"], width=34).grid(row=r, column=1, sticky="ew", pady=3)

        r += 1
        hint = ("Create the camera account in the Tapo app:\n"
                "Camera → ⚙ Settings → Advanced Settings → Camera Account")
        ttk.Label(f, text=hint, foreground="#666").grid(row=r, column=0, columnspan=2, sticky="w", pady=(8, 4))

        r += 1
        b = ttk.Frame(f)
        b.grid(row=r, column=0, columnspan=2, sticky="e", pady=(8, 0))
        self._test_btn = ttk.Button(b, text="Test", command=self._test)
        self._test_btn.pack(side="left", padx=4)
        ttk.Button(b, text="Cancel", command=self.destroy).pack(side="left", padx=4)
        ttk.Button(b, text="Save", command=self._save).pack(side="left", padx=4)

        self.bind("<Return>", lambda e: self._save())
        self.bind("<Escape>", lambda e: self.destroy())
        self.grab_set()
        self.wait_window()

    def _collect(self) -> dict | None:
        d = {k: v.get().strip() for k, v in self.vars.items()}
        d["password"] = self.vars["password"].get()  # don't strip passwords
        if not d["custom_url"] and not d["ip"]:
            messagebox.showerror(APP_NAME, "Enter the camera IP (or a custom RTSP URL).", parent=self)
            return None
        if d["custom_url"]:
            if any(ch in d["custom_url"] for ch in "\r\n\x00"):
                messagebox.showerror(APP_NAME, "Custom URL contains invalid characters.", parent=self)
                return None
            try:
                u = urlparse(d["custom_url"])
                valid = u.scheme.lower() in ("rtsp", "rtsps") and bool(u.hostname)
            except ValueError:  # e.g. an unfinished IPv6 address
                valid = False
            if not valid:
                messagebox.showerror(APP_NAME, "Custom URL must start with rtsp:// or rtsps:// and include a host.",
                                     parent=self)
                return None
        elif any(ch.isspace() or ch in "/@\r\n\x00" for ch in d["ip"]):
            messagebox.showerror(APP_NAME, "Camera IP/hostname contains invalid characters.", parent=self)
            return None
        try:
            port = int(d["port"] or 554)
        except ValueError:
            messagebox.showerror(APP_NAME, "Port must be a number.", parent=self)
            return None
        if not 1 <= port <= 65535:
            messagebox.showerror(APP_NAME, "Port must be between 1 and 65535.", parent=self)
            return None
        d["port"] = port
        d["name"] = d["name"] or d["ip"] or "Camera"
        return d

    def _test(self):
        if self._testing:
            return
        d = self._collect()
        if not d:
            return
        self._testing = True
        self._test_btn.config(state="disabled", text="Testing…")
        self.config(cursor="watch")
        url = rtsp_url(d)

        def _probe():
            info, err = None, ""
            try:
                with open_stream(url) as c:
                    if not c.streams.video:
                        raise RuntimeError("no video stream")
                    v = c.streams.video[0]
                    next(c.decode(v))
                    info = f"{v.codec_context.name.upper()} {v.codec_context.width}×{v.codec_context.height}"
                    if c.streams.audio:
                        info += f", audio: {c.streams.audio[0].codec_context.name}"
                    else:
                        info += ", no audio"
            except Exception as e:
                err = redact(e)
            try:
                self.after(0, self._finish_test, info, err)
            except tk.TclError:
                pass

        threading.Thread(target=_probe, daemon=True, name="camera-test").start()

    def _finish_test(self, info: str | None, err: str):
        self._testing = False
        if not self.winfo_exists():
            return
        self._test_btn.config(state="normal", text="Test")
        self.config(cursor="")
        if info:
            messagebox.showinfo(APP_NAME, f"Connected successfully!\n\n{info}", parent=self)
        else:
            messagebox.showerror(
                APP_NAME,
                "Could not open the stream.\n\n"
                "• Check the IP address (Tapo app → camera → Device Info)\n"
                "• Use the Camera Account credentials, not your TP-Link ID\n"
                "• PC and camera must be on the same network\n\n"
                f"Details: {err}",
                parent=self)

    def _save(self):
        d = self._collect()
        if d:
            self.result = d
            self.destroy()


# --------------------------------------------------------------------------
# Main window
# --------------------------------------------------------------------------
class TapoViewerApp(tk.Tk):
    REFRESH_MS = 40          # ~25 fps UI refresh
    MINIMIZED_MS = 250       # reduced polling while minimized

    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1280x760")
        self.minsize(480, 320)
        self.configure(bg="#111")

        self.cameras = load_cameras()
        self.tiles: list[CameraTile] = []
        self.focused: CameraTile | None = None
        self.audio_player: AudioPlayer | None = None
        self._status_queue: queue.SimpleQueue[str] = queue.SimpleQueue()
        self._placeholder: tk.Label | None = None
        self._last_any_rec: bool | None = None
        self._keep_awake = None  # None, or why the PC is kept awake
        self.notifier: Notifier | None = None
        self._show_window = False  # set when a notification is clicked

        bar = ttk.Frame(self, padding=(6, 4))
        bar.pack(fill="x")
        ttk.Button(bar, text="＋ Add camera", command=self.add_camera).pack(side="left")
        ttk.Button(bar, text="Snapshot all", command=self.snapshot_all).pack(side="left", padx=6)
        self.rec_all_btn = ttk.Button(bar, text="⏺ Record all", command=self.toggle_record_all)
        self.rec_all_btn.pack(side="left")
        ttk.Button(bar, text="Recordings", command=self.open_recordings).pack(side="left", padx=6)
        ttk.Button(bar, text="Reconnect", command=self.rebuild).pack(side="left")
        ttk.Button(bar, text="Fullscreen (F11)", command=self.toggle_fullscreen).pack(side="left", padx=6)
        ttk.Label(bar, text="Double-click a camera to enlarge · Right-click for options",
                  foreground="#666").pack(side="right")

        self.grid_frame = tk.Frame(self, bg="#111")
        self.grid_frame.pack(fill="both", expand=True)

        self.status = ttk.Label(self, anchor="w", padding=(6, 2))
        self.status.pack(fill="x")

        self.bind("<F11>", lambda e: self.toggle_fullscreen())
        self.bind("<Escape>", lambda e: self._escape())
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self.rebuild()
        self.after(self.REFRESH_MS, self._tick)
        if not self.cameras:
            self.after(300, self.add_camera)

    # ---- layout ----
    def _show_placeholder(self):
        if self._placeholder is None:
            self._placeholder = tk.Label(
                self.grid_frame,
                text="No cameras yet.\nClick “＋ Add camera” to get started.",
                bg="#111", fg="#888", font=("Segoe UI", 14),
            )
            self._placeholder.place(relx=.5, rely=.5, anchor="c")

    def _clear_placeholder(self):
        if self._placeholder is not None:
            self._placeholder.destroy()
            self._placeholder = None

    def rebuild(self):
        self._stop_tiles(wait=True)
        self.focused = None
        self._clear_placeholder()
        for w in self.grid_frame.winfo_children():
            w.destroy()

        if not self.cameras:
            self._show_placeholder()
            self.set_status("")
            return

        self.tiles = [CameraTile(self.grid_frame, c, self) for c in self.cameras]
        self._layout()
        self.set_status(f"{len(self.tiles)} camera(s)")

    def _stop_tile_list(self, tiles: list[CameraTile], wait: bool):
        workers = [t.worker for t in tiles]
        listeners = [t.listener for t in tiles if t.listener]
        had_audio = any(t.worker.audio_on for t in tiles)
        for t in tiles:
            t.close()
        if wait:  # give recorders time to finalize their MP4 files (shared deadline)
            w_deadline = time.monotonic() + 6
            for w in workers:
                w.join(timeout=max(0, w_deadline - time.monotonic()))
            l_deadline = time.monotonic() + 3  # let the listeners unsubscribe from the cameras
            for li in listeners:
                li.join(timeout=max(0, l_deadline - time.monotonic()))
        if had_audio and self.audio_player:
            self.audio_player.set_active(False)

    def _stop_tiles(self, wait: bool):
        tiles, self.tiles = self.tiles, []
        self._stop_tile_list(tiles, wait=wait)

    def _layout(self):
        for t in self.tiles:
            t.grid_forget()
        for i in range(10):
            self.grid_frame.rowconfigure(i, weight=0, uniform="")
            self.grid_frame.columnconfigure(i, weight=0, uniform="")

        shown = [self.focused] if self.focused else self.tiles
        n = len(shown)
        if n == 0:
            return
        cols = max(1, int(n ** 0.5 + 0.999))
        rows = (n + cols - 1) // cols
        for i, t in enumerate(shown):
            t.grid(row=i // cols, column=i % cols, sticky="nsew", padx=1, pady=1)
        for r in range(rows):
            self.grid_frame.rowconfigure(r, weight=1, uniform="r")
        for c in range(cols):
            self.grid_frame.columnconfigure(c, weight=1, uniform="c")

    def toggle_focus(self, tile):
        self.focused = None if self.focused is tile else tile
        self._layout()

    def toggle_fullscreen(self):
        self.attributes("-fullscreen", not self.attributes("-fullscreen"))

    def _escape(self):
        if self.attributes("-fullscreen"):
            self.attributes("-fullscreen", False)
        elif self.focused:
            self.toggle_focus(self.focused)

    def _tick(self):
        minimized = (self.state() == "iconic")
        visible = [] if minimized else ([self.focused] if self.focused else self.tiles)
        vis_set = set(visible)
        for t in self.tiles:
            t.worker.visible = t in vis_set
        for t in visible:
            try:
                t.refresh()
            except tk.TclError:
                pass
        any_rec = any(t.recording for t in self.tiles)
        if any_rec != self._last_any_rec:
            self.rec_all_btn.config(text="⏹ Stop all recording" if any_rec else "⏺ Record all")
            self._last_any_rec = any_rec
        reason = " and ".join(w for w, on in (("recording", any_rec),
                                              ("motion alerts", any(t.alerting for t in self.tiles))) if on) or None
        if reason != self._keep_awake:
            self._update_keep_awake(reason)
        if self._show_window:
            self._show_window = False
            self._bring_to_front()
        latest_status = None
        while True:
            try:
                latest_status = self._status_queue.get_nowait()
            except queue.Empty:
                break
        if latest_status is not None:
            self.set_status(latest_status)
        self.after(self.MINIMIZED_MS if minimized else self.REFRESH_MS, self._tick)

    # ---- audio ----
    def toggle_audio(self, tile):
        if sd is None:
            messagebox.showerror(APP_NAME, "Sound is unavailable: the 'sounddevice' package is not installed.")
            return
        if self.audio_player is None:
            try:
                self.audio_player = AudioPlayer()
            except Exception as e:
                messagebox.showerror(APP_NAME, f"Could not open the speaker/headphones:\n{e}")
                return
        turn_on = not tile.worker.audio_on
        for t in self.tiles:  # only one camera audible at a time
            t.worker.audio_on = False
        self.audio_player.clear()
        try:
            self.audio_player.set_active(turn_on)
            tile.worker.audio_on = turn_on
        except Exception as e:  # e.g. the headphones were unplugged
            self.audio_player.close()
            self.audio_player = None  # opened again on the next click
            messagebox.showerror(APP_NAME, f"Could not open the speaker/headphones:\n{e}")
        for t in self.tiles:
            t.update_buttons()

    # ---- notifications ----
    def ensure_notifier(self) -> bool:
        if self.notifier is None:
            try:
                self.notifier = Notifier(APP_NAME, DATA_DIR / "alerts", self._notification_clicked)
            except Exception as e:
                log.exception("Notifications unavailable")
                messagebox.showerror(APP_NAME, f"Windows notifications are unavailable:\n{e}")
                return False
        if self.notifier.blocked():
            messagebox.showwarning(APP_NAME, "Notifications are turned off in Windows, so motion alerts won't be "
                                             "shown.\n\nTurn them on in Settings → System → Notifications.")
        return True

    def notify(self, title, text, image=None):
        """Thread-safe."""
        self.post_status(f"{title} – {text}")
        try:
            self.notifier.show(title, text, image)
        except Exception as e:
            log.exception("Could not show a notification")
            self.post_status(f"{title} (Windows couldn't show the notification: {e})")

    def _notification_clicked(self):  # Windows thread
        self._show_window = True

    def _bring_to_front(self):
        if self.state() == "iconic":
            self.deiconify()
        self.attributes("-topmost", True)
        self.lift()
        self.focus_force()
        self.after(300, lambda: self.attributes("-topmost", False))

    # ---- recording ----
    def toggle_record_all(self):
        on = not any(t.recording for t in self.tiles)
        for t in self.tiles:
            t.set_recording(on)

    def open_recordings(self):
        RECORD_DIR.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(RECORD_DIR)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(RECORD_DIR)])
        else:
            subprocess.Popen(["xdg-open", str(RECORD_DIR)])

    # ---- cameras ----
    def add_camera(self):
        d = CameraDialog(self).result
        if d:
            self.cameras.append(d)
            save_cameras(self.cameras)
            self._clear_placeholder()
            tile = CameraTile(self.grid_frame, d, self)
            self.tiles.append(tile)
            self._layout()
            self.set_status(f"{len(self.tiles)} camera(s)")

    def edit_camera(self, cam):
        d = CameraDialog(self, cam).result
        if d:
            idx = self.cameras.index(cam)
            updated = {**cam, **d}  # keep settings not in the dialog
            self.cameras[idx] = updated
            save_cameras(self.cameras)
            old_tile = self.tiles[idx]
            was_focused = self.focused is old_tile
            self._stop_tile_list([old_tile], wait=True)
            new_tile = CameraTile(self.grid_frame, updated, self)
            self.tiles[idx] = new_tile
            if was_focused:
                self.focused = new_tile
            self._layout()

    def remove_camera(self, cam):
        if messagebox.askyesno(APP_NAME, f"Remove “{cam['name']}”?"):
            idx = self.cameras.index(cam)
            self.cameras.pop(idx)
            save_cameras(self.cameras)
            tile = self.tiles.pop(idx)
            if self.focused is tile:
                self.focused = None
            self._stop_tile_list([tile], wait=True)
            if not self.tiles:
                self._show_placeholder()
                self.set_status("")
            else:
                self._layout()
                self.set_status(f"{len(self.tiles)} camera(s)")

    def snapshot_all(self):
        for t in self.tiles:
            t.snapshot(quiet=True)

    def set_status(self, text):
        self.status.config(text=redact(text))

    def post_status(self, text):
        """Thread-safe status update (picked up by the UI timer)."""
        safe_text = redact(text)
        log.info(safe_text)
        self._status_queue.put(safe_text)

    def _update_keep_awake(self, reason: str | None):
        ok = set_keep_awake(bool(reason))
        self._keep_awake = reason
        if reason:
            log.info("Automatic sleep %s (%s)", "blocked" if ok else "could NOT be blocked", reason)
            self.post_status(f"The PC won't go to sleep by itself: {reason} on"
                             if ok else "Warning: could not stop the PC from sleeping")
        else:
            log.info("Automatic sleep allowed again")

    def on_close(self):
        if any(t.recording for t in self.tiles):
            self.set_status("Finishing recordings…")
            self.update()
        self._stop_tiles(wait=True)  # recordings are finished before sleep is allowed again
        if self._keep_awake:
            self._update_keep_awake(None)
        if self.audio_player:
            self.audio_player.close()
        if self.notifier:
            self.notifier.close()
        self.destroy()


if __name__ == "__main__":
    if sys.platform == "win32":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # crisp on high-DPI screens
        except Exception:
            pass
    setup_logging()
    log.info("Starting %s (PyAV %s)", APP_NAME, av.__version__)
    TapoViewerApp().mainloop()
