"""
Motion alerts for Tapo Viewer.

MotionListener  asks the camera (ONVIF, port 2020 on Tapo) for its own motion events.
Notifier        shows Windows notifications.

Tapo quirk (seen on a C230, firmware 1.9.1): when there is nothing to report, the
camera drops the PullMessages connection instead of sending an empty reply. A dropped
pull therefore looks the same as a dead alert service, so the subscription is
renewed regularly as a separate health check, and the user is told if that fails.
"""

import base64
import ctypes
import hashlib
import http.client
import logging
import os
import socket
import sys
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse
from xml.sax.saxutils import escape

log = logging.getLogger("tapo_viewer")

EVT = "http://www.onvif.org/ver10/events/wsdl"
DEV = "http://www.onvif.org/ver10/device/wsdl"
WSNT = "http://docs.oasis-open.org/wsn/b-2"
MANAGER = "http://docs.oasis-open.org/wsn/bw-2/SubscriptionManager/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"


class OnvifError(Exception):
    pass


def _local(el) -> str:
    return el.tag.rsplit("}", 1)[-1]


def _find(root, name):
    return next((e for e in root.iter() if _local(e) == name), None)


def parse_motion(root) -> list[bool]:
    """Motion states in a PullMessages reply: True = moving, False = stopped."""
    out = []
    for msg in (e for e in root.iter() if _local(e) == "NotificationMessage"):
        topic = _find(msg, "Topic")
        if topic is None or "motion" not in (topic.text or "").lower():
            continue
        values = [e.get("Value", "").strip().lower() for e in msg.iter()
                  if _local(e) == "SimpleItem" and e.get("Name") in ("IsMotion", "State")]
        # If the value is missing, assume movement: a false alert beats a missed one.
        out.append(not values or any(v not in ("false", "0") for v in values))
    return out


def _format_host(host: str) -> str:
    host = host.strip()
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def _validate_token(value: str, name: str, forbid: str = "") -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() or ch in forbid for ch in value):
        raise OnvifError(f"invalid {name}")
    return value


class OnvifEvents:
    """Minimal ONVIF pull-point client."""

    LIFETIME = 120                 # seconds; renewed long before it runs out
    MAX_RESPONSE_BYTES = 512 * 1024  # cap XML response size against memory exhaustion

    def __init__(self, cam: dict):
        self.host, self.user, self.password = cam.get("ip", "").strip(), cam.get("username", ""), cam.get("password", "")
        if cam.get("custom_url"):
            u = urlparse(cam["custom_url"])
            if u.scheme.lower() not in ("rtsp", "rtsps") or not u.hostname:
                raise OnvifError("this camera has no network address")
            self.host = u.hostname
            if u.username:
                self.user, self.password = unquote(u.username), unquote(u.password or "")
        if not self.host:
            raise OnvifError("this camera has no network address")
        _validate_token(self.host, "camera host", forbid="/@")
        self.port = int(cam.get("onvif_port") or 2020)
        if not 1 <= self.port <= 65535:
            raise OnvifError("invalid ONVIF port")
        self.clock = timedelta(0)  # camera clock minus PC clock
        self.sub = None
        self._sock_lock = threading.Lock()
        self._sock: socket.socket | None = None

    def abort(self):
        """Interrupt any in-flight blocking socket operation immediately."""
        with self._sock_lock:
            sock = self._sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def _call(self, port, path, body, action, auth=True, timeout=8):
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise OnvifError("invalid ONVIF port")
        if not path or not path.startswith("/"):
            raise OnvifError("invalid ONVIF path")
        _validate_token(path, "ONVIF path")
        _validate_token(action, "SOAP action", forbid='"')

        host_hdr = _format_host(self.host)
        url = f"http://{host_hdr}:{port}{path}"
        head = ""
        if auth:
            nonce = os.urandom(16)
            created = self._time(0)
            digest = hashlib.sha1(nonce + created.encode() + self.password.encode()).digest()
            head = (f'<w:Security xmlns:w="{WSSE}" xmlns:u="{WSU}"><w:UsernameToken>'
                    f'<w:Username>{escape(self.user)}</w:Username>'
                    f'<w:Password Type="{DIGEST}">{base64.b64encode(digest).decode()}</w:Password>'
                    f'<w:Nonce>{base64.b64encode(nonce).decode()}</w:Nonce>'
                    f'<u:Created>{created}</u:Created></w:UsernameToken></w:Security>')
        head += f"<a:Action>{escape(action)}</a:Action><a:To>{escape(url)}</a:To>"
        data = ('<?xml version="1.0" encoding="UTF-8"?>'
                '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                f'xmlns:a="http://www.w3.org/2005/08/addressing"><s:Header>{head}</s:Header>'
                f'<s:Body>{body}</s:Body></s:Envelope>').encode()
        request = (f"POST {path} HTTP/1.1\r\nHost: {host_hdr}:{port}\r\n"
                   f'Content-Type: application/soap+xml; charset=utf-8; action="{action}"\r\n'
                   f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n").encode() + data
        with socket.create_connection((self.host, port), timeout) as c:
            with self._sock_lock:
                self._sock = c
            try:
                c.sendall(request)
                reply = http.client.HTTPResponse(c, method="POST")
                reply.begin()
                status = reply.status
                text = reply.read(self.MAX_RESPONSE_BYTES + 1)
            finally:
                with self._sock_lock:
                    if self._sock is c:
                        self._sock = None
        if len(text) > self.MAX_RESPONSE_BYTES:
            raise OnvifError("ONVIF response exceeded maximum size")
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            raise OnvifError(f"unexpected reply (HTTP {status})") from None
        if status != 200 or _find(root, "Fault") is not None:
            reason = _find(root, "Text")
            raise OnvifError((reason.text if reason is not None else None) or f"HTTP {status}")
        return root

    def _time(self, ahead):
        t = datetime.now(timezone.utc) + self.clock + timedelta(seconds=ahead)
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _port_path(address):
        # Keep only port and path: always talk to the address the user entered.
        raw = (address or "").strip()
        if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
            raise OnvifError("invalid ONVIF endpoint address")
        u = urlparse(raw)
        try:
            port = u.port or 80
        except ValueError:
            raise OnvifError("invalid ONVIF endpoint port") from None
        if not 1 <= port <= 65535:
            raise OnvifError("invalid ONVIF endpoint port")
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        if not path.startswith("/"):
            path = "/" + path
        _validate_token(path, "ONVIF endpoint path")
        return port, path

    def subscribe(self):
        self.sub = None
        dev = "/onvif/device_service"
        root = self._call(self.port, dev, f'<GetSystemDateAndTime xmlns="{DEV}"/>',
                          DEV + "/GetSystemDateAndTime", auth=False)
        utc = _find(root, "UTCDateTime")
        if utc is not None:  # logins are rejected if the clocks differ
            parts = [_find(utc, n) for n in ("Year", "Month", "Day", "Hour", "Minute", "Second")]
            if all(p is not None and p.text for p in parts):
                try:
                    f = [int(p.text.strip()) for p in parts]
                    self.clock = datetime(*f, tzinfo=timezone.utc) - datetime.now(timezone.utc)
                except ValueError:
                    log.debug("Ignoring malformed ONVIF UTCDateTime from %s", self.host)
        root = self._call(self.port, dev, f'<GetCapabilities xmlns="{DEV}"><Category>All</Category></GetCapabilities>',
                          DEV + "/GetCapabilities")
        events = _find(root, "Events")
        xaddr = _find(events, "XAddr") if events is not None else None
        if xaddr is None or not (xaddr.text or "").strip():
            raise OnvifError("this camera doesn't offer motion events")
        port, path = self._port_path(xaddr.text)
        root = self._call(port, path,
                          f'<CreatePullPointSubscription xmlns="{EVT}"><InitialTerminationTime>'
                          f'{self._time(self.LIFETIME)}</InitialTerminationTime></CreatePullPointSubscription>',
                          EVT + "/EventPortType/CreatePullPointSubscriptionRequest")
        ref = _find(root, "SubscriptionReference")
        address = _find(ref, "Address") if ref is not None else None
        if address is None or not (address.text or "").strip():
            raise OnvifError("the camera didn't accept the subscription")
        self.sub = self._port_path(address.text)

    def renew(self):
        self._call(*self.sub, f'<Renew xmlns="{WSNT}"><TerminationTime>{self._time(self.LIFETIME)}'
                              '</TerminationTime></Renew>', MANAGER + "RenewRequest")

    def pull(self) -> list[bool] | None:
        """Motion states, or None if the camera hung up (its way of saying 'nothing')."""
        try:
            return parse_motion(self._call(
                *self.sub, f'<PullMessages xmlns="{EVT}"><Timeout>PT2S</Timeout>'
                           '<MessageLimit>20</MessageLimit></PullMessages>',
                EVT + "/PullPointSubscription/PullMessagesRequest"))
        except (http.client.HTTPException, ConnectionError):
            return None

    def unsubscribe(self):
        if self.sub:
            try:
                self._call(*self.sub, f'<Unsubscribe xmlns="{WSNT}"/>', MANAGER + "UnsubscribeRequest", timeout=2)
            except Exception:
                pass  # it expires by itself
            self.sub = None


class MotionListener(threading.Thread):
    """Calls on_motion() when movement is reported (at most every COOLDOWN seconds) and
    on_health(ok, reason) when alerts stop working or recover."""

    COOLDOWN = 30      # seconds between notifications per camera
    RENEW_EVERY = 20   # health check
    LOST_AFTER = 45    # warn after this long without a successful health check
    RETRY = 5

    def __init__(self, cam: dict, on_motion, on_health):
        super().__init__(daemon=True, name=f"motion-{cam.get('name', '')}")
        self.cam, self.on_motion, self.on_health = cam, on_motion, on_health
        self.state = "connecting"  # connecting / ok / problem
        self._halt = threading.Event()
        self._client_lock = threading.Lock()
        self._client: OnvifEvents | None = None
        self._last_alert = None
        self._last_ok = time.monotonic()
        self._warned = False

    def _ok(self):
        self._last_ok = time.monotonic()
        self.state = "ok"
        if self._warned:
            self._warned = False
            self._notify(self.on_health, True, "")

    def _failed(self, error):
        if self._halt.is_set():
            return
        self.state = "problem"
        log.warning("%s: motion alerts: %s", self.cam.get("name"), error)
        if not self._warned and time.monotonic() - self._last_ok >= self.LOST_AFTER:
            self._warned = True
            self._notify(self.on_health, False, str(error))

    def _notify(self, fn, *args):
        if self._halt.is_set():
            return
        try:
            fn(*args)
        except Exception:
            log.exception("%s: could not show an alert", self.cam.get("name"))

    def _moved(self):
        now = time.monotonic()
        if self._last_alert is None or now - self._last_alert >= self.COOLDOWN:
            self._last_alert = now
            self._notify(self.on_motion)

    def run(self):
        while not self._halt.is_set():
            client = None
            try:
                client = OnvifEvents(self.cam)
                with self._client_lock:
                    self._client = client
                client.subscribe()
                self._ok()
                log.info("%s: listening for motion", self.cam.get("name"))
                renewed = time.monotonic()
                while not self._halt.is_set():
                    if time.monotonic() - renewed >= self.RENEW_EVERY:
                        client.renew()
                        renewed = time.monotonic()
                        self._ok()
                    states = client.pull()
                    if states is None:
                        self._halt.wait(1)
                    elif any(states):
                        self._moved()
                    elif not states:
                        self._halt.wait(0.2)  # never spin on instant empty replies
            except Exception as e:
                self._failed(e)
            finally:
                with self._client_lock:
                    self._client = None
                if client:
                    client.unsubscribe()
            self._halt.wait(self.RETRY)

    def stop(self):
        self._halt.set()
        with self._client_lock:
            client = self._client
        if client is not None:
            client.abort()


# --------------------------------------------------------------------------
# Windows notifications
# --------------------------------------------------------------------------
class Notifier:
    """All Windows notification calls run on one dedicated thread: the objects can't be
    shared between the UI thread and the camera threads."""

    APP_ID = "TapoViewer.MotionAlerts"
    KEEP_IMAGES = 20

    def __init__(self, app_name: str, image_dir: Path, on_click):
        """on_click() is called from a Windows thread. Raises if notifications are unavailable."""
        if sys.platform != "win32":
            raise RuntimeError("notifications need Windows")
        self.image_dir, self.on_click = image_dir, on_click
        self._img_lock = threading.Lock()
        self._closed = False
        self._live = []  # keep references, or clicks on older notifications are lost
        self._thread = ThreadPoolExecutor(1, "notifications",
                                          initializer=lambda: ctypes.windll.ole32.CoInitializeEx(None, 0))
        self._do(self._open, app_name)

    def _do(self, fn, *args):
        return self._thread.submit(fn, *args).result(timeout=10)

    def _open(self, app_name):
        import winreg
        from winrt.windows.data.xml.dom import XmlDocument
        from winrt.windows.ui.notifications import NotificationSetting, ToastNotification, ToastNotificationManager
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{self.APP_ID}") as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, app_name)
        self._xml, self._toast, self._setting = XmlDocument, ToastNotification, NotificationSetting
        self._notifier = ToastNotificationManager.create_toast_notifier_with_id(self.APP_ID)

    def blocked(self) -> bool:
        """True if notifications are switched off in Windows Settings."""
        try:
            return self._do(lambda: self._notifier.setting != self._setting.ENABLED)
        except Exception:
            return False  # unknown until the first notification has been shown

    @staticmethod
    def _safe_mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    def save_image(self, name: str, jpeg: bytes) -> Path:
        with self._img_lock:
            self.image_dir.mkdir(parents=True, exist_ok=True)
            path = self.image_dir / f"motion_{datetime.now():%Y%m%d_%H%M%S_%f}_{name}.jpg"
            path.write_bytes(jpeg)
            files = list(self.image_dir.glob("motion_*.jpg"))
            if len(files) > self.KEEP_IMAGES:
                old = sorted(files, key=self._safe_mtime)[:-self.KEEP_IMAGES]
                for p in old:
                    p.unlink(missing_ok=True)
            return path

    def show(self, title: str, text: str, image: Path | None = None):
        """Callable from any thread; raises if Windows refuses."""
        if self._closed:
            return
        self._do(self._show, title, text, image)

    def _show(self, title, text, image):
        pic = f'<image placement="hero" src="{escape(image.as_uri(), {chr(34): "&quot;"})}"/>' if image else ""
        doc = self._xml()
        doc.load_xml('<toast><visual><binding template="ToastGeneric">'
                     f"<text>{escape(title)}</text><text>{escape(text)}</text>{pic}"
                     "</binding></visual></toast>")
        toast = self._toast(doc)
        toast.add_activated(lambda *_: self.on_click())
        toast.add_failed(lambda _, e: log.error("Windows rejected a notification: %s", e.error_code))
        self._notifier.show(toast)
        self._live = (self._live + [toast])[-20:]

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self._thread.submit(ctypes.windll.ole32.CoUninitialize).result(timeout=2)
        except Exception:
            pass
        self._thread.shutdown(wait=False)
