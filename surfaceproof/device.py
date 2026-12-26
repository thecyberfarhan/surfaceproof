"""Talking to a device or emulator over adb, and the transport interface the
confirmer is written against.

The confirmer never shells out itself; it drives a :class:`Transport`. Two things
implement it: :class:`RealAdb` here, which runs ``adb`` against a device the user
pointed the tool at, and the testbed's ``FakeDevice``, which answers the same calls
by modelling the shipped vulnerable app so the confirm logic can be tested without
a device. Each call returns a :class:`ProbeResult` -- did the probe run, was it
denied, what landed in the foreground, what rows or bytes came back, and which
logcat lines appeared after our marker -- and the confirmer turns that into a
verdict.

A note on honesty: ``adb shell`` runs as the ``shell`` user, which already holds
some permissions a random third-party app would not. The tool reports what it can
observe (a component reached, data returned, a denial) and leans on returned data
and reflected attacker input for its CONFIRMED verdicts, never on a bare exit code;
read_me and the README spell out the limits.
"""
import shlex
import subprocess


class ProbeResult:
    def __init__(self, ran=False, started=False, denied=False, denial_reason="",
                 foreground=None, rows=None, data=None, logcat=None, raw="", error=None):
        self.ran = ran                  # we got a real answer (not a transport error)
        self.started = started          # component launched / broadcast delivered / query ran
        self.denied = denied            # SecurityException / Permission Denial seen
        self.denial_reason = denial_reason
        self.foreground = foreground    # focused component after an activity launch
        self.rows = rows                # provider query rows (list[dict]) or None
        self.data = data                # provider/openFile bytes-as-text or None
        self.logcat = logcat or []      # lines observed after the marker
        self.raw = raw
        self.error = error

    def __repr__(self):
        return (f"<ProbeResult ran={self.ran} started={self.started} denied={self.denied} "
                f"rows={self.rows and len(self.rows)} data={bool(self.data)}>")


class Transport:
    """The interface the confirmer uses. Methods return a :class:`ProbeResult`."""

    package = None

    def marker(self):
        """Drop a delimiter in the log and return it, so logcat reads are scoped."""
        raise NotImplementedError

    def start_activity(self, component, action=None, data_uri=None, extras=None, flags=None):
        raise NotImplementedError

    def send_broadcast(self, component, action=None, extras=None):
        raise NotImplementedError

    def start_service(self, component, action=None, extras=None):
        raise NotImplementedError

    def query_provider(self, uri, projection=None):
        raise NotImplementedError

    def read_provider(self, uri):
        raise NotImplementedError

    def insert_provider(self, uri, values):
        raise NotImplementedError

    def describe(self):
        return "transport"


DENY_MARKERS = ("Permission Denial", "SecurityException", "requires permission",
                "not exported", "java.lang.SecurityException")


def _denied(text):
    for m in DENY_MARKERS:
        if m in text:
            return True, m
    return False, ""


class RealAdb(Transport):
    """Drives a real device/emulator through the adb command line."""

    def __init__(self, serial=None, package=None, timeout=20, adb="adb"):
        self.serial = serial
        self.package = package
        self.timeout = timeout
        self.adb = adb
        self._n = 0

    # -- command plumbing ---------------------------------------------------
    def _base(self):
        return [self.adb] + (["-s", self.serial] if self.serial else [])

    def _shell(self, device_cmd):
        """Run a shell command on the device; return (stdout, stderr, rc)."""
        argv = self._base() + ["shell", device_cmd]
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout)
            return p.stdout, p.stderr, p.returncode
        except (OSError, subprocess.SubprocessError) as e:
            return "", f"__error__ {e}", -1

    @staticmethod
    def _extras_args(extras):
        out = []
        for k, v in (extras or {}).items():
            out += ["--es", shlex.quote(str(k)), shlex.quote(str(v))]
        return out

    def marker(self):
        self._n += 1
        m = f"SURFACEPROOF-{self._n}"
        self._shell(f"log -t surfaceproof {m}")
        self._marker = m
        return m

    def _logcat_since(self, marker):
        out, _, _ = self._shell("logcat -d -v brief")
        if not out:
            return []
        lines, seen = [], False
        for ln in out.splitlines():
            if marker in ln:
                seen = True
                continue
            if seen:
                lines.append(ln)
        return lines or out.splitlines()[-40:]

    def _focus(self):
        out, _, _ = self._shell("dumpsys activity activities | grep -E 'mResumedActivity|mCurrentFocus'")
        return out.strip()

    # -- probes -------------------------------------------------------------
    def start_activity(self, component, action=None, data_uri=None, extras=None, flags=None):
        m = self.marker()
        cmd = ["am", "start", "-n", shlex.quote(component)]
        if action:
            cmd += ["-a", shlex.quote(action)]
        if data_uri:
            cmd += ["-d", shlex.quote(data_uri)]
        cmd += self._extras_args(extras)
        if flags:
            cmd += ["-f", str(flags)]
        out, err, rc = self._shell(" ".join(cmd))
        text = out + err
        den, reason = _denied(text)
        if "__error__" in err and rc == -1:
            return ProbeResult(ran=False, error=err, raw=text)
        return ProbeResult(ran=True, started=not den and "Error:" not in text,
                           denied=den, denial_reason=reason,
                           foreground=self._focus(), logcat=self._logcat_since(m), raw=text)

    def _am(self, verb, component, action, extras):
        m = self.marker()
        cmd = ["am", verb, "-n", shlex.quote(component)]
        if action:
            cmd += ["-a", shlex.quote(action)]
        cmd += self._extras_args(extras)
        out, err, rc = self._shell(" ".join(cmd))
        text = out + err
        den, reason = _denied(text)
        if rc == -1 and "__error__" in err:
            return ProbeResult(ran=False, error=err, raw=text)
        return ProbeResult(ran=True, started=not den and "Error:" not in text,
                           denied=den, denial_reason=reason,
                           logcat=self._logcat_since(m), raw=text)

    def send_broadcast(self, component, action=None, extras=None):
        return self._am("broadcast", component, action, extras)

    def start_service(self, component, action=None, extras=None):
        return self._am("startservice", component, action, extras)

    def query_provider(self, uri, projection=None):
        m = self.marker()
        out, err, rc = self._shell(f"content query --uri {shlex.quote(uri)}")
        text = out + err
        den, reason = _denied(text)
        if den:
            return ProbeResult(ran=True, denied=True, denial_reason=reason, raw=text)
        if "No result found" in out:
            return ProbeResult(ran=True, started=True, rows=[], raw=text,
                               logcat=self._logcat_since(m))
        rows = _parse_content_rows(out)
        return ProbeResult(ran=True, started=True, rows=rows, raw=text,
                           logcat=self._logcat_since(m))

    def read_provider(self, uri):
        out, err, rc = self._shell(f"content read --uri {shlex.quote(uri)}")
        text = err
        den, reason = _denied(text)
        if den:
            return ProbeResult(ran=True, denied=True, denial_reason=reason, raw=text)
        if rc == -1 and "__error__" in err:
            return ProbeResult(ran=False, error=err, raw=text)
        return ProbeResult(ran=True, started=bool(out), data=out, raw=out[:400])

    def insert_provider(self, uri, values):
        binds = []
        for k, v in (values or {}).items():
            binds += ["--bind", shlex.quote(f"{k}:s:{v}")]
        out, err, rc = self._shell(
            f"content insert --uri {shlex.quote(uri)} " + " ".join(binds))
        text = out + err
        den, reason = _denied(text)
        return ProbeResult(ran=rc != -1, started=not den and "Error:" not in text,
                           denied=den, denial_reason=reason, raw=text)

    def describe(self):
        return f"adb device {self.serial or '(default)'}"


def _parse_content_rows(out):
    rows = []
    for ln in out.splitlines():
        ln = ln.strip()
        if not ln.startswith("Row:"):
            continue
        _, _, rest = ln.partition(" ")
        _, _, pairs = rest.partition(" ")
        row = {}
        for part in pairs.split(", "):
            k, sep, v = part.partition("=")
            if sep:
                row[k.strip()] = v.strip()
        rows.append(row)
    return rows


def probe_key(method, primary, secondary=None):
    """A stable key for a probe, so a session can be recorded and replayed."""
    return "|".join(p for p in (method, primary, secondary) if p)


_RESULT_FIELDS = ("ran", "started", "denied", "denial_reason", "foreground",
                  "rows", "data", "logcat", "raw", "error")


class RecordedDevice(Transport):
    """Replays a session recorded against a real device or the testbed.

    Lets the README demo and offline users reproduce a confirm run from a committed
    transcript, with no device attached. Unknown probes come back NOT TESTED.
    """

    def __init__(self, transcript):
        self.package = transcript.get("package")
        self._device = transcript.get("device", "recorded session")
        self._by_key = {e["key"]: e["result"] for e in transcript.get("probes", [])}

    def _lookup(self, key):
        stored = self._by_key.get(key)
        if stored is None:
            return ProbeResult(ran=False, error=f"no recorded result for {key}")
        return ProbeResult(**{k: stored.get(k) for k in _RESULT_FIELDS if k in stored})

    def marker(self):
        return "RECORDED"

    def start_activity(self, component, action=None, data_uri=None, extras=None, flags=None):
        return self._lookup(probe_key("start_activity", component, data_uri))

    def send_broadcast(self, component, action=None, extras=None):
        return self._lookup(probe_key("send_broadcast", component, action))

    def start_service(self, component, action=None, extras=None):
        return self._lookup(probe_key("start_service", component, action))

    def query_provider(self, uri, projection=None):
        return self._lookup(probe_key("query_provider", uri))

    def read_provider(self, uri):
        return self._lookup(probe_key("read_provider", uri))

    def insert_provider(self, uri, values):
        return self._lookup(probe_key("insert_provider", uri))

    def describe(self):
        return f"{self._device} (replayed)"


def devices(adb="adb"):
    """Serials of attached devices (state 'device')."""
    try:
        p = subprocess.run([adb, "devices"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for ln in p.stdout.splitlines()[1:]:
        parts = ln.split()
        if len(parts) >= 2 and parts[1] == "device":
            out.append(parts[0])
    return out
