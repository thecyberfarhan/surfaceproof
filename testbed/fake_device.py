"""A simulated adb transport that models the vulnerable test app.

It implements the same :class:`surfaceproof.device.Transport` interface that
``RealAdb`` does, so the confirm engine runs against it unchanged. Its answers come
from :mod:`testbed.app_spec`: a vulnerable component honours the hostile input and
"logs" it (so the engine confirms, with the attacker value as evidence); a guarded
sibling refuses (``SecurityException`` / permission denial), so the engine reports
NOT_EXPLOITABLE; a component that validates the input logs a refusal, which the
engine must not mistake for a bug. Every call is recorded, so a session can be
dumped to a transcript and replayed by ``RecordedDevice`` with no device attached.
"""
from surfaceproof.device import ProbeResult, Transport, probe_key

from . import app_spec


class FakeDevice(Transport):
    def __init__(self):
        self.package = app_spec.PACKAGE
        self._n = 0
        self.transcript = []            # [{"key":..., "result": {...}}]

    def marker(self):
        self._n += 1
        return f"SURFACEPROOF-{self._n}"

    # -- recording ----------------------------------------------------------
    def _record(self, key, result):
        self.transcript.append({"key": key, "result": {
            "ran": result.ran, "started": result.started, "denied": result.denied,
            "denial_reason": result.denial_reason, "foreground": result.foreground,
            "rows": result.rows, "data": result.data, "logcat": result.logcat,
            "raw": result.raw, "error": result.error}})
        return result

    # -- helpers ------------------------------------------------------------
    # The extras a vulnerable handler would actually act on and log (not every
    # extra the prober sent) -- so the proof line reads like a real app's log.
    ECHO_KEYS = ("amount", "to", "cmd", "next")

    def _observed(self, extras, data_uri):
        """What the app would "see" and log: the acted-on extras and the URI."""
        bits = [str(v) for k, v in (extras or {}).items() if k in self.ECHO_KEYS]
        if data_uri:
            bits.append(data_uri)
        return " ".join(bits)

    def _component_result(self, component, fake, extras, data_uri, foreground=None):
        if fake.get("guard"):
            return ProbeResult(ran=True, denied=True,
                               denial_reason=f"Permission Denial: requires {app_spec.INTERNAL}",
                               raw="java.lang.SecurityException")
        observed = self._observed(extras, data_uri)
        if fake.get("reject"):
            line = f"W/vault  : rejected untrusted input {observed}"
        else:
            line = f"I/vault  : {fake.get('proof', 'handled')} {observed}"
        return ProbeResult(ran=True, started=True, foreground=foreground, logcat=[line], raw=line)

    # -- transport interface ------------------------------------------------
    def start_activity(self, component, action=None, data_uri=None, extras=None, flags=None):
        spec = app_spec.find(component)
        key = probe_key("start_activity", component, data_uri)
        if spec is None:
            return self._record(key, ProbeResult(ran=True, started=False,
                                                 raw="Error: Activity not found"))
        foreground = f"{app_spec.PACKAGE}/{component}"
        return self._record(key, self._component_result(
            component, spec.get("fake", {}), extras, data_uri, foreground))

    def send_broadcast(self, component, action=None, extras=None):
        spec = app_spec.find(component)
        key = probe_key("send_broadcast", component, action)
        fake = (spec or {}).get("fake", {})
        return self._record(key, self._component_result(component, fake, extras, None))

    def start_service(self, component, action=None, extras=None):
        spec = app_spec.find(component)
        key = probe_key("start_service", component, action)
        fake = (spec or {}).get("fake", {})
        return self._record(key, self._component_result(component, fake, extras, None))

    def _provider(self, uri, read):
        authority = uri.split("://", 1)[-1].split("/", 1)[0]
        spec = app_spec.find_by_authority(authority)
        if spec is None:
            return ProbeResult(ran=True, started=False, raw="No result found.")
        fake = spec.get("fake", {})
        if fake.get("guard"):
            return ProbeResult(ran=True, denied=True,
                               denial_reason=f"Permission Denial: reading {authority} requires "
                                             f"{spec.get('read_permission', app_spec.INTERNAL)}")
        leak = fake.get("leak", "")
        if read:
            return ProbeResult(ran=True, started=True, data=leak + "\n")
        return ProbeResult(ran=True, started=True,
                           rows=[{"_id": "1", "name": "secret", "token": leak}])

    def query_provider(self, uri, projection=None):
        return self._record(probe_key("query_provider", uri), self._provider(uri, read=False))

    def read_provider(self, uri):
        return self._record(probe_key("read_provider", uri), self._provider(uri, read=True))

    def insert_provider(self, uri, values):
        key = probe_key("insert_provider", uri)
        authority = uri.split("://", 1)[-1].split("/", 1)[0]
        spec = app_spec.find_by_authority(authority)
        if spec and spec.get("fake", {}).get("guard"):
            return self._record(key, ProbeResult(ran=True, denied=True,
                                                 denial_reason="Permission Denial"))
        return self._record(key, ProbeResult(ran=True, started=True, raw="inserted"))

    def describe(self):
        return "testbed (simulated device)"


def transcript(fake):
    return {"package": app_spec.PACKAGE, "device": "testbed (simulated device)",
            "probes": fake.transcript}
