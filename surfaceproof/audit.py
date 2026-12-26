"""Running the whole audit: parse the APK, enumerate the surface, confirm each
candidate against the device (or judge it statically), and assemble the findings
and the coverage receipt.

The receipt is deliberate. A short run -- a device that answered nothing, an APK
with one exported component -- must never read as a clean bill of health, so the
run always reports how many components exist, how many were exported and probed,
how many were internal and skipped, and whether writes were tested. authzcheck
ends with the same kind of receipt for the same reason.
"""
from . import apk as apkmod
from . import confirm, manifest, static


class Audit:
    def __init__(self, apk, transport=None, allow_writes=False):
        self.apk = apk
        self.transport = transport
        self.allow_writes = allow_writes

    @classmethod
    def from_path(cls, path, transport=None, allow_writes=False):
        return cls(apkmod.open_apk(path), transport, allow_writes)

    def run(self):
        surface = manifest.build(self.apk.manifest)
        cands = static.candidates(surface, self.apk.code)
        internal = static.internal_components(surface)

        findings = []
        for cand in cands:
            verdict, evidence, detail, fired = confirm.confirm_candidate(
                cand, self.transport, self.allow_writes)
            findings.append({
                "type": cand.category,
                "component": _short(surface.package, cand.component),
                "full_component": cand.component,
                "verdict": verdict,
                "reachability": cand.reachability,
                "description": cand.description,
                "evidence": evidence,
                "probe": fired,
                "guard": cand.guard,
                "detail": {**cand.cross, **detail},
            })
        findings.sort(key=lambda f: (confirm.ORDER[f["verdict"]], f["type"]))
        coverage = self._coverage(surface, cands, internal, findings)
        return findings, coverage

    def _coverage(self, surface, cands, internal, findings):
        counts = {v: 0 for v in confirm.VERDICTS}
        for f in findings:
            counts[f["verdict"]] += 1
        exported = [c for c in surface.components
                    if (c.kind != "provider" and c.exported) or (c.kind == "provider" and c.exported)]
        return {
            "package": surface.package,
            "target_sdk": surface.target_sdk,
            "device": self.transport.describe() if self.transport else "static only (no device)",
            "mode": "device" if self.transport else "static",
            "writes_tested": bool(self.allow_writes and self.transport),
            "total_candidates": len(cands),
            "by_category": {c: sum(1 for x in cands if x.category == c) for c in
                            sorted({x.category for x in cands})},
            "components_total": len(surface.components),
            "exported_components": len(exported),
            "internal_components": len(internal),
            "providers": len(surface.providers()),
            "deep_links": sum(1 for x in cands if x.category == static.DEEPLINK),
            "webview": any(x.category == static.WEBVIEW for x in cands),
            "counts": counts,
        }


def _short(package, name):
    if package and name and name.startswith(package + "."):
        return name[len(package):]       # .Foo
    return name
