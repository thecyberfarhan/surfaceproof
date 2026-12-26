"""Turning findings into output: the console, JSON, a Markdown appendix, and SARIF.

The console view leads with the coverage receipt -- package, device, how many
components exist and how many were exported, probed, internal or write-gated -- so
a thin run can never look like a clean result. SARIF is there so the same run drops
into a CI code-scanning dashboard; CONFIRMED is an error, SUSPECTED a warning.
"""
import json

from . import __version__
from .confirm import VERDICTS

C = {"CONFIRMED": "\033[1;31m", "SUSPECTED": "\033[1;33m", "NOT_EXPLOITABLE": "\033[1;32m",
     "NOT_TESTED": "\033[1;35m", "head": "\033[1;36m", "dim": "\033[2m", "0": "\033[0m"}
TYPE_LABEL = {"ACTIVITY": "exported activity", "SERVICE": "exported service",
              "RECEIVER": "exported receiver", "PROVIDER": "content provider",
              "DEEPLINK": "deep link", "WEBVIEW": "WebView bridge"}
RULES = {
    "ACTIVITY": ("Exported activity reachable by any app", "MASVS-PLATFORM-1 / CWE-926"),
    "SERVICE": ("Exported service reachable by any app", "MASVS-PLATFORM-1 / CWE-926"),
    "RECEIVER": ("Exported broadcast receiver reachable by any app", "MASVS-PLATFORM-1 / CWE-926"),
    "PROVIDER": ("Exposed content provider / path traversal", "MASVS-PLATFORM-1 / CWE-926 / CWE-22"),
    "DEEPLINK": ("Deep link honours attacker-controlled input", "MASVS-PLATFORM-3 / CWE-939"),
    "WEBVIEW": ("WebView JavaScript bridge exposed", "MASVS-PLATFORM-6 / CWE-749"),
}
_LEVEL = {"CONFIRMED": "error", "SUSPECTED": "warning", "NOT_TESTED": "note", "NOT_EXPLOITABLE": "note"}


def _c(use, key, text):
    return f"{C[key]}{text}{C['0']}" if use else text


def counts(findings):
    c = {k: 0 for k in VERDICTS}
    for f in findings:
        c[f["verdict"]] += 1
    return c


def report(findings, coverage, use_color=False):
    n = counts(findings)
    out = [_c(use_color, "head", "\nsurfaceproof - Android exposed-surface exploit confirmer")]
    out.append(f"  package {coverage['package']} (targetSdk {coverage['target_sdk']}), "
               f"{coverage['device']}")
    out.append(f"  {coverage['total_candidates']} candidates probed: "
               f"{_c(use_color, 'CONFIRMED', str(n['CONFIRMED']) + ' confirmed')}, "
               f"{_c(use_color, 'SUSPECTED', str(n['SUSPECTED']) + ' suspected')}, "
               f"{_c(use_color, 'NOT_EXPLOITABLE', str(n['NOT_EXPLOITABLE']) + ' not exploitable')}"
               + (f", {_c(use_color, 'NOT_TESTED', str(n['NOT_TESTED']) + ' not tested')}"
                  if n["NOT_TESTED"] else ""))
    out.append("")

    for f in findings:
        if f["verdict"] not in ("CONFIRMED", "SUSPECTED"):
            continue
        tag = _c(use_color, f["verdict"], f["verdict"])
        out.append(f"  [{tag}] {TYPE_LABEL.get(f['type'], f['type'])}: {f['component']}")
        out.append(f"         {f['description']}")
        if f["probe"]:
            out.append(f"         {_c(use_color, 'dim', 'probe')} {f['probe']}")
        for k, v in f["evidence"]:
            out.append(f"         {_c(use_color, 'dim', k)} {v}")
    out.append("")

    if n["NOT_TESTED"]:
        out.append(_c(use_color, "NOT_TESTED", "  Not tested:"))
        for f in findings:
            if f["verdict"] == "NOT_TESTED":
                why = f["evidence"][0][1] if f["evidence"] else "no result"
                out.append(f"    - {TYPE_LABEL.get(f['type'], f['type'])} {f['component']}: {why}")
        out.append("")

    out.append(_c(use_color, "head", "  Coverage"))
    out.append(f"    components           : {coverage['components_total']} "
               f"({coverage['exported_components']} exported, "
               f"{coverage['internal_components']} internal, not probed)")
    for cat, num in coverage["by_category"].items():
        out.append(f"    {TYPE_LABEL.get(cat, cat):<21}: {num} probed")
    if not coverage["writes_tested"]:
        out.append("    writes (broadcasts/provider inserts) off; add --include-writes on a test device")
    if coverage["mode"] == "static":
        out.append("    static only: no device was given, so nothing could be CONFIRMED. "
                   "Point --serial at a test device to confirm.")
    elif n["CONFIRMED"] == 0 and n["SUSPECTED"] == 0:
        out.append("    No exploitable exposure confirmed; every exported surface probed was denied.")
    out.append("")
    return "\n".join(out)


def to_json(findings, coverage):
    clean = [{**f, "evidence": [list(e) for e in f["evidence"]]} for f in findings]
    return json.dumps({"tool": "surfaceproof", "version": __version__,
                       "coverage": coverage, "findings": clean}, indent=2)


def to_markdown(findings, coverage):
    n = counts(findings)
    L = ["# surfaceproof report", "",
         f"Package `{coverage['package']}` (targetSdk {coverage['target_sdk']}), {coverage['device']}.",
         "",
         f"{coverage['total_candidates']} candidates: {n['CONFIRMED']} confirmed, "
         f"{n['SUSPECTED']} suspected, {n['NOT_EXPLOITABLE']} not exploitable, "
         f"{n['NOT_TESTED']} not tested.", ""]
    for f in findings:
        if f["verdict"] not in ("CONFIRMED", "SUSPECTED"):
            continue
        L += [f"## [{f['verdict']}] {TYPE_LABEL.get(f['type'], f['type'])}: `{f['component']}`", "",
              f"{f['description']}.", ""]
        if f["probe"]:
            L += [f"- Probe: `{f['probe']}`"]
        L += [f"- {k}: `{v}`" for k, v in f["evidence"]]
        L += [f"- Fix: {_fix(f['type'])}", ""]
    if n["NOT_TESTED"]:
        L += ["## Not tested", "",
              "These probes did not run (no device, a write gate, or an error) and are "
              "**not** a clean result.", ""]
    return "\n".join(L)


def _fix(ftype):
    return {
        "ACTIVITY": "set `android:exported=\"false\"`, or require a signature-level permission, and "
                    "re-check the caller before acting on intent extras.",
        "SERVICE": "do not export the service, or guard it with a signature permission and validate "
                   "every extra as untrusted input.",
        "RECEIVER": "register the receiver privately or behind a signature permission; never trust "
                    "a broadcast's action or extras to come from your own app.",
        "PROVIDER": "set `exported=\"false\"` or a signature read/write permission, canonicalise "
                    "and confine every openFile path, and scope grantUriPermissions narrowly.",
        "DEEPLINK": "treat every deep-link parameter as attacker input: validate the host/path, "
                    "reject open redirects, and re-authenticate before a sensitive destination.",
        "WEBVIEW": "drop addJavascriptInterface (or restrict it to verified https origins), disable "
                   "file access, and never enable setAllowUniversalAccessFromFileURLs.",
    }.get(ftype, "enforce the platform access control for this component.")


def to_sarif(findings, coverage):
    rules, seen = [], {}
    for t, (name, ref) in RULES.items():
        seen[t] = len(rules)
        rules.append({"id": f"surfaceproof/{t.lower()}", "name": name,
                      "shortDescription": {"text": name},
                      "fullDescription": {"text": f"{name} ({ref})"},
                      "helpUri": "https://github.com/thecyberfarhan/surfaceproof",
                      "properties": {"category": ref}})
    results = []
    for f in findings:
        if f["verdict"] not in ("CONFIRMED", "SUSPECTED"):
            continue
        results.append({
            "ruleId": f"surfaceproof/{f['type'].lower()}",
            "ruleIndex": seen[f["type"]],
            "level": _LEVEL[f["verdict"]],
            "message": {"text": f"[{f['verdict']}] {f['description']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "AndroidManifest.xml"},
                "logicalLocations": [{"fullyQualifiedName": f["full_component"]}],
                "region": {"startLine": 1}}}],
            "properties": {"verdict": f["verdict"], "type": f["type"],
                           "component": f["full_component"], "probe": f["probe"],
                           "evidence": [f"{k}={v}" for k, v in f["evidence"]]},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {
            "name": "surfaceproof", "version": __version__,
            "informationUri": "https://github.com/thecyberfarhan/surfaceproof",
            "rules": rules}},
            "results": results,
            "properties": {"coverage": coverage}}],
    }, indent=2)
