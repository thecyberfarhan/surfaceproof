"""Firing each candidate at the device and deciding what the result proves.

This is the counterpart of authzcheck's evidence module, for Android. The rule is
the same: a component being *reachable* is not a bug; a bug is reachable **and**
shown to do something an outside caller should not be able to make it do. So a
verdict is CONFIRMED only when there is proof in hand -- attacker-controlled input
reflected back in the app's own log, data returned from a provider that should
have refused, a traversal path that read a file -- and a reachable-but-unproven
probe is SUSPECTED, a working guard NOT_EXPLOITABLE, and a probe that never ran
NOT_TESTED. A denied launch is never silently treated as a clean result.

The ladder, worst first:
  CONFIRMED        proof captured; the evidence is printed
  SUSPECTED        reachable from outside, effect not proven -- a human looks
  NOT_EXPLOITABLE  a signature/internal permission or non-export kept it out
  NOT_TESTED       no device, or the probe errored -- never an all-clear
"""
import re

from . import static

CONFIRMED, SUSPECTED, NOT_EXPLOITABLE, NOT_TESTED = \
    "CONFIRMED", "SUSPECTED", "NOT_EXPLOITABLE", "NOT_TESTED"
VERDICTS = (CONFIRMED, SUSPECTED, NOT_EXPLOITABLE, NOT_TESTED)
ORDER = {CONFIRMED: 0, SUSPECTED: 1, NOT_TESTED: 2, NOT_EXPLOITABLE: 3}

# A log line that echoes attacker input but is reporting that it was refused is not
# proof of a bug -- it is proof the guard worked. Same discipline as authzcheck's
# deny-text check on 2xx error bodies.
REJECT = re.compile(
    r"block|reject|refus|deny|denied|invalid|untrusted|not\s+allowed|ignore|"
    r"forbidden|unauthori[sz]ed|sanitis|sanitiz|dropp?ed", re.I)


def _reflected(sentinels, lines):
    """Which attacker values were echoed, split by whether the app honoured them.

    Returns (honored_values, honored_lines, refused_values). An echoed value in a
    line that also reports a refusal (blocked/rejected/ignored) is counted as
    refused, so a guard that logs that it stopped the attack is not read as a bug.
    """
    honored_vals, honored_lines, refused_vals = [], [], []
    for s in sentinels:
        for ln in lines:
            if s and s in ln:
                line = ln.strip()
                if REJECT.search(ln):
                    if s not in refused_vals:
                        refused_vals.append(s)
                else:
                    if s not in honored_vals:
                        honored_vals.append(s)
                    if line not in honored_lines:
                        honored_lines.append(line)
                break
    return honored_vals, honored_lines, refused_vals


def _trim(line, n=140):
    return line if len(line) <= n else line[:n - 1] + "\u2026"


def _sentinels(cand):
    p = cand.probe
    if cand.category in (static.ACTIVITY, static.SERVICE, static.RECEIVER):
        return [str(v) for v in (p.get("extras") or {}).values()]
    if cand.category == static.DEEPLINK:
        return ["evil.example/steal", "evil.example", "next"]
    if cand.category == static.PROVIDER:
        return ["SECRET", "secret.db"]
    if cand.category == static.WEBVIEW:
        return (p.get("bridge_methods") or []) + ["evil.example", "SECRET"]
    return []


def classify_component(result, sentinels):
    if not result.ran:
        return NOT_TESTED, [("probe", result.error or "the component did not respond")]
    if result.denied:
        return NOT_EXPLOITABLE, [("denied", result.denial_reason or "permission denial")]
    honored, lines, refused = _reflected(sentinels, result.logcat)
    if honored:
        ev = [("attacker input honoured", ", ".join(honored[:4]))]
        if lines:
            ev.append(("in app log", _trim(lines[0])))
        return CONFIRMED, ev
    if refused:
        return NOT_EXPLOITABLE, [("input refused by the app", ", ".join(refused[:3]))]
    if result.started:
        return SUSPECTED, []
    return NOT_TESTED, [("probe", "the component did not launch")]


def classify_provider(result):
    if not result.ran:
        return NOT_TESTED, [("probe", result.error or "the provider did not respond")]
    if result.denied:
        return NOT_EXPLOITABLE, [("denied", result.denial_reason or "permission denial")]
    if result.data:
        snippet = result.data.strip().splitlines()[0][:80] if result.data.strip() else result.data[:80]
        return CONFIRMED, [("leaked", snippet)]
    if result.rows:
        ev = []
        for row in result.rows[:2]:
            for k, v in list(row.items())[:3]:
                ev.append((k, v))
        return CONFIRMED, ev[:4]
    if result.started:
        return SUSPECTED, []
    return NOT_TESTED, [("probe", "the query did not run")]


def classify_provider_write(result):
    if not result.ran:
        return NOT_TESTED, [("probe", result.error or "the insert did not run")]
    if result.denied:
        return NOT_EXPLOITABLE, [("denied", result.denial_reason or "permission denial")]
    if result.started:
        return CONFIRMED, [("wrote", "an unprivileged caller's insert was accepted")]
    return SUSPECTED, []


def classify_webview(cand, result):
    p = cand.probe
    facts = []
    if p.get("annotated"):
        facts.append(("bridge", "@JavascriptInterface methods present"))
    if p.get("universal_file"):
        facts.append(("file-access", "setAllowUniversalAccessFromFileURLs"))
    for m in (p.get("bridge_methods") or [])[:3]:
        facts.append(("method", m))
    if result is None:
        return SUSPECTED, facts          # static only: referenced, not exercised
    if result.denied:
        return NOT_EXPLOITABLE, [("denied", result.denial_reason or "WebView refused")]
    honored, lines, _ = _reflected(_sentinels(cand), result.logcat)
    if honored:
        ev = [("bridge reached", ", ".join(honored[:3]))]
        if lines:
            ev.append(("in app log", _trim(lines[0])))
        return CONFIRMED, ev + facts[:2]
    return SUSPECTED, facts


def _static_verdict(cand):
    """Verdict with no device: a strong structural guard is provable; exposure is not."""
    if cand.reachability == static.GUARDED:
        return NOT_EXPLOITABLE, [("guard", f"behind {cand.guard}")] if cand.guard else [("guard", "not exported")]
    if cand.category == static.WEBVIEW:
        return classify_webview(cand, None)
    return SUSPECTED, []


def confirm_candidate(cand, transport, allow_writes=False):
    """Fire one candidate (or, with no transport, judge it statically).

    Returns (verdict, evidence, detail, probe_fired).
    """
    if transport is None:
        verdict, evidence = _static_verdict(cand)
        return verdict, evidence, {"mode": "static"}, None

    p = cand.probe
    if cand.category == static.ACTIVITY:
        res = transport.start_activity(p["component"], action=p.get("action"), extras=p.get("extras"))
        verdict, evidence = classify_component(res, _sentinels(cand))
        return verdict, evidence, {"foreground": res.foreground}, f"am start -n {p['component']}"

    if cand.category == static.RECEIVER:
        if not allow_writes:
            return _skip_write(cand)
        res = transport.send_broadcast(p["component"], action=p.get("action"), extras=p.get("extras"))
        verdict, evidence = classify_component(res, _sentinels(cand))
        return verdict, evidence, {}, f"am broadcast -n {p['component']}"

    if cand.category == static.SERVICE:
        res = transport.start_service(p["component"], action=p.get("action"), extras=p.get("extras"))
        verdict, evidence = classify_component(res, _sentinels(cand))
        return verdict, evidence, {}, f"am startservice -n {p['component']}"

    if cand.category == static.DEEPLINK:
        res = transport.start_activity(p["component"], action="android.intent.action.VIEW",
                                       data_uri=p["hostile_uri"])
        verdict, evidence = classify_component(res, _sentinels(cand))
        return verdict, evidence, {"foreground": res.foreground}, f"am start -a VIEW -d {p['hostile_uri']}"

    if cand.category == static.PROVIDER:
        # read is safe; traversal read is safe; insert is a write
        res = transport.read_provider(p["traversal_uri"])
        verdict, evidence = classify_provider(res)
        fired = f"content read --uri {p['traversal_uri']}"
        if verdict != CONFIRMED:
            res2 = transport.query_provider(p["read_uri"])
            v2, e2 = classify_provider(res2)
            if ORDER[v2] < ORDER[verdict]:
                verdict, evidence, fired = v2, e2, f"content query --uri {p['read_uri']}"
        if verdict != CONFIRMED and allow_writes:
            res3 = transport.insert_provider(p["write_uri"], {"name": "surfaceproof_probe"})
            v3, e3 = classify_provider_write(res3)
            if ORDER[v3] < ORDER[verdict]:
                verdict, evidence, fired = v3, e3, f"content insert --uri {p['write_uri']}"
        return verdict, evidence, {"grant_uri": p.get("grant_uri")}, fired

    if cand.category == static.WEBVIEW:
        res = None
        hostile = None
        if p.get("deeplink") and p.get("activity"):
            hostile = p["deeplink"] + "?url=https://evil.example/steal"
            res = transport.start_activity(p["activity"], action="android.intent.action.VIEW",
                                           data_uri=hostile)
        verdict, evidence = classify_webview(cand, res)
        return verdict, evidence, {"universal_file": p.get("universal_file")}, \
            (f"am start -a VIEW -d {hostile}" if hostile else "static dex scan")

    return NOT_TESTED, [("probe", "unknown category")], {}, None


def _skip_write(cand):
    return (NOT_TESTED,
            [("skipped", "a broadcast could change state; re-run with --include-writes")],
            {"gated": True}, None)
