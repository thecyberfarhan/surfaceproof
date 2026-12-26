"""The DEX reader: string pool decode and method-reference reconstruction."""
import pytest

from surfaceproof import dex
from testbed.dex_emit import emit


def test_strings_round_trip():
    blob = emit([("La;", "m")], extra_strings=["hello", "world"])
    d = dex.parse(blob)
    assert d.has_string("hello") and d.has_string("world")


def test_reconstructs_method_references():
    blob = emit([("Landroid/webkit/WebView;", "addJavascriptInterface"),
                 ("Lcom/app/Bridge;", "readFile")])
    refs = set(dex.parse(blob).method_refs())
    assert "Landroid/webkit/WebView;->addJavascriptInterface" in refs
    assert "Lcom/app/Bridge;->readFile" in refs


def test_detects_javascript_interface_annotation():
    blob = emit([("La;", "m")], extra_strings=[dex.JS_INTERFACE_ANNOTATION])
    assert dex.parse(blob).has_string(dex.JS_INTERFACE_ANNOTATION)


def test_parse_all_merges_and_skips_garbage():
    good = emit([("La;", "m")])
    d = dex.parse_all([good, b"junk-not-a-dex"])
    assert "La;->m" in d.method_refs()


def test_rejects_non_dex_bytes():
    with pytest.raises(dex.DexError):
        dex.parse(b"\x00" * 200)
