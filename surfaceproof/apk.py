"""Opening an APK and handing back its manifest and code tables.

An APK is a ZIP. The two things this tool reads from it are the compiled
``AndroidManifest.xml`` (which declares the components and their guards) and the
``classes*.dex`` files (which hold the code references). This module pulls those
out and parses them with :mod:`surfaceproof.axml` and :mod:`surfaceproof.dex`; the
rest of the tool works from the result and never touches the ZIP again.
"""
import zipfile

from . import axml, dex


class ApkError(ValueError):
    """The file is not a readable APK, or has no manifest."""


class Apk:
    def __init__(self, path, manifest, code):
        self.path = path
        self.manifest = manifest      # axml.Element (root <manifest>)
        self.code = code              # dex.Dex (merged across classesN.dex)


def open_apk(path):
    try:
        zf = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as e:
        raise ApkError(f"cannot open {path!r} as an APK (ZIP): {e}")
    with zf:
        names = set(zf.namelist())
        if "AndroidManifest.xml" not in names:
            raise ApkError(f"{path!r} has no AndroidManifest.xml; is it an APK?")
        try:
            manifest = axml.parse(zf.read("AndroidManifest.xml"))
        except axml.AxmlError as e:
            raise ApkError(f"could not parse the manifest of {path!r}: {e}")
        dex_names = sorted(n for n in names
                           if n.startswith("classes") and n.endswith(".dex") and "/" not in n)
        code = dex.parse_all([zf.read(n) for n in dex_names])
    return Apk(path, manifest, code)
