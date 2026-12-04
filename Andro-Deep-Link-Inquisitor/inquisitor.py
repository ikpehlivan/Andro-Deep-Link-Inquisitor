#!/usr/bin/env python3
"""
Android Deep Link Inquisitor  -  deep link / exported-component attack-surface mapper.

Reads an APK (.apk), split bundle (.xapk / .apkm / .apks) or a raw
AndroidManifest.xml (binary or plain text) and reports the externally
reachable attack surface: exported components, deep links, App Links and
their security posture, with ready-to-run adb proof-of-concept commands.

Dependency-free: Python 3.8+ standard library only. No apktool, no aapt.

Authorized testing only.
"""
import argparse
import io
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional

import axml

VERSION = "2.0.0"
ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Parameters whose presence in a path/query usually signals a redirect / WebView
# load that can enable Intent-Redirection, open-redirect or token leak.
REDIRECT_PARAMS = [
    "url", "redirect", "redirect_uri", "redirecturl", "return", "returnurl",
    "return_to", "next", "target", "dest", "destination", "continue",
    "callback", "link", "goto", "forward",
]

# Word-boundary matcher so "delivery" (has 'r') does not look like a redirect.
REDIRECT_RE = re.compile(
    r"(?i)(?:^|[/_.?&=-])(url|redirect(?:_uri|url)?|return(?:url|_to)?|next|target|"
    r"dest(?:ination)?|continue|callback|goto|forward)(?:$|[/_.?&=-])")

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# --------------------------------------------------------------------------- #
# Terminal color
# --------------------------------------------------------------------------- #
class C:
    enabled = sys.stdout.isatty()

    @classmethod
    def w(cls, code, s):
        return f"\033[{code}m{s}\033[0m" if cls.enabled else s


def red(s):     return C.w("1;31", s)
def green(s):   return C.w("1;32", s)
def yellow(s):  return C.w("1;33", s)
def blue(s):    return C.w("1;34", s)
def cyan(s):    return C.w("1;36", s)
def dim(s):     return C.w("0;90", s)
def bold(s):    return C.w("1", s)


def sev_color(sev):
    return {"CRITICAL": red, "HIGH": red, "MEDIUM": yellow,
            "LOW": blue, "INFO": dim}.get(sev, dim)(sev)


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class DataSpec:
    scheme: Optional[str] = None
    host: Optional[str] = None
    port: Optional[str] = None
    path: Optional[str] = None
    pathPrefix: Optional[str] = None
    pathPattern: Optional[str] = None
    pathSuffix: Optional[str] = None
    mimeType: Optional[str] = None


@dataclass
class IntentFilter:
    actions: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    datas: List[DataSpec] = field(default_factory=list)
    autoVerify: bool = False

    @property
    def is_view(self):
        return "android.intent.action.VIEW" in self.actions

    @property
    def is_browsable(self):
        return "android.intent.category.BROWSABLE" in self.categories


@dataclass
class Component:
    kind: str                       # activity / activity-alias / service / receiver / provider
    name: str
    exported: bool = False
    exported_explicit: Optional[bool] = None
    enabled: bool = True
    permission: Optional[str] = None
    read_permission: Optional[str] = None
    write_permission: Optional[str] = None
    grant_uri: bool = False
    authorities: Optional[str] = None
    target_activity: Optional[str] = None
    filters: List[IntentFilter] = field(default_factory=list)


@dataclass
class Finding:
    severity: str
    title: str
    component: str
    detail: str
    uri: Optional[str] = None
    pocs: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Manifest loading
# --------------------------------------------------------------------------- #
def _read_bundle_manifest(zf: zipfile.ZipFile) -> bytes:
    names = zf.namelist()
    if "AndroidManifest.xml" in names:
        return zf.read("AndroidManifest.xml")
    inner_apks = [n for n in names if n.lower().endswith(".apk")]
    # The base split carries the full manifest; config.*/split_* are resource shards.
    base = [n for n in inner_apks
            if "config." not in os.path.basename(n).lower()
            and not os.path.basename(n).lower().startswith("split")]
    for cand in (base + inner_apks):
        try:
            inner = zipfile.ZipFile(io.BytesIO(zf.read(cand)))
            if "AndroidManifest.xml" in inner.namelist():
                return inner.read("AndroidManifest.xml")
        except zipfile.BadZipFile:
            continue
    raise SystemExit("[-] No AndroidManifest.xml found inside the bundle.")


def load_manifest_root(path: str):
    """Return (root_element, source_kind). root_element exposes .name/.get()/.findall()."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            raw = _read_bundle_manifest(zf)
        return _parse_manifest_bytes(raw), "apk/bundle"

    with open(path, "rb") as f:
        raw = f.read()
    if raw[:4] == b"\x03\x00\x08\x00":
        return _parse_manifest_bytes(raw), "binary-manifest"
    # plain-text (apktool-decoded) manifest
    return _TextElement(ET.fromstring(raw.decode("utf-8", "replace"))), "text-manifest"


def _parse_manifest_bytes(raw: bytes):
    if raw[:4] != b"\x03\x00\x08\x00":
        return _TextElement(ET.fromstring(raw.decode("utf-8", "replace")))
    return axml.parse(raw)


class _TextElement:
    """Adapter so a plain-text manifest (ElementTree) looks like axml.Element."""
    def __init__(self, el):
        self._el = el
        tag = el.tag
        self.name = tag.split("}")[-1]

    @property
    def attrs(self):
        out = {}
        for k, v in self._el.attrib.items():
            out[k.split("}")[-1]] = v
        return out

    def get(self, key, default=None):
        return self.attrs.get(key, default)

    @property
    def children(self):
        return [_TextElement(c) for c in list(self._el)]

    def findall(self, name):
        return [c for c in self.children if c.name == name]


# --------------------------------------------------------------------------- #
# Model building
# --------------------------------------------------------------------------- #
def _truthy(v):
    return str(v).lower() == "true" if v is not None else None


def _qualify(name: str, package: str) -> str:
    if not name:
        return name
    if name.startswith("."):
        return package + name
    if "." not in name:
        return package + "." + name
    return name


def build_filter(el) -> IntentFilter:
    f = IntentFilter(autoVerify=bool(_truthy(el.get("autoVerify"))))
    for a in el.findall("action"):
        n = a.get("name")
        if n:
            f.actions.append(n)
    for c in el.findall("category"):
        n = c.get("name")
        if n:
            f.categories.append(n)
    for d in el.findall("data"):
        f.datas.append(DataSpec(
            scheme=d.get("scheme"), host=d.get("host"), port=d.get("port"),
            path=d.get("path"), pathPrefix=d.get("pathPrefix"),
            pathPattern=d.get("pathPattern"), pathSuffix=d.get("pathSuffix"),
            mimeType=d.get("mimeType"),
        ))
    return f


def build_component(el, kind: str, package: str) -> Component:
    filters = [build_filter(fe) for fe in el.findall("intent-filter")]
    explicit = _truthy(el.get("exported"))
    has_filter = len(filters) > 0
    if explicit is None:
        # Android default: a component is exported implicitly when it declares an
        # intent-filter (providers default-exported pre-SDK17). Flagged as implicit.
        effective = has_filter
    else:
        effective = explicit
    return Component(
        kind=kind,
        name=_qualify(el.get("name", "?"), package),
        exported=effective,
        exported_explicit=explicit,
        enabled=(_truthy(el.get("enabled")) is not False),
        permission=el.get("permission"),
        read_permission=el.get("readPermission"),
        write_permission=el.get("writePermission"),
        grant_uri=bool(_truthy(el.get("grantUriPermissions"))),
        authorities=el.get("authorities"),
        target_activity=(_qualify(el.get("targetActivity"), package)
                         if el.get("targetActivity") else None),
        filters=filters,
    )


def parse_manifest(root) -> Dict:
    package = root.get("package", "") or ""
    app = None
    for c in root.children:
        if c.name == "application":
            app = c
            break
    components: List[Component] = []
    kinds = {"activity", "activity-alias", "service", "receiver", "provider"}
    if app is not None:
        for el in app.children:
            if el.name in kinds:
                components.append(build_component(el, el.name, package))

    perms_used = [p.get("name") for p in root.findall("uses-permission") if p.get("name")]
    custom_perms = root.findall("permission")
    # permissions the app DEFINES with a weak protection level are relevant because
    # a component "protected" by such a permission is still reachable by any app.
    weak_perms = set()
    for p in custom_perms:
        lvl = (p.get("protectionLevel") or "normal").lower()
        if "signature" not in lvl:
            if p.get("name"):
                weak_perms.add(p.get("name"))
    return {
        "package": package,
        "components": components,
        "uses_permissions": perms_used,
        "weak_custom_permissions": weak_perms,
    }


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
def build_uris(f: IntentFilter) -> List[str]:
    """Approximate the URIs an intent-filter matches (scheme x host x first-path)."""
    schemes = [d.scheme for d in f.datas if d.scheme] or []
    hosts = [d.host for d in f.datas if d.host]
    paths = []
    for d in f.datas:
        if d.path:
            paths.append(d.path)
        elif d.pathPrefix:
            paths.append(d.pathPrefix)
        elif d.pathPattern:
            paths.append(d.pathPattern.replace(".*", "x"))
        elif d.pathSuffix:
            paths.append(d.pathSuffix)
    uris = []
    for s in sorted(set(schemes)):
        if hosts:
            for h in sorted(set(hosts)):
                p = paths[0] if paths else ""
                if p and not p.startswith("/") and not p.startswith(":"):
                    p = "/" + p
                uris.append(f"{s}://{h}{p}")
        else:
            uris.append(f"{s}://")
    return uris


def adb_poc(uri: str, package: str) -> str:
    return (f'adb shell am start -W -a android.intent.action.VIEW '
            f'-d "{uri}" {package}'.rstrip())


def redirect_pocs(uri: str, package: str, collab: List[str]) -> List[str]:
    out = []
    sep = "&" if "?" in uri else "?"
    for c in collab:
        for p in REDIRECT_PARAMS[:6]:
            out.append(adb_poc(f"{uri}{sep}{p}={c}", package))
    return out


def weak_protected(comp: Component, weak_perms: set) -> bool:
    """True if the component's gating permission is one the app defines weakly."""
    for perm in (comp.permission, comp.read_permission, comp.write_permission):
        if perm and perm in weak_perms:
            return True
    return False


def analyze(model: Dict, collab: List[str]) -> List[Finding]:
    package = model["package"]
    weak_perms = model["weak_custom_permissions"]
    findings: List[Finding] = []

    for comp in model["components"]:
        if not comp.exported or not comp.enabled:
            continue

        unguarded = not comp.permission or comp.permission in weak_perms
        implicit = comp.exported_explicit is None and comp.filters

        # ---- Providers: exported content providers are high-value ---------- #
        if comp.kind == "provider":
            prov_guarded = bool(comp.permission or comp.read_permission)
            if not prov_guarded or weak_protected(comp, weak_perms) or comp.grant_uri:
                sev = "HIGH"
                why = []
                if not prov_guarded:
                    why.append("no read permission required")
                if comp.grant_uri:
                    why.append("grantUriPermissions=true")
                if weak_protected(comp, weak_perms):
                    why.append("gated only by an app-defined non-signature permission")
                findings.append(Finding(
                    severity=sev,
                    title="Exported ContentProvider",
                    component=comp.name,
                    detail=f"authorities={comp.authorities or '?'} ({'; '.join(why)}). "
                           f"Probe with content:// queries for data exposure / SQLi / path traversal.",
                    pocs=[f'adb shell content query --uri content://{(comp.authorities or "<authority>").split(";")[0]}/'],
                ))
            continue

        # ---- Services / receivers: exported & unguarded ------------------- #
        if comp.kind in ("service", "receiver"):
            if unguarded:
                findings.append(Finding(
                    severity="MEDIUM" if comp.kind == "service" else "LOW",
                    title=f"Exported {comp.kind} without signature permission",
                    component=comp.name,
                    detail=("Reachable by any app on the device"
                            + (" (implicitly exported via intent-filter; "
                               "no android:exported set)" if implicit else "")
                            + ". Review handled intents for privileged actions / injection."),
                ))
            continue

        # ---- Activities / aliases: deep link surface ---------------------- #
        for f in comp.filters:
            if not f.is_view:
                # exported activity with a custom-action filter still matters a bit
                continue
            uris = build_uris(f)
            browsable = f.is_browsable
            for uri in uris or ["(no data/uri)"]:
                scheme = uri.split("://", 1)[0].lower()
                http = scheme in ("http", "https")
                guarded = comp.permission and comp.permission not in weak_perms

                # classify + score
                if http and not f.autoVerify:
                    sev = "HIGH"
                    cls = ("Unverified HTTP(S) deep link - autoVerify not set, so ANY "
                           "installed app can also register this host and intercept the "
                           "link (link hijacking / phishing / token theft).")
                elif http and f.autoVerify:
                    sev = "LOW"
                    cls = ("Verified App Link (autoVerify=true). Safe only while the server "
                           "publishes a correct /.well-known/assetlinks.json - verify it.")
                else:
                    sev = "MEDIUM"
                    cls = ("Custom-scheme deep link. Commonly routes into WebViews, auth "
                           "callbacks or internal screens - test for Intent-Redirection, "
                           "WebView takeover and auth-token leakage.")

                if guarded:
                    sev = "LOW"
                    cls += " (Gated by a signature-level permission.)"
                if implicit and sev in ("MEDIUM", "LOW"):
                    cls += " Implicitly exported (no android:exported declared)."

                pocs = []
                if uri != "(no data/uri)":
                    pocs.append(adb_poc(uri, package))

                findings.append(Finding(
                    severity=sev,
                    title="Browsable deep link" if browsable else "Deep link (VIEW)",
                    component=comp.name,
                    detail=cls,
                    uri=uri if uri != "(no data/uri)" else None,
                    pocs=pocs,
                ))

                # Intent-redirection / open-redirect heuristic.
                path_blob = " ".join(filter(None, [
                    d.path or "" for d in f.datas] + [
                    d.pathPrefix or "" for d in f.datas] + [
                    d.pathPattern or "" for d in f.datas]))
                looks_redirect = bool(REDIRECT_RE.search(uri + " " + path_blob))
                if not guarded and uri != "(no data/uri)" and (collab or looks_redirect):
                    rp = redirect_pocs(uri, package, collab or ["https://COLLAB.example"])
                    findings.append(Finding(
                        severity="HIGH",
                        title="Intent-Redirection / open-redirect candidate",
                        component=comp.name,
                        detail=("Deep link accepts redirect-style parameters. If the target "
                                "activity forwards/loads this value (WebView, startActivity, "
                                "Intent parsing) it may enable open redirect, SSRF-in-app or "
                                "credential theft. Confirm the sink in smali/Java."),
                        uri=uri,
                        pocs=rp[:12],
                    ))

    findings.sort(key=lambda x: SEV_ORDER.get(x.severity, 9))
    return findings


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
BANNER = r"""
    _              _            ___            _     _ _
   /_\  _ _  __| |_ _ ___  |   \ ___ ___| |__ | (_)_ _ _ __
  / _ \| ' \/ _` | '_/ _ \ | |) / -_) -_) '_ \| | | ' \ / /
 /_/ \_\_||_\__,_|_| \___/ |___/\___\___| .__/|_|_|_||_\_\
        Deep Link Inquisitor v%s        |_|   (apktool-free)
""" % VERSION


def print_console(model, findings, source):
    if C.enabled:
        print(cyan(BANNER))
    else:
        print(BANNER)
    print(f"{bold('Package')} : {model['package'] or '(unknown)'}")
    print(f"{bold('Source')}  : {source}")
    exported = [c for c in model["components"] if c.exported and c.enabled]
    print(f"{bold('Components')}: {len(model['components'])} total, "
          f"{yellow(str(len(exported)))} exported & enabled\n")

    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = "  ".join(f"{sev_color(s)}:{counts[s]}" for s in
                        sorted(counts, key=lambda x: SEV_ORDER.get(x, 9)))
    print(f"{bold('Findings')}: {summary or 'none'}\n")
    print("-" * 78)

    for f in findings:
        print(f"[{sev_color(f.severity)}] {bold(f.title)}")
        print(f"   component : {f.component}")
        if f.uri:
            print(f"   uri       : {green(f.uri)}")
        print(f"   detail    : {f.detail}")
        for p in f.pocs:
            print(f"   {dim('poc')}       : {p}")
        print()
    print("-" * 78)
    print(dim("Authorized testing only. URIs are matcher approximations; confirm sinks "
              "in decompiled code before reporting."))


def to_dict(model, findings, source):
    return {
        "tool": "android-deep-link-inquisitor",
        "version": VERSION,
        "package": model["package"],
        "source": source,
        "components": [asdict(c) for c in model["components"]],
        "findings": [asdict(f) for f in findings],
    }


def to_markdown(model, findings, source):
    out = [f"# Deep Link Inquisitor report",
           "",
           f"- **Package:** `{model['package'] or 'unknown'}`",
           f"- **Source:** {source}",
           f"- **Exported & enabled components:** "
           f"{len([c for c in model['components'] if c.exported and c.enabled])}"
           f" / {len(model['components'])}",
           ""]
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    out.append("| Severity | Count |")
    out.append("|---|---|")
    for s in sorted(counts, key=lambda x: SEV_ORDER.get(x, 9)):
        out.append(f"| {s} | {counts[s]} |")
    out.append("")
    out.append("## Findings")
    for f in findings:
        out.append(f"\n### [{f.severity}] {f.title}")
        out.append(f"- **Component:** `{f.component}`")
        if f.uri:
            out.append(f"- **URI:** `{f.uri}`")
        out.append(f"- **Detail:** {f.detail}")
        if f.pocs:
            out.append("- **PoC:**")
            out.append("```bash")
            out.extend(f.pocs)
            out.append("```")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def read_collab(path: Optional[str]) -> List[str]:
    if not path or not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]


def main():
    ap = argparse.ArgumentParser(
        description="Android Deep Link Inquisitor - map deep link / exported-component "
                    "attack surface straight from an APK (no apktool).")
    ap.add_argument("target", help="APK / XAPK / APKM / APKS file, or an AndroidManifest.xml "
                                    "(binary or apktool-decoded text).")
    ap.add_argument("-f", "--collab", help="File of collaborator URLs for redirect PoCs "
                                            "(one per line).")
    ap.add_argument("--json", metavar="FILE", help="Write JSON report.")
    ap.add_argument("--md", metavar="FILE", help="Write Markdown report.")
    ap.add_argument("--min-severity", choices=list(SEV_ORDER),
                    help="Only show findings at/above this severity.")
    ap.add_argument("--no-color", action="store_true", help="Disable colored output.")
    ap.add_argument("-q", "--quiet", action="store_true", help="Suppress console report "
                                                               "(use with --json/--md).")
    args = ap.parse_args()

    if args.no_color:
        C.enabled = False
    if not os.path.exists(args.target):
        sys.exit(f"[-] No such file: {args.target}")

    try:
        root, source = load_manifest_root(args.target)
    except (axml.AXMLError, ET.ParseError) as e:
        sys.exit(f"[-] Failed to parse manifest: {e}")

    model = parse_manifest(root)
    collab = read_collab(args.collab)
    findings = analyze(model, collab)

    if args.min_severity:
        cut = SEV_ORDER[args.min_severity]
        findings = [f for f in findings if SEV_ORDER.get(f.severity, 9) <= cut]

    if not args.quiet:
        print_console(model, findings, source)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(to_dict(model, findings, source), fh, indent=2, ensure_ascii=False)
        print(green(f"[+] JSON report -> {args.json}"))
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(model, findings, source))
        print(green(f"[+] Markdown report -> {args.md}"))

    # exit code reflects worst severity (handy in CI / scripts)
    worst = min((SEV_ORDER.get(f.severity, 9) for f in findings), default=9)
    sys.exit(2 if worst <= SEV_ORDER["HIGH"] else (1 if worst <= SEV_ORDER["MEDIUM"] else 0))


if __name__ == "__main__":
    main()
