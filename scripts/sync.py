#!/usr/bin/env python3
"""Publish verified, unchanged legacy APKs; never relabel newer incompatible APKs."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import zlib

ARCHIVE = "https://raw.githubusercontent.com/deeplyarnab/mihon-extensions/469f84e927061cdc9040bc35dbe93357d8dd4455"
UPSTREAM = "https://raw.githubusercontent.com/keiyoushi/extensions/repo/index.json"
SIGNER = "9add655a78e96c4ec7a53ef89dccb557cb5d767489fac5e785d671a5a75d4da2"
PROJECT = "https://github.com/Elfeiz/aniyomi-legacy"
PKG = re.compile(r"eu\.kanade\.tachiyomi\.extension\.[A-Za-z0-9._]+\Z")
APK = re.compile(r"tachiyomi-[A-Za-z0-9._-]+\.apk\Z")
VERSION = re.compile(r"1\.[45]\.\d+\Z")
SAFE_RELEASE = re.compile(r"https://github\.com/keiyoushi/extensions/releases/download/[A-Za-z0-9._-]+/tachiyomi-[A-Za-z0-9._-]+\.apk\Z")


def download(url, limit=20 * 1024 * 1024):
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "aniyomi-legacy-catalogue/1"})
            with urllib.request.urlopen(request, timeout=40) as response:
                data = response.read(limit + 1)
            if len(data) > limit:
                raise ValueError(f"Oversize response: {url}")
            return data
        except (urllib.error.URLError, TimeoutError) as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code not in (429, 500, 502, 503, 504):
                raise
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    raise RuntimeError("unreachable")


def dump(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def boolflag(value):
    flag = int(value)
    if flag not in (0, 1):
        raise ValueError("Invalid content warning")
    return flag


def normalize(entry, url):
    pkg, apk, version = str(entry["pkg"]), str(entry["apk"]), str(entry["version"])
    if not PKG.fullmatch(pkg) or not APK.fullmatch(apk) or not VERSION.fullmatch(version):
        raise ValueError("Unsupported package, APK filename, or API")
    if not apk.endswith("-v" + version + ".apk"):
        raise ValueError("Filename/version mismatch")
    sources = []
    seen = set()
    for source in entry.get("sources") or []:
        # Keep 64-bit source IDs exactly; avoid JavaScript floating-point conversion.
        sid = int(source["id"])
        if not -(2**63) <= sid < 2**63 or sid in seen:
            continue
        seen.add(sid)
        sources.append({"id": sid, "lang": str(source["lang"]), "name": str(source["name"]), "baseUrl": str(source["baseUrl"])})
    code = int(entry["code"])
    if not 0 < code < 2**63:
        raise ValueError("Invalid version code")
    return {
        "name": str(entry["name"]), "pkg": pkg, "apk": apk,
        "lang": str(entry["lang"]), "code": code, "version": version,
        "nsfw": boolflag(entry["nsfw"]), "sources": sources, "_apk_url": url,
    }


def from_upstream(entry):
    url = entry["resources"]["apkUrl"]
    if not SAFE_RELEASE.fullmatch(url):
        raise ValueError("Not an official release URL")
    pkg = entry["packageName"]
    # Preserve the package-declared language; multi-language extension package prefixes are 'all'.
    lang = pkg.split(".")[4]
    return normalize({
        "name": "Tachiyomi: " + entry["name"],
        "pkg": pkg, "apk": url.rsplit("/", 1)[-1],
        "lang": lang, "code": entry["versionCode"], "version": entry["versionName"],
        # Treat unknown/mixed content warnings conservatively.
        "nsfw": int(entry.get("contentWarning") not in {"CONTENT_WARNING_NONE", "CONTENT_WARNING_SAFE"}),
        "sources": [{"id": s["id"], "name": s["name"], "lang": s["language"], "baseUrl": s["homeUrl"]} for s in entry.get("sources", [])]
    }, url)


def candidate_set(archive, upstream):
    chosen = {}
    rejected = []
    for entry in archive:
        try:
            apk = str(entry["apk"])
            normalized = normalize(entry, f"{ARCHIVE}/apk/{apk}")
            if normalized["pkg"] not in chosen or normalized["code"] > chosen[normalized["pkg"]]["code"]:
                chosen[normalized["pkg"]] = normalized
        except (KeyError, ValueError, TypeError) as exc:
            rejected.append({"pkg": entry.get("pkg", "?"), "reason": str(exc)})
    upstream_rows = upstream["extensionList"]["extensions"]
    for entry in upstream_rows:
        if entry.get("extensionLib") not in {"1.4", "1.5"}:
            continue
        try:
            normalized = from_upstream(entry)
            old = chosen.get(normalized["pkg"])
            if old is None or normalized["code"] > old["code"]:
                chosen[normalized["pkg"]] = normalized
        except (KeyError, ValueError, TypeError, IndexError) as exc:
            rejected.append({"pkg": entry.get("packageName", "?"), "reason": str(exc)})
    return chosen, rejected


def signer_fingerprints(output):
    # Android Build Tools report either numbered signers or separate signature schemes.
    pattern = r"^(?:Signer #\d+|V[1-4](?:\.\d+)? Signer(?: #\d+)?:) certificate SHA-256 digest:[ \t]*([0-9A-Fa-f:]+)[ \t]*\r?$"
    return [s.lower().replace(":", "") for s in re.findall(pattern, output, re.MULTILINE)]


def trusted_signer_output(output):
    # The same certificate can be reported in multiple verified schemes.
    # Reject empty output and any different certificate (including additional signers).
    return set(signer_fingerprints(output)) == {SIGNER}


def checked_tool(args):
    try:
        return subprocess.run(args, check=True, capture_output=True, text=True, timeout=60)
    except subprocess.CalledProcessError as exc:
        details = " ".join((exc.stderr or exc.stdout or "no tool output").split())
        raise ValueError(f"{Path(args[0]).name} exited {exc.returncode}: {details[:900]}") from exc


def verify(apk_path, entry, apksigner, aapt):
    result = checked_tool([apksigner, "verify", "--print-certs", str(apk_path)])
    if not trusted_signer_output(result.stdout):
        raise ValueError(f"APK signer check failed; observed fingerprints: {signer_fingerprints(result.stdout)!r}; output: {result.stdout[:400]!r}")
    result = checked_tool([aapt, "dump", "badging", str(apk_path)])
    match = re.search(r"^package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'", result.stdout, re.MULTILINE)
    if not match or (match.group(1), int(match.group(2)), match.group(3)) != (entry["pkg"], entry["code"], entry["version"]):
        raise ValueError(f"Signed package/version mismatch: {result.stdout.splitlines()[:1]!r}; expected {(entry['pkg'], entry['code'], entry['version'])!r}")
    return result.stdout


def png_placeholder():
    # A neutral icon for extensions whose signed APK has an adaptive/non-PNG icon.
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    rows = bytearray()
    for y in range(64):
        rows.append(0)
        for x in range(64):
            book = 14 <= x < 50 and 15 <= y < 49 and (x not in (31, 32))
            rows.extend((244, 249, 253) if book else (67, 82, 122))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(rows))) + chunk(b"IEND", b"")


def extract_icon(apk_path, badging):
    candidates = sorted(re.findall(r"^application-icon-(\d+):'([^']+)'", badging, re.MULTILINE), key=lambda x: int(x[0]), reverse=True)
    with zipfile.ZipFile(apk_path) as apk:
        for _, name in candidates:
            if not name.lower().endswith(".png"):
                continue
            try:
                info = apk.getinfo(name)
                if info.file_size < 1024 * 1024:
                    data = apk.read(info)
                    if data.startswith(b"\x89PNG\r\n\x1a\n"):
                        return data
            except KeyError:
                continue
    return png_placeholder()


def publish_one(entry, out, cache, apksigner, aapt):
    name = entry["apk"]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        cached = cache / "apk" / name if cache else None
        if cached and cached.is_file():
            shutil.copyfile(cached, path)
        else:
            path.write_bytes(download(entry["_apk_url"]))
        try:
            badging = verify(path, entry, apksigner, aapt)
        except (subprocess.SubprocessError, ValueError):
            if cached and cached.is_file():
                path.write_bytes(download(entry["_apk_url"]))
                badging = verify(path, entry, apksigner, aapt)
            else:
                raise
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        icon = extract_icon(path, badging)
        shutil.copyfile(path, out / "apk" / name)
        (out / "icon" / (entry["pkg"] + ".png")).write_bytes(icon)
        public = {key: value for key, value in entry.items() if not key.startswith("_")}
        return public, {"sha256": digest, "source": entry["_apk_url"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--apksigner", required=True)
    parser.add_argument("--aapt", required=True)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--min-success", type=float, default=0.85)
    args = parser.parse_args()
    archive = json.loads(download(ARCHIVE + "/index.min.json"))
    upstream = json.loads(download(UPSTREAM))
    if upstream.get("signingKey", "").lower() != SIGNER:
        raise SystemExit("Upstream signer changed; manual review required.")
    entries, rejected = candidate_set(archive, upstream)
    print(f"Candidates: {len(entries)}; upstream: {len(upstream['extensionList']['extensions'])}", flush=True)
    if not entries:
        raise SystemExit("Refusing empty catalogue.")
    args.out.mkdir(parents=True, exist_ok=True)
    for folder in ("apk", "icon"):
        (args.out / folder).mkdir(exist_ok=True)
    published = []
    provenance = {}
    errors = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(publish_one, e, args.out, args.cache, args.apksigner, args.aapt): e for e in entries.values()}
        for number, future in enumerate(concurrent.futures.as_completed(futures), 1):
            entry = futures[future]
            try:
                public, info = future.result()
                published.append(public)
                provenance[public["apk"]] = info
            except Exception as exc:
                errors.append({"pkg": entry["pkg"], "reason": str(exc)[:1000]})
                if len(errors) <= 12:
                    print(f"Verification rejected {entry['pkg']}: {str(exc)[:1000]}", flush=True)
            if number % 50 == 0 or number == len(futures):
                print(f"{number}/{len(futures)} inspected; {len(published)} verified; {len(errors)} omitted", flush=True)
    if len(published) / len(entries) < args.min_success:
        raise SystemExit(f"Only {len(published)} verified; refusing degraded publication.")
    if args.cache and (args.cache / "index.min.json").is_file():
        prior_count = len(json.loads((args.cache / "index.min.json").read_text()))
        if len(published) < prior_count:
            raise SystemExit("Refusing to shrink previously published catalogue; review failures first.")
    published.sort(key=lambda e: (e["lang"], e["name"].casefold(), e["pkg"]))
    dump(args.out / "index.min.json", published)
    dump(args.out / "repo.json", {"meta": {"name": "Aniyomi Legacy", "shortName": "AL", "website": PROJECT, "signingKeyFingerprint": SIGNER}})
    dump(args.out / "provenance.json", {"signingKeyFingerprint": SIGNER, "apk": dict(sorted(provenance.items()))})
    verified = {e["pkg"]: e["version"] for e in published}
    upstream_rows = upstream["extensionList"]["extensions"]
    backports = [{"pkg": e["packageName"], "name": e["name"], "upstreamVersion": e["versionName"], "legacyVersion": verified.get(e["packageName"])}
                 for e in upstream_rows if e.get("extensionLib") not in {"1.4", "1.5"}]
    dump(args.out / "compatibility.json", {"archive": ARCHIVE, "archiveCount": len(archive), "candidates": len(entries),
         "published": len(published), "omitted": sorted(errors + rejected, key=lambda e: e["pkg"]),
         "upstreamCount": len(upstream_rows), "backportRequired": backports,
         "status": "Signature and manifest verified; source websites have not been runtime-tested."})
    (args.out / "README.md").write_text(
      "# Aniyomi Legacy catalogue\n\n"
      f"Contains {len(published)} unmodified, signature-verified legacy extension APKs.\n\n"
      "This is an independent compatibility mirror, not an official Keiyoushi release. "
      "See the main branch for source, license, attribution, and test coverage. "
      "Website availability is not guaranteed. Only use sources you have authorization to access.\n",
      encoding="utf-8")


if __name__ == "__main__":
    main()
