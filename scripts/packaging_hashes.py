#!/usr/bin/env python3
"""Fill SHA-256 hashes, version, and release tag URLs into Homebrew, WinGet, and Scoop manifests.

The manifests shipped in packaging/ are TEMPLATES: their sha256 / InstallerSha256 / hash
fields are zeroed placeholders because the release artifacts do not exist at commit time.
Run this script at release time, pointing it at a directory that contains the published
Linux and Windows release assets, to produce submittable manifests.
(macOS is currently not supported for the time being.)

Usage:
    python scripts/packaging_hashes.py --repo guap --version 2026.12.20-abcd --tag 2026.12.20-abcd --assets-dir ./dist

Exit status is non-zero if any expected asset, manifest file, or template field is missing or unmatched.
"""
import argparse
import hashlib
import os
import re
import sys

SAFE_TOKEN_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
G10_TAG_RE = re.compile(r"\A(\d{4})\.(\d{2})\.(\d{2})-[0-9a-f]{4}\Z")

ASSETS = {
    "guap": {
        "homebrew": [
            ("x86_64-unknown-linux-gnu", "guap-x86_64-unknown-linux-gnu.tar.gz"),
        ],
        "winget": "guap-x86_64-pc-windows-msvc.zip",
        "scoop": "guap-x86_64-pc-windows-msvc.zip",
    },
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_token(label, value):
    if not SAFE_TOKEN_RE.fullmatch(value) or ".." in value:
        raise ValueError(f"Invalid {label} {value!r}: expected safe identifier without '..'")


def _ensure_safe_path(root_abs, root_real, path, label):
    if os.path.islink(path):
        raise RuntimeError(f"Refusing symlink for {label}: {path}")
    path_abs = os.path.abspath(path)
    target_real = os.path.realpath(path_abs)
    root_norm = os.path.normcase(root_real)
    target_norm = os.path.normcase(target_real)
    try:
        inside = os.path.commonpath([root_norm, target_norm]) == root_norm
    except ValueError:
        inside = False
    if not inside:
        raise RuntimeError(f"Path escapes repository root for {label}: {path}")
    # Walk un-dereferenced components relative to root_abs so Windows 8.3 short names
    # (e.g. ADMINI~1 vs Administrator) never produce spurious '..' segments.
    rel = os.path.relpath(path_abs, root_abs)
    cur = root_abs
    for part in rel.split(os.sep):
        if part in ("", "."):
            continue
        if part == "..":
            raise RuntimeError(f"Path escapes repository root for {label}: {path}")
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise RuntimeError(f"Refusing symlink component for {label}: {cur}")


def _replace_exact(text, pattern, repl, desc, flags=0):
    updated, count = re.subn(pattern, repl, text, flags=flags)
    if count != 1:
        raise RuntimeError(f"Expected exactly 1 match for {desc}, found {count}")
    return updated


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, choices=sorted(ASSETS))
    ap.add_argument("--version", required=True)
    ap.add_argument("--tag", default=None, help="GitHub release tag (defaults to version for G10 tags, else v<version>)")
    ap.add_argument("--assets-dir", required=True)
    ap.add_argument("--root", default=None, help="Repository root containing packaging/ (defaults to parent of scripts/)")
    args = ap.parse_args(argv)

    assets_dir = args.assets_dir
    repo = args.repo
    version = args.version
    tag = args.tag if args.tag is not None else (version if G10_TAG_RE.fullmatch(version) else f"v{version}")
    cfg = ASSETS[repo]

    try:
        _validate_token("version", version)
        _validate_token("tag", tag)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    # Verify assets exist
    missing = []
    for _, name in cfg["homebrew"]:
        if not os.path.isfile(os.path.join(assets_dir, name)):
            missing.append(name)
    if not os.path.isfile(os.path.join(assets_dir, cfg["winget"])):
        missing.append(cfg["winget"])
    if cfg.get("scoop") and cfg["scoop"] != cfg["winget"]:
        if not os.path.isfile(os.path.join(assets_dir, cfg["scoop"])):
            missing.append(cfg["scoop"])
    if missing:
        print("Missing release assets:", file=sys.stderr)
        for m in missing:
            print("  - " + m, file=sys.stderr)
        return 1

    root = os.path.abspath(args.root) if args.root else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    root_real = os.path.realpath(root)

    try:
        # Phase 1: Validate paths and transform ALL manifests in memory before mutating disk.
        writes = []

        formula = os.path.join(root, "packaging", "homebrew", repo + ".rb")
        _ensure_safe_path(root, root_real, formula, "Homebrew formula")
        if not os.path.isfile(formula):
            raise RuntimeError(f"Missing Homebrew formula: {formula}")
        with open(formula, encoding="utf-8") as f:
            ftext = f.read()
        ftext = _replace_exact(
            ftext,
            r'^([ \t]*version[ \t]+")[^"]+(")',
            lambda m: m.group(1) + version + m.group(2),
            f"{formula} version field",
            flags=re.MULTILINE,
        )
        for _, name in cfg["homebrew"]:
            asset_path = os.path.join(assets_dir, name)
            digest = sha256_file(asset_path)
            pattern = (
                r'(url "https://github\.com/(?:TitanHold|adpaolucci)/'
                + re.escape(repo)
                + r'/releases/download/)[^"/\r\n]+(/'
                + re.escape(name)
                + r'"\r?\n[ \t]*sha256 ")[0-9A-Fa-f]{64}(")'
            )
            ftext = _replace_exact(
                ftext,
                pattern,
                lambda m, d=digest: m.group(1) + tag + m.group(2) + d + m.group(3),
                f"{formula} url/sha256 block for {name}",
                flags=re.MULTILINE,
            )
        writes.append((formula, ftext))

        winget_base = os.path.join(root, "packaging", "winget", "manifests", "t", "TitanHold", repo)
        _ensure_safe_path(root, root_real, winget_base, "WinGet base directory")
        if not os.path.isdir(winget_base):
            raise RuntimeError(f"Missing WinGet manifests directory: {winget_base}")
        target_dir = os.path.join(winget_base, version)
        _ensure_safe_path(root, root_real, target_dir, "WinGet target directory")
        rename_src = None
        if os.path.exists(target_dir) and not os.path.isdir(target_dir):
            raise RuntimeError(f"WinGet target path exists and is not a directory: {target_dir}")
        if os.path.isdir(target_dir):
            src_dir = target_dir
        else:
            candidates = [
                os.path.join(winget_base, entry)
                for entry in sorted(os.listdir(winget_base))
                if not os.path.islink(os.path.join(winget_base, entry))
                and os.path.isfile(os.path.join(winget_base, entry, f"TitanHold.guap.installer.yaml"))
            ]
            if len(candidates) != 1:
                raise RuntimeError(
                    f"Expected version dir '{target_dir}' or exactly 1 template dir in '{winget_base}', "
                    f"found {len(candidates)}"
                )
            src_dir = candidates[0]
            rename_src = src_dir
            _ensure_safe_path(root, root_real, src_dir, "WinGet template directory")

        req_names = (
            f"TitanHold.guap.yaml",
            f"TitanHold.guap.locale.en-US.yaml",
            f"TitanHold.guap.installer.yaml",
        )
        for fname in req_names:
            src_file = os.path.join(src_dir, fname)
            _ensure_safe_path(root, root_real, src_file, f"WinGet manifest {fname}")
            if not os.path.isfile(src_file):
                raise RuntimeError(f"Missing required WinGet manifest: {src_file}")

        version_src = os.path.join(src_dir, req_names[0])
        locale_src = os.path.join(src_dir, req_names[1])
        installer_src = os.path.join(src_dir, req_names[2])

        with open(version_src, encoding="utf-8") as f:
            vtext = f.read()
        vtext = _replace_exact(
            vtext,
            r"^(PackageVersion:[ \t]*)\S+",
            lambda m: m.group(1) + version,
            f"{version_src} PackageVersion",
            flags=re.MULTILINE,
        )

        with open(locale_src, encoding="utf-8") as f:
            ltext = f.read()
        ltext = _replace_exact(
            ltext,
            r"^(PackageVersion:[ \t]*)\S+",
            lambda m: m.group(1) + version,
            f"{locale_src} PackageVersion",
            flags=re.MULTILINE,
        )
        ltext = _replace_exact(
            ltext,
            r"^(ReleaseNotesUrl:[ \t]*https://github\.com/(?:TitanHold|adpaolucci)/"
            + re.escape(repo)
            + r"/releases/tag/)\S+",
            lambda m: m.group(1) + tag,
            f"{locale_src} ReleaseNotesUrl",
            flags=re.MULTILINE,
        )

        with open(installer_src, encoding="utf-8") as f:
            itext = f.read()
        itext = _replace_exact(
            itext,
            r"^(PackageVersion:[ \t]*)\S+",
            lambda m: m.group(1) + version,
            f"{installer_src} PackageVersion",
            flags=re.MULTILINE,
        )
        winget_digest = sha256_file(os.path.join(assets_dir, cfg["winget"]))
        itext = _replace_exact(
            itext,
            r"^([ \t]*InstallerUrl:[ \t]*https://github\.com/(?:TitanHold|adpaolucci)/"
            + re.escape(repo)
            + r"/releases/download/)[^/\s]+(/"
            + re.escape(cfg["winget"])
            + r")[ \t]*$",
            lambda m: m.group(1) + tag + m.group(2),
            f"{installer_src} InstallerUrl",
            flags=re.MULTILINE,
        )
        itext = _replace_exact(
            itext,
            r"^([ \t]*InstallerSha256:[ \t]*)[0-9A-Fa-f]{64}[ \t]*$",
            lambda m: m.group(1) + winget_digest,
            f"{installer_src} InstallerSha256",
            flags=re.MULTILINE,
        )
        tag_date = G10_TAG_RE.fullmatch(tag)
        if tag_date and re.search(r"^[ \t]*ReleaseDate:", itext, flags=re.MULTILINE):
            release_date = f"{tag_date.group(1)}-{tag_date.group(2)}-{tag_date.group(3)}"
            itext = _replace_exact(
                itext,
                r"^([ \t]*ReleaseDate:[ \t]*)\d{4}-\d{2}-\d{2}[ \t]*$",
                lambda m: m.group(1) + release_date,
                f"{installer_src} ReleaseDate",
                flags=re.MULTILINE,
            )

        writes.extend([
            (os.path.join(target_dir, req_names[0]), vtext),
            (os.path.join(target_dir, req_names[1]), ltext),
            (os.path.join(target_dir, req_names[2]), itext),
        ])

        if cfg.get("scoop"):
            scoop_name = cfg["scoop"]
            scoop_path = os.path.join(root, "packaging", "scoop", repo + ".json")
            _ensure_safe_path(root, root_real, scoop_path, "Scoop manifest")
            if not os.path.isfile(scoop_path):
                raise RuntimeError(f"Missing Scoop manifest: {scoop_path}")
            scoop_digest = sha256_file(os.path.join(assets_dir, scoop_name))
            with open(scoop_path, encoding="utf-8") as f:
                stext = f.read()
            stext = _replace_exact(
                stext,
                r'^([ \t]*"version":[ \t]*")[^"]+(")',
                lambda m: m.group(1) + version + m.group(2),
                f"{scoop_path} version field",
                flags=re.MULTILINE,
            )
            stext = _replace_exact(
                stext,
                r'("url":[ \t]*"https://github\.com/(?:TitanHold|adpaolucci)/'
                + re.escape(repo)
                + r'/releases/download/)[^"/\r\n]+(/'
                + re.escape(scoop_name)
                + r'",\r?\n[ \t]*"hash":[ \t]*")[0-9A-Fa-f]{64}(")',
                lambda m, d=scoop_digest: m.group(1) + tag + m.group(2) + d + m.group(3),
                f"{scoop_path} url/hash block for {scoop_name}",
                flags=re.MULTILINE,
            )
            autoupdate_tag = tag.replace(version, "$version") if version in tag else tag
            stext = _replace_exact(
                stext,
                r'("autoupdate":[\s\S]*?"url":[ \t]*"https://github\.com/(?:TitanHold|adpaolucci)/'
                + re.escape(repo)
                + r'/releases/download/)[^"/\r\n]+(/'
                + re.escape(scoop_name)
                + r'")',
                lambda m, t=autoupdate_tag: m.group(1) + t + m.group(2),
                f"{scoop_path} autoupdate url",
                flags=re.MULTILINE,
            )
            writes.append((scoop_path, stext))

        # Phase 2: All checks passed — apply rename and writes.
        if rename_src is not None:
            os.rename(rename_src, target_dir)

        for out_path, content in writes:
            with open(out_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            print("Updated", out_path)
    except (RuntimeError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print("Done. Review the diff before submitting.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
