#!/usr/bin/env python3
"""Regenerate assets/licenses.txt: every package built into the Linux binary, its declared
licence and the licence files it ships. Run by scripts/prepare-rpm.sh; run it by hand after a
dependency change. Needs the crates in the local cargo cache (cargo build once is enough).

File format (read by src/licenses.rs):
  @@PKG<TAB>name<TAB>version<TAB>declared licence<TAB>text refs separated by commas: id@file name(s) the
                                                    package ships it as (joined with +)
  @@TEXT<TAB>id<TAB>(unused)           then the text, then a line holding only  @@END
"""
import glob, hashlib, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "assets", "licenses.txt")
CARGO = os.environ.get("CARGO", "cargo")
TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]
FILE_RE = re.compile(r"^(licen[cs]e|copying|unlicense|notice|copyright)", re.I)

pkgs = {}
for target in TARGETS:
    out = subprocess.run(
        [CARGO, "tree", "--offline", "--locked", "--target", target, "-e", "normal,build",
         "--prefix", "none", "--format", "{p}|{l}"],
        cwd=ROOT, check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        line = line.replace(" (proc-macro)", "").replace(" (*)", "")
        head, _, lic = line.partition("|")
        m = re.match(r"(\S+) v(\S+)", head)
        if m:
            pkgs[(m.group(1), m.group(2))] = lic.strip()

# The app itself is listed by the program (it embeds LICENSE), not here.
pkgs.pop(("lockscope", os.environ.get("PV_VERSION", "")), None)
pkgs = {k: v for k, v in pkgs.items() if k[0] != "lockscope"}

roots = glob.glob(os.path.expanduser("~/.cargo/registry/src/*/"))
extra = os.environ.get("PV_VENDOR")
if extra:
    roots.insert(0, extra + "/")

def source_dir(name, version):
    for r in roots:
        for cand in (os.path.join(r, f"{name}-{version}"), os.path.join(r, name)):
            if os.path.isdir(cand):
                return cand
    return None

def license_files(d):
    found = []
    for entry in sorted(os.listdir(d)):
        p = os.path.join(d, entry)
        if os.path.isfile(p) and FILE_RE.match(entry):
            found.append(p)
        elif os.path.isdir(p) and entry.lower() in ("licenses", "license", "licences"):
            found += [os.path.join(p, f) for f in sorted(os.listdir(p)) if os.path.isfile(os.path.join(p, f))]
        elif os.path.isdir(p) and entry.lower() == "fonts":
            # Bundled fonts keep their licences next to them (epaint_default_fonts).
            found += [os.path.join(p, f) for f in sorted(os.listdir(p)) if f.lower().endswith(".txt")]
    return found

texts = {}     # sha -> [id, text, set(names)]
entries = []
missing = []
for (name, version), lic in sorted(pkgs.items(), key=lambda kv: (kv[0][0].lower(), kv[0][1])):
    d = source_dir(name, version)
    ids = []  # (text id, [file names in this package])
    if d is None:
        missing.append(f"{name} {version} (sources not found)")
    else:
        for path in license_files(d):
            try:
                body = open(path, encoding="utf-8", errors="replace").read().lstrip("\n\r").rstrip()
            except OSError:
                continue
            if not body:
                continue
            key = hashlib.sha256(body.encode()).hexdigest()
            if key not in texts:
                texts[key] = [f"t{len(texts) + 1}", body, set()]
            texts[key][2].add(os.path.basename(path))
            tid = texts[key][0]
            if tid not in [i[0] for i in ids]:
                ids.append((tid, []))
            next(i for i in ids if i[0] == tid)[1].append(os.path.basename(path))
        if not ids:
            missing.append(f"{name} {version} (ships no licence file)")
    entries.append((name, version, lic or "unspecified", ids))

# A package that ships no licence file still declares one. Give it the standard text of what it
# declares, marked as such, with no invented copyright holder.
def add_text(body, label):
    # Keyed apart from real files, so "standard text" is never shown for a package that ships one.
    key = "standard:" + hashlib.sha256(body.encode()).hexdigest()
    if key not in texts:
        texts[key] = [f"t{len(texts) + 1}", body, set()]
    texts[key][2].add(label)
    return texts[key][0]

apache = next((t[1] for t in texts.values() if "Apache License" in t[1] and "Version 2.0, January 2004" in t[1]
               and "TERMS AND CONDITIONS" in t[1] and len(t[1]) < 13000), None)
mit_body = next((t[1] for t in texts.values() if "Permission is hereby granted, free of charge" in t[1]
                 and "Apache" not in t[1] and len(t[1]) < 1600), None)
if mit_body:
    mit_body = re.sub(r"^.*Copyright.*\n?", "", mit_body, flags=re.M)
    mit_body = "Copyright (c) <the authors of {name}; the package does not state them>\n\n" + mit_body.lstrip()
def has_text(ids, needle):
    return any(needle in t[1] for t in texts.values() if t[0] in [i[0] for i in ids])

for i, (name, version, lic, ids) in enumerate(entries):
    extra_ids = []
    # Add the standard text for a declared MIT / Apache-2.0 that the package's own files do not
    # cover (every text for a package with no file; the code licence of the font crate).
    if apache and "Apache-2.0" in lic and not has_text(ids, "Apache License"):
        extra_ids.append((add_text(apache, "standard"), ["standard Apache-2.0 text (the package ships none)"]))
    if mit_body and re.search(r"\bMIT\b", lic) and not has_text(ids, "Permission is hereby granted, free of charge"):
        extra_ids.append((add_text(mit_body.replace("{name}", name), "standard"), ["standard MIT text (the package ships none)"]))
    if extra_ids:
        entries[i] = (name, version, lic, ids + extra_ids)
        missing = [m for m in missing if not m.startswith(f"{name} {version} ")]

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8") as f:
    for name, version, lic, ids in entries:
        f.write(f"@@PKG\t{name}\t{version}\t{lic}\t{','.join(t + '@' + '+'.join(n) for t, n in ids)}\n")
    for _, (tid, body, names) in sorted(texts.items(), key=lambda kv: int(kv[1][0][1:])):
        assert "\n@@END" not in body and not body.startswith("@@")
        f.write(f"@@TEXT\t{tid}\t{', '.join(sorted(names))}\n{body}\n@@END\n")
print(f"gen-licenses: {len(entries)} packages, {len(texts)} distinct texts, {os.path.getsize(OUT)//1024} KiB -> {os.path.relpath(OUT, ROOT)}")
for m in missing:
    print("  note:", m, file=sys.stderr)
