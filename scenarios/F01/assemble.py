"""Assemble a local scenario from verified inputs. No program or container is started."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TAG = "F01"
PLAN = "13e04ee25d48937c18a635b3d6e3d693a68e4544504e3402608e9eccea295b82"
BASE = "47dab681b8fde54bad37e77cd48ecfc99db7a2869befb8625947f256f530e1bd"
BOM = "6c78a228079a484eada030ddb92773939e9a2bd480639be25e7251fbf7688fac"


def need(ok, message):
    if not ok:
        raise SystemExit(message)


def local(p):
    for q in (p.absolute(), *p.absolute().parents):
        need(not q.drive.startswith("\\\\") and not q.is_symlink()
             and not q.is_junction(), "Use ordinary local paths.")
    return p.resolve()


def read(path, digest):
    path = local(path)
    need(path.is_file(), "Missing " + path.name)
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == digest, "Fingerprint mismatch for " + path.name)
    return raw


def load(folder, pins):
    files = {}
    for name, digest in pins.items():
        need(name == Path(name).as_posix() and not Path(name).anchor
             and ".." not in Path(name).parts and ":" not in name, "Unexpected input name.")
        files[name] = read(folder / name, digest)
    return files


def inputs(base):
    plan = json.loads(read(HERE / "sources.json", PLAN))
    original = load(base, json.loads(read(base / "manifest.json", BASE)))
    changes = load(HERE / "application", plan["files"])
    files = {**original, **changes}
    catalog = json.loads(files["catalog.json"])
    need(list(catalog).index(TAG) + 1 == plan["slot"], "Unexpected network slot.")
    files["catalog.json"] = (json.dumps({TAG: catalog[TAG]}, ensure_ascii=False, indent=2)
                             + "\n").encode()
    return plan, files


def assemble(args, plan, files):
    need(args.suppliers is not None, "Provide a fresh build with --suppliers.")
    suppliers = local(args.suppliers)
    inventory = json.loads(read(suppliers / "bom.json", BOM))
    products = {entry["file"]: entry for entry in inventory["tools"]}
    for dest in plan["install"]:
        name = Path(dest).name
        files[dest] = read(suppliers / name, products[name]["sha256"])
    out = local(args.out)
    need(out.parent.is_dir() and not out.exists()
         and not any(out.is_relative_to(p) for p in (HERE, local(args.base), suppliers)),
         "Choose a new directory outside the source and build trees.")
    manifest = {k: sha256(v).hexdigest() for k, v in sorted(files.items())}
    files["manifest.json"] = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
    with tempfile.TemporaryDirectory(dir=out.parent, prefix="assemble-") as scratch:
        stage = Path(scratch) / "kit"
        for name, raw in files.items():
            path = stage / name
            path.parent.mkdir(exist_ok=True, parents=True)
            with path.open("xb") as stream:
                stream.write(raw)
            need(path.read_bytes() == raw, "Write check failed.")
        stage.rename(out)
    print(TAG, "assembled", len(manifest), "files. Local build only. No services started.")


def main():
    need(sys.version_info >= (3, 12) and sys.flags.isolated and sys.dont_write_bytecode,
         "Use Python 3.12+ with -I -B.")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--base", required=True, type=Path, help="public environments directory")
    cli.add_argument("--suppliers", type=Path, help="supplier build directory")
    cli.add_argument("--out", type=Path, help="new output directory, omit for a read-only check")
    args = cli.parse_args()
    plan, files = inputs(local(args.base))
    if args.out is None:
        print(TAG, "source check only,", len(plan["files"]), "overlay files.",
              "Supplier builds and local runtime have not been checked.")
        return
    assemble(args, plan, files)


if __name__ == "__main__":
    main()
