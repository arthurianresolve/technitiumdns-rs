#!/usr/bin/env python3
"""Build a Linux test tarball without changing the host or starting a service."""

import gzip
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def cargo(*args):
    return subprocess.check_output(["cargo", "+1.99.1", *args], cwd=ROOT, text=True)


def package():
    target = subprocess.check_output(["rustc", "+1.99.1", "-vV"], text=True).split("host: ")[1].splitlines()[0]
    if not target.endswith("-unknown-linux-gnu"):
        raise SystemExit(f"Linux GNU test packaging requires a Linux GNU host, got {target}")
    metadata = json.loads(cargo("metadata", "--locked", "--format-version=1", "--filter-platform", target))
    build_messages = cargo("build", "--release", "--locked", "-p", "tdnsd", "--target", target,
                           "--message-format=json-render-diagnostics")
    built = {message["package_id"] for message in map(json.loads, build_messages.splitlines())
             if message["reason"] == "compiler-artifact"}
    packages = {p["id"]: p for p in metadata["packages"]}
    daemon = next(packages[p] for p in metadata["workspace_members"] if packages[p]["name"] == "tdnsd")
    build_root = Path(metadata["target_directory"])
    name = f"tdnsd-{daemon['version']}-{target}"
    artifact_dir = build_root / "linux-package"
    artifact_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=artifact_dir) as temporary:
        temporary = Path(temporary)
        bundle = temporary / name
        (bundle / "bin").mkdir(parents=True)
        shutil.copy2(build_root / target / "release" / "tdnsd", bundle / "bin")
        shutil.copy2(ROOT / "LICENSE", bundle)
        shutil.copy2(ROOT / "packaging/linux/README.md", bundle)
        copy_notices(bundle / "notices", built - {daemon["id"]}, packages, set(metadata["workspace_members"]))
        archive = temporary / (name + ".tar.gz")
        with archive.open("wb") as file, gzip.GzipFile(fileobj=file, filename="", mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as tar:
                tar.add(bundle, arcname=name, filter=normalize)
        result = artifact_dir / archive.name
        archive.replace(result)
        print(result)


def normalize(entry):
    entry.uid = entry.gid = entry.mtime = 0
    entry.uname = entry.gname = ""
    entry.mode = 0o755 if entry.isdir() or entry.name.endswith("/bin/tdnsd") else 0o644
    return entry


def copy_notices(destination, built, packages, workspace_members):
    destination.mkdir()
    inventory = []
    for package_id in sorted(built):
        item = packages[package_id]
        inventory.append({"name": item["name"], "version": item["version"],
                          "license": item["license"], "source": item["source"]})
        if package_id in workspace_members:
            # Workspace members share the root licence packaged with the daemon.
            continue
        crate_root = Path(item["manifest_path"]).parent
        directory = destination / f"{item['name']}-{item['version']}"
        candidates = [p for p in crate_root.iterdir()
                      if p.is_file() and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT"))]
        if item["license_file"]:
            candidates.append(crate_root / item["license_file"])
        if not candidates:
            raise ValueError(f"no licence files found for {item['name']}")
        directory.mkdir(parents=True, exist_ok=True)
        for notice in sorted(set(candidates)):
            shutil.copyfile(notice, directory / notice.name)
    (destination / "dependencies.json").write_text(json.dumps(sorted(inventory, key=lambda p: p["name"]), indent=2) + "\n")


if __name__ == "__main__":
    package()
