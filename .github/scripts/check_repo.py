"""Check version alignment and keep generated artifacts/local paths untracked."""

import json
import re
import subprocess
import tomllib
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[2]


def read_toml(path: Path) -> dict:
    with path.open("rb") as file:
        return tomllib.load(file)


workspace = read_toml(ROOT / "Cargo.toml")
version = workspace["workspace"]["package"]["version"]
mcp_manifest = read_toml(ROOT / "crates/devdoctor-mcp/Cargo.toml")
cli_manifest = read_toml(ROOT / "crates/devdoctor-cli/Cargo.toml")
extension_manifest = read_toml(ROOT / "zed-extension/Cargo.toml")
extension_metadata = read_toml(ROOT / "zed-extension/extension.toml")

assert mcp_manifest["dependencies"]["devdoctor-core"]["version"] == version
assert cli_manifest["dependencies"]["devdoctor-core"]["version"] == version
assert extension_manifest["package"]["version"] == version
assert extension_metadata["version"] == version

for relative_path in ("server.json", "docs/mcp-server.json"):
    metadata = json.loads((ROOT / relative_path).read_text(encoding="utf-8"))
    assert metadata["version"] == version, f"{relative_path}: server version drift"
    package = metadata["packages"][0]
    assert package["version"] == version, f"{relative_path}: package version drift"

mcp_source = (ROOT / "crates/devdoctor-mcp/src/main.rs").read_text(encoding="utf-8")
assert 'env!("CARGO_PKG_VERSION")' in mcp_source

tracked_files = subprocess.check_output(
    ["git", "ls-files", "-z"], cwd=ROOT
).split(b"\0")
local_path_patterns = (
    re.compile(
        rb"[A-Za-z]:" + re.escape(b"\\") + b"Users" + re.escape(b"\\")
        + rb"[^\\\r\n]+" + re.escape(b"\\"),
        re.IGNORECASE,
    ),
    re.compile(rb"[A-Za-z]:" + re.escape(b"\\") + b"bannawat" + re.escape(b"\\"), re.IGNORECASE),
    re.compile(b"/" + b"Users" + b"/" + rb"[^/\s]+/"),
    re.compile(b"/" + b"home" + b"/" + rb"[^/\s]+/"),
)
assert local_path_patterns[0].search(b"C:" + b"\\" + b"Users" + b"\\" + b"person" + b"\\project")
assert local_path_patterns[1].search(b"C:" + b"\\" + b"bannawat" + b"\\project")
assert local_path_patterns[2].search(b"/" + b"Users" + b"/" + b"person" + b"/project")
assert local_path_patterns[3].search(b"/" + b"home" + b"/" + b"person" + b"/project")
for encoded_path in tracked_files:
    if not encoded_path:
        continue
    relative_path = encoded_path.decode("utf-8")
    if "target" in PurePosixPath(relative_path).parts:
        raise SystemExit(f"generated target artifact is tracked: {relative_path}")
    if relative_path.endswith(".wasm"):
        raise SystemExit(f"generated wasm artifact is tracked: {relative_path}")
    contents = (ROOT / relative_path).read_bytes()
    for pattern in local_path_patterns:
        if pattern.search(contents):
            raise SystemExit(f"local filesystem path found in tracked file: {relative_path}")

print(f"Repository hygiene and package metadata checks passed for version {version}.")
