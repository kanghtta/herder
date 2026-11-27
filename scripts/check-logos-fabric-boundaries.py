#!/usr/bin/env python3
"""Check the dependency and wire boundaries of the herder Fabric bridge."""

import os
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
BRIDGE = ROOT / "crates/herder-daemon/src/fabric_bridge"
LOGOS_CRATE = re.compile(r"logos-[\w-]+")
SANITIZED_FIELDS = {
    "SanitizedSessionSummary": {
        "pub session_id: String,",
        "pub provider: String,",
        "pub title: String,",
        "pub status: String,",
        "pub branch: Option<String>,",
        "pub permission_mode: String,",
    },
    "SanitizedProviderStatus": {
        "pub provider: String,",
        "pub account_count: usize,",
    },
}


def cargo_files():
    yield ROOT / "Cargo.lock"
    for directory, subdirectories, files in os.walk(ROOT):
        parent = Path(directory)
        subdirectories[:] = sorted(
            name for name in subdirectories if name != ".git" and parent / name != ROOT / "target"
        )
        if "Cargo.toml" in files:
            yield parent / "Cargo.toml"


def check():
    failures = []
    for path in cargo_files():
        if LOGOS_CRATE.search(path.read_text(encoding="utf-8")):
            failures.append(f"{path.relative_to(ROOT)} contains a logos-* reference")

    wire = (BRIDGE / "mod.rs").read_text(encoding="utf-8")
    delegation = (BRIDGE / "delegation.rs").read_text(encoding="utf-8")
    server = (BRIDGE / "server.rs").read_text(encoding="utf-8")
    compact_server = re.sub(r"\s+", "", server)
    for source, fragment in (
        (delegation, 'b"logos:delegation:v1:"'),
        (delegation, "signature::ED25519"),
        (delegation, ".verify("),
        (delegation, "mode == PermissionMode::FullAccess && !self.allow_full_access"),
        (delegation, "Err(BridgeError::FullAccessDenied)"),
        (wire, '"full_access_denied"'),
        (server, "Permissions::from_mode(0o600)"),
        (compact_server, "stream.peer_cred()"),
        (compact_server, "cred.uid()==Uid::current().as_raw()"),
    ):
        if fragment not in source:
            failures.append(f"bridge is missing {fragment}")

    for name, expected_fields in SANITIZED_FIELDS.items():
        definition = re.search(
            rf"^pub struct {name} \{{\n(.*?)^\}}", wire, flags=re.MULTILINE | re.DOTALL
        )
        if definition is None:
            failures.append(f"bridge is missing {name}")
            continue
        fields = {
            line.strip()
            for line in definition[1].splitlines()
            if line.strip() and not line.lstrip().startswith("//")
        }
        if fields != expected_fields:
            failures.append(f"{name} differs from the allowed wire fields")

    if re.search(r"\b(?:config_dir|endpoint|key|key_secret|access_token|refresh_token)\b", server):
        failures.append("bridge server references restricted account fields")
    return failures


def main():
    try:
        failures = check()
    except (OSError, UnicodeError) as error:
        failures = [f"could not inspect boundary sources ({type(error).__name__})"]
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("ALL HERDER FABRIC BOUNDARY GATES PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
