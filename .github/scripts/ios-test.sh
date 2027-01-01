#!/usr/bin/env bash
# Run rabbit's library unit tests on an iOS simulator.
#
# Requirements: macOS with Xcode installed (`xcrun simctl`), and
#   rustup target add aarch64-apple-ios-sim
#
# Set IOS_SIMULATOR_UDID to test on a specific simulator; otherwise an already
# booted simulator is reused, or the first available iPhone simulator is booted.
set -euo pipefail

TARGET="aarch64-apple-ios-sim"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-13.0}"

if ! rustup target list --installed | grep -qx "$TARGET"; then
  echo "error: Rust target $TARGET is not installed; run: rustup target add $TARGET" >&2
  exit 1
fi

udid="${IOS_SIMULATOR_UDID:-}"
booted_by_script=0

if [ -z "$udid" ]; then
  udid="$(xcrun simctl list devices booted | python3 -c '
import re, sys
for line in sys.stdin:
    match = re.search(r"\(([0-9A-Fa-f-]{36})\)\s+\(Booted\)", line)
    if match:
        print(match.group(1))
        break
')"
fi

if [ -z "$udid" ]; then
  udid="$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
for runtime, entries in devices.items():
    if "iOS" not in runtime:
        continue
    for device in entries:
        if device.get("isAvailable") and "iPhone" in device.get("name", ""):
            print(device["udid"])
            sys.exit(0)
sys.exit("no available iPhone simulator found")
')"
  xcrun simctl boot "$udid"
  booted_by_script=1
fi

cleanup() {
  if [ "$booted_by_script" = "1" ] && [ "${KEEP_SIMULATOR:-0}" != "1" ]; then
    xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

xcrun simctl bootstatus "$udid" -b

export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUNNER="xcrun simctl spawn $udid"
cargo test --lib --target "$TARGET" --no-fail-fast "$@"
