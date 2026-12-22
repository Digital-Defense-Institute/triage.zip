#!/bin/bash
set -euo pipefail

echo "Starting build_collector.sh..."

# Shared helpers: fetch/download retries, version-aware asset selection, and the
# stub verification run after every collector build.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/collector_common.sh
. "$SCRIPT_DIR/lib/collector_common.sh"

# Use the exact upstream release for the isolated nonpublishing control.
response=$(fetch_with_retry "https://api.github.com/repos/Velocidex/velociraptor/releases/tags/v0.77.6") || exit 1

# Check if response is empty
if [ -z "$response" ]; then
  echo "Error: Empty response from GitHub API" >&2
  exit 1
fi

# Identify the linux-amd64 build host binary (highest numeric version).
asset_info=$(select_velociraptor_asset "$response" "linux-amd64")
download_url=$(echo "$asset_info" | jq -r '.url')

if [ -z "$download_url" ] || [ "$download_url" == "null" ]; then
  echo "Error: Could not find a Linux AMD64 binary in the latest release" >&2
  echo "Debug - Available assets:" >&2
  echo "$response" | jq -r '.assets[].name' >&2
  exit 1
fi

velociraptor_version=$(echo "$asset_info" | jq -r '.version')

if [ -z "$velociraptor_version" ] || [ "$velociraptor_version" == "null" ]; then
  echo "Error: Unable to determine Velociraptor version from asset metadata" >&2
  exit 1
fi

echo "Velociraptor release version: $velociraptor_version"

# Load previously stored version if available
stored_version="unknown"
if [ -f data/velociraptor-version.json ]; then
  stored_version=$(jq -r '.velociraptor_version // "unknown"' data/velociraptor-version.json 2>/dev/null || echo "unknown")
fi

# Skip build only if Velociraptor version AND all triage targets are unchanged
if [ "$stored_version" = "$velociraptor_version" ] && [ "${TRIAGE_TARGETS_CHANGED:-false}" != "true" ] && [ "${LINUX_TRIAGE_TARGETS_CHANGED:-false}" != "true" ] && [ -n "${SKIP_IF_VERSION_UNCHANGED:-}" ]; then
  echo "Velociraptor version unchanged ($velociraptor_version) and all triage targets unchanged; skipping build."
  exit 0
fi

# Log what triggered the build
if [ "$stored_version" != "$velociraptor_version" ]; then
  echo "Build triggered: Velociraptor version changed ($stored_version -> $velociraptor_version)"
fi
if [ "${TRIAGE_TARGETS_CHANGED:-false}" = "true" ]; then
  echo "Build triggered: Windows.Triage.Targets artifact changed"
fi
if [ "${LINUX_TRIAGE_TARGETS_CHANGED:-false}" = "true" ]; then
  echo "Build triggered: Linux.Triage.UAC artifact changed"
fi

# Create data directory for metadata (JSON written after artifact download)
mkdir -p data

echo "Downloading Velociraptor binary from: $download_url"

# Download Velociraptor binary and make it executable
download_velociraptor_asset "$asset_info" "./velociraptor" || exit 1

# Pin both embedded darwin binaries to the exact host version. Resolve all
# assets before downloading so missing per-architecture releases fail clearly.
darwin_amd64_asset=$(select_velociraptor_asset "$response" "darwin-amd64" "$velociraptor_version")
darwin_arm64_asset=$(select_velociraptor_asset "$response" "darwin-arm64" "$velociraptor_version")
if [ "$(echo "$darwin_amd64_asset" | jq -r '.url // empty')" = "" ] || \
   [ "$(echo "$darwin_arm64_asset" | jq -r '.url // empty')" = "" ]; then
  echo "Error: both darwin binaries must match host v${velociraptor_version} (per-arch version skew?)." >&2
  exit 1
fi
echo "Downloading Velociraptor darwin binaries..."
download_velociraptor_asset "$darwin_amd64_asset" "./velociraptor_darwin_amd64" || exit 1
download_velociraptor_asset "$darwin_arm64_asset" "./velociraptor_darwin_arm64" || exit 1

# Download rcodesign to ad-hoc sign the macOS collectors on this Linux host.
# Velociraptor's repack appends the embedded config to the darwin binary, which
# invalidates its code signature; modern macOS then SIGKILLs the collector on
# launch unless it carries a valid signature. rcodesign signs Mach-O binaries
# cross-platform. Pinned + SHA256-verified for supply-chain integrity.
RCODESIGN_VERSION="0.29.0"
RCODESIGN_TARBALL="apple-codesign-${RCODESIGN_VERSION}-x86_64-unknown-linux-musl.tar.gz"
RCODESIGN_URL="https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign%2F${RCODESIGN_VERSION}/${RCODESIGN_TARBALL}"
RCODESIGN_SHA256="dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002"
echo "Downloading rcodesign ${RCODESIGN_VERSION} (macOS collector signer)..."
download_with_retry "$RCODESIGN_URL" "$RCODESIGN_TARBALL" || exit 1
echo "${RCODESIGN_SHA256}  ${RCODESIGN_TARBALL}" | sha256sum -c - || {
  echo "Error: rcodesign tarball SHA256 mismatch — refusing to use it" >&2
  exit 1
}
tar xzf "$RCODESIGN_TARBALL" "apple-codesign-${RCODESIGN_VERSION}-x86_64-unknown-linux-musl/rcodesign"
mv "apple-codesign-${RCODESIGN_VERSION}-x86_64-unknown-linux-musl/rcodesign" ./rcodesign
chmod +x ./rcodesign
rm -rf "$RCODESIGN_TARBALL" "apple-codesign-${RCODESIGN_VERSION}-x86_64-unknown-linux-musl"

# Download and extract Windows.Triage.Targets artifact
mkdir -p ./datastore/artifact_definitions/Windows/Triage
ARTIFACT_URL="https://triage.velocidex.com/artifacts/Windows.Triage.Targets.zip"
echo "Downloading Windows.Triage.Targets artifact..."
download_with_retry "$ARTIFACT_URL" "Windows.Triage.Targets.zip" || exit 1

# Compute SHA256 hash of downloaded artifact for integrity verification
ARTIFACT_SHA256=$(sha256sum Windows.Triage.Targets.zip | cut -d' ' -f1)
echo "Windows.Triage.Targets.zip SHA256: $ARTIFACT_SHA256"

# Require the same targets used by both v0.77.5 comparison runs.
if [[ "$ARTIFACT_SHA256" != 430643ecbc06a874ce9a8fee6c92b8fbb8188aae6f6e42c6f418db9f832938f2 ]]; then
  echo "Windows targets differ from the comparison runs." >&2
  exit 1
fi

# Detect a mid-build republish (release raced our build); curl already ensured
# the download itself is complete.
if [ -n "${TRIAGE_ETAG:-}" ]; then
  verify_download_not_raced "$ARTIFACT_URL" "Windows.Triage.Targets.zip" "$TRIAGE_ETAG" "Windows.Triage.Targets"
fi

# Verify hash against previously stored value (detect tampering if ETag reused)
if [ -f data/velociraptor-version.json ]; then
  STORED_SHA256=$(jq -r '.triage_targets_sha256 // ""' data/velociraptor-version.json 2>/dev/null || echo "")
  STORED_ETAG=$(jq -r '.triage_targets_etag // ""' data/velociraptor-version.json 2>/dev/null || echo "")
  if [ -n "$STORED_SHA256" ] && [ -n "$STORED_ETAG" ] && [ "$STORED_ETAG" = "${TRIAGE_ETAG:-}" ]; then
    # Same ETag but different hash = potential tampering
    if [ "$STORED_SHA256" != "$ARTIFACT_SHA256" ]; then
      echo "SECURITY WARNING: Hash mismatch detected!" >&2
      echo "  ETag is unchanged: $STORED_ETAG" >&2
      echo "  Previous SHA256:   $STORED_SHA256" >&2
      echo "  Current SHA256:    $ARTIFACT_SHA256" >&2
      echo "This could indicate artifact tampering or cache inconsistency." >&2
      echo "Failing build for manual investigation." >&2
      rm -f Windows.Triage.Targets.zip
      exit 1
    fi
    echo "Hash verified: matches previously stored value"
  fi
fi

unzip -o Windows.Triage.Targets.zip -d ./datastore/artifact_definitions/Windows/Triage
rm Windows.Triage.Targets.zip

# Verify and extract the pinned Linux.Triage.UAC artifact
mkdir -p ./datastore/artifact_definitions/Linux/Triage
# Linux.Triage.UAC built from velociraptor-triage-collector commit
# dcf0b1fbcc2e7294c930b10df7438ac17e89aeb1 (guarded PE profile based on PR 44).
# Restore the live download and ETag check once the corrected upstream bundle passes CI.
LINUX_ARTIFACT_SHA256=6ecbb8a964980d59bc309700a2dbae631423d99a2b3d1f1b0ec624feb1bfd242
echo "$LINUX_ARTIFACT_SHA256  Linux.Triage.UAC.candidate.zip" | sha256sum --check --strict || exit 1
cp Linux.Triage.UAC.candidate.zip Linux.Triage.UAC.zip || exit 1
unset LINUX_TRIAGE_ETAG

unzip -o Linux.Triage.UAC.zip -d ./datastore/artifact_definitions/Linux/Triage
rm Linux.Triage.UAC.zip

# Capture build timestamp in ISO 8601 UTC format
BUILD_TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Write metadata JSON using jq for proper escaping (prevents JSON injection)
echo "Writing build metadata..."
METADATA_ARGS=(--arg ver "$velociraptor_version" --arg sha "$ARTIFACT_SHA256" --arg linux_sha "$LINUX_ARTIFACT_SHA256" --arg ts "$BUILD_TIMESTAMP")
METADATA_FIELDS='velociraptor_version: $ver, triage_targets_sha256: $sha, linux_triage_targets_sha256: $linux_sha, last_build_timestamp: $ts'

if [ -n "${TRIAGE_ETAG:-}" ]; then
  METADATA_ARGS+=(--arg etag "$TRIAGE_ETAG")
  METADATA_FIELDS="$METADATA_FIELDS, triage_targets_etag: \$etag"
fi
if [ -n "${LINUX_TRIAGE_ETAG:-}" ]; then
  METADATA_ARGS+=(--arg linux_etag "$LINUX_TRIAGE_ETAG")
  METADATA_FIELDS="$METADATA_FIELDS, linux_triage_targets_etag: \$linux_etag"
fi

jq -n "${METADATA_ARGS[@]}" "{$METADATA_FIELDS}" > data/velociraptor-version.json
echo "Metadata written to data/velociraptor-version.json"

echo "Validating artifact definitions..."
verify_triage_artifacts ./velociraptor

# Build the x64 collector
echo "Building Windows x64 collector..."
./velociraptor collector --datastore ./datastore/ ./config/spec.yaml
verify_collector_not_stub ./datastore/Velociraptor_Triage_Collector.exe

# Verify the executable code in the normally repacked Windows collector against
# the exact official AMD64 asset previously checked for the materializer fix.
windows_asset=$(jq -ce --arg name "velociraptor-v$velociraptor_version-windows-amd64.exe.gz" '
  [.assets[] | select(.name == $name and .state == "uploaded")] |
  if length == 1 then .[0] | {name, url: .browser_download_url, size, digest} else empty end
' <<< "$response")
expected_windows_digest="sha256:851ea6880337a2a62b76abe43d5ce72bdbbbbf26c421db5c1e4253d70c31b1b6"
if [[ $(jq -r '.digest' <<< "$windows_asset") != "$expected_windows_digest" ]]; then
  echo "Windows release asset differs from the verified v0.77.6 input." >&2
  exit 1
fi
download_velociraptor_asset "$windows_asset" ./velociraptor_windows_reference.exe
python3 - ./velociraptor_windows_reference.exe ./datastore/Velociraptor_Triage_Collector.exe <<'PYCODE'
from pathlib import Path
import struct
import sys


def executable_section(path):
    data = Path(path).read_bytes()
    pe_offset, = struct.unpack_from("<I", data, 0x3c)
    if data[:2] != b"MZ" or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise SystemExit(f"Invalid PE headers: {path}")
    machine, count = struct.unpack_from("<HH", data, pe_offset + 4)
    optional_size, = struct.unpack_from("<H", data, pe_offset + 20)
    if machine != 0x8664:
        raise SystemExit(f"Unexpected PE architecture: {path}")
    section_table = pe_offset + 24 + optional_size
    for offset in range(section_table, section_table + 40 * count, 40):
        if data[offset:offset + 8] == b".text\0\0\0":
            size, start = struct.unpack_from("<II", data, offset + 16)
            if size and start and start + size <= len(data):
                return data[start:start + size]
    raise SystemExit(f"Missing or invalid PE .text section: {path}")


if executable_section(sys.argv[1]) != executable_section(sys.argv[2]):
    raise SystemExit("Repacked Windows .text differs from the verified release asset.")
PYCODE
echo "Windows collector executable section matches verified v0.77.6 asset $expected_windows_digest"

# Build the Linux collector using the same datastore
echo "Building Linux collector..."
./velociraptor collector --datastore ./datastore/ ./config/spec_linux.yaml
verify_collector_not_stub ./datastore/Velociraptor_Triage_Collector_Linux

# The macOS collectors need the darwin velociraptor binary embedded. Both the
# MacOS and MacOSArm specs resolve to the single "VelociraptorCollector" tool,
# so we register the appropriate binary into the datastore inventory immediately
# before building each arch (re-pointing the tool between builds). "tools upload"
# operates through a server config rather than --datastore, so generate a minimal
# config whose datastore points at the same ./datastore the collector builds use.
echo "Generating server config for darwin tool registration..."
./velociraptor config generate > server.config.yaml
DATASTORE_ABS="$(pwd)/datastore"
awk -v ds="$DATASTORE_ABS" '
  /^Datastore:/ { in_ds = 1 }
  in_ds && /^  location:/ { print "  location: " ds; next }
  in_ds && /^  filestore_directory:/ { print "  filestore_directory: " ds; next }
  /^[A-Za-z]/ && !/^Datastore:/ { in_ds = 0 }
  { print }
' server.config.yaml > server.config.yaml.tmp && mv server.config.yaml.tmp server.config.yaml

# Confirm the rewrite actually pointed the datastore at ./datastore. If the
# config format changes and the awk no-ops, "tools upload" would write the tool
# to the default datastore and the collector build would silently emit a stub.
if ! grep -qF "location: ${DATASTORE_ABS}" server.config.yaml; then
  echo "Error: server.config.yaml Datastore was not repointed to ${DATASTORE_ABS} (velociraptor config format may have changed)" >&2
  exit 1
fi

# Build the macOS ARM64 collector (embed darwin-arm64 binary), then ad-hoc sign
# it so the embedded-config append doesn't leave it unrunnable on modern macOS.
echo "Registering darwin-arm64 binary and building macOS ARM64 collector..."
./velociraptor --config server.config.yaml tools upload --name VelociraptorCollector --download ./velociraptor_darwin_arm64
./velociraptor collector --datastore ./datastore/ ./config/spec_macos_arm.yaml
adhoc_sign_macos ./datastore/Velociraptor_Triage_Collector_macOS_ARM || exit 1
verify_collector_not_stub ./datastore/Velociraptor_Triage_Collector_macOS_ARM

# Build the macOS x64 collector (re-point VelociraptorCollector to darwin-amd64)
echo "Registering darwin-amd64 binary and building macOS x64 collector..."
./velociraptor --config server.config.yaml tools upload --name VelociraptorCollector --download ./velociraptor_darwin_amd64
./velociraptor collector --datastore ./datastore/ ./config/spec_macos.yaml
adhoc_sign_macos ./datastore/Velociraptor_Triage_Collector_macOS || exit 1
verify_collector_not_stub ./datastore/Velociraptor_Triage_Collector_macOS
