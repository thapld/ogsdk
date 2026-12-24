#!/usr/bin/env bash
set -euo pipefail

# Build release XCFramework for an OGSDK iOS SwiftPM profile product.
# Usage:
#   ./sdks/ios/scripts/build-xcframework.sh [--profile OGSDKStoreSafe] [--out dist/xcframeworks] [--configuration Release]
#
# Defaults strictly to OGSDKStoreSafe and runs a post-build binary forbidden-token audit
# against sdks/profiles.json (fail-closed).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/../.." && pwd)"

PROFILE_SCHEME="OGSDKStoreSafe"
OUT_DIR="${IOS_DIR}/dist"
CONFIGURATION="Release"
INCLUDE_MACOS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE_SCHEME="$2"
      shift 2
      ;;
    --out)
      OUT_DIR="$2"
      shift 2
      ;;
    --configuration)
      CONFIGURATION="$2"
      shift 2
      ;;
    --include-macos)
      INCLUDE_MACOS=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--profile OGSDKStoreSafe|OGSDKWebPortalMiniApp|OGSDKWhitelabelCasino|OGSDKQuickSDKShim] [--out DIR] [--configuration Release] [--include-macos]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

case "${PROFILE_SCHEME}" in
  OGSDKStoreSafe|OGSDKWebPortalMiniApp|OGSDKWhitelabelCasino|OGSDKQuickSDKShim)
    ;;
  *)
    echo "ERROR: unsupported profile scheme '${PROFILE_SCHEME}'" >&2
    exit 2
    ;;
esac

if ! command -v xcodebuild >/dev/null 2>&1; then
  echo "ERROR: xcodebuild is required (full Xcode installation) to produce iOS .xcframework bundles." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ogs-ios-xcframework.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

mkdir -p "${OUT_DIR}"
XCFRAMEWORK_PATH="${OUT_DIR}/${PROFILE_SCHEME}.xcframework"
rm -rf "${XCFRAMEWORK_PATH}"

echo "==> Archiving ${PROFILE_SCHEME} (${CONFIGURATION}) for iphoneos..."
(
  cd "${IOS_DIR}"
  xcodebuild archive \
    -scheme "${PROFILE_SCHEME}" \
    -configuration "${CONFIGURATION}" \
    -destination "generic/platform=iOS" \
    -archivePath "${WORK_DIR}/ios-device.xcarchive" \
    SKIP_INSTALL=NO \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES
)

echo "==> Archiving ${PROFILE_SCHEME} (${CONFIGURATION}) for iphonesimulator..."
(
  cd "${IOS_DIR}"
  xcodebuild archive \
    -scheme "${PROFILE_SCHEME}" \
    -configuration "${CONFIGURATION}" \
    -destination "generic/platform=iOS Simulator" \
    -archivePath "${WORK_DIR}/ios-simulator.xcarchive" \
    SKIP_INSTALL=NO \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES
)

resolve_archive_args() {
  local archive_path="$1"
  local fw_path="${archive_path}/Products/Library/Frameworks/${PROFILE_SCHEME}.framework"
  if [[ -d "${fw_path}" ]]; then
    FRAMEWORK_ARGS+=(-framework "${fw_path}")
    return 0
  fi
  local lib_path=""
  if [[ -f "${archive_path}/Products/usr/local/lib/lib${PROFILE_SCHEME}.dylib" ]]; then
    lib_path="${archive_path}/Products/usr/local/lib/lib${PROFILE_SCHEME}.dylib"
  elif [[ -f "${archive_path}/Products/usr/local/lib/lib${PROFILE_SCHEME}.a" ]]; then
    lib_path="${archive_path}/Products/usr/local/lib/lib${PROFILE_SCHEME}.a"
  fi
  if [[ -n "${lib_path}" ]]; then
    local headers_dir="${archive_path}/Products/usr/local/include"
    if [[ -d "${headers_dir}" ]]; then
      FRAMEWORK_ARGS+=(-library "${lib_path}" -headers "${headers_dir}")
      return 0
    fi
    echo "ERROR: found ${lib_path} without headers/Swift module in ${archive_path}; Xcode .framework archive (e.g. dynamic library product or Xcode framework target with BUILD_LIBRARY_FOR_DISTRIBUTION=YES) is required for Swift XCFramework distribution." >&2
    return 1
  fi
  echo "ERROR: could not find ${PROFILE_SCHEME}.framework inside ${archive_path}; Xcode .framework archive is the primary XCFramework packaging path." >&2
  return 1
}

FRAMEWORK_ARGS=()
resolve_archive_args "${WORK_DIR}/ios-device.xcarchive"
resolve_archive_args "${WORK_DIR}/ios-simulator.xcarchive"

if [[ "${INCLUDE_MACOS}" -eq 1 ]]; then
  echo "==> Archiving ${PROFILE_SCHEME} (${CONFIGURATION}) for macOS..."
  (
    cd "${IOS_DIR}"
    xcodebuild archive \
      -scheme "${PROFILE_SCHEME}" \
      -configuration "${CONFIGURATION}" \
      -destination "generic/platform=macOS" \
      -archivePath "${WORK_DIR}/macos.xcarchive" \
      SKIP_INSTALL=NO \
      BUILD_LIBRARY_FOR_DISTRIBUTION=YES
  )
  resolve_archive_args "${WORK_DIR}/macos.xcarchive"
fi

echo "==> Packaging ${XCFRAMEWORK_PATH}..."
xcodebuild -create-xcframework \
  "${FRAMEWORK_ARGS[@]}" \
  -output "${XCFRAMEWORK_PATH}"

if [[ "${PROFILE_SCHEME}" == "OGSDKStoreSafe" ]]; then
  echo "==> Running fail-closed STORE_SAFE binary forbidden-token audit on ${XCFRAMEWORK_PATH}..."
  python3 - "${REPO_ROOT}" "${XCFRAMEWORK_PATH}" <<'PY'
import json
import pathlib
import re
import sys

repo_root = pathlib.Path(sys.argv[1])
xcfw_dir = pathlib.Path(sys.argv[2])
profiles = json.loads((repo_root / "sdks" / "profiles.json").read_text(encoding="utf-8"))
forbidden = [p.lower() for p in profiles["store_safe_forbidden_patterns"]]

printable_re = re.compile(rb"[\x20-\x7e]{4,}")
violations = []
scanned = 0
for f in sorted(p for p in xcfw_dir.rglob("*") if p.is_file()):
    scanned += 1
    raw = f.read_bytes()
    haystack = "\n".join(
        m.group(0).decode("ascii", errors="ignore").lower()
        for m in printable_re.finditer(raw)
    )
    for pat in forbidden:
        if pat in haystack:
            violations.append(f"{f.relative_to(xcfw_dir)}: forbidden token '{pat}'")

if scanned == 0:
    print("ERROR: zero files scanned inside XCFramework")
    sys.exit(1)
if violations:
    print("STORE_SAFE XCFRAMEWORK AUDIT FAILED:")
    for v in violations:
        print(f"  - {v}")
    sys.exit(1)
print(f"PASS: STORE_SAFE XCFramework audit verified {scanned} file(s) against {len(forbidden)} forbidden tokens (0 violations).")
PY
fi

echo "==> Built ${XCFRAMEWORK_PATH}"
