#!/usr/bin/env sh
# ==============================================================================
# GUAP Live-Boot-USB Packaging & Verification Pipeline
# File: packaging/usb/build-usb-bundle.sh
# Standard: POSIX sh, set -eu, offline locked builds, R4-compliant
# ==============================================================================

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WS_ROOT="$(cd "${REPO_ROOT}/.." && pwd)"
TARGET="${GUAP_TARGET:-x86_64-unknown-linux-gnu}"
export GUAP_TARGET="${TARGET}"
DIST_PARENT="${REPO_ROOT}/dist"
DIST_DIR="${DIST_PARENT}/guap-usb-forensics"
STAGE_BIN_DIR="${DIST_PARENT}/stage-bin"

echo "[+] Initializing GUAP Live-Boot-USB Build Pipeline..."
echo "    Repo root: ${REPO_ROOT}"
echo "    Workspace: ${WS_ROOT}"
echo "    Target:    ${TARGET}"

cd "${REPO_ROOT}"

rm -rf "${DIST_DIR}" "${STAGE_BIN_DIR}"
mkdir -p "${DIST_PARENT}" "${STAGE_BIN_DIR}"

echo "[+] Compiling core GUAP ELF binaries (${TARGET}, offline locked)..."
cargo build --release --offline --locked --target "${TARGET}" \
  -p guap-cli \
  -p guap-iced

TARGET_BIN_DIR="${REPO_ROOT}/target/${TARGET}/release"
for bin in guap guap-mcp guap-iced; do
  if [ -f "${TARGET_BIN_DIR}/${bin}" ]; then
    cp "${TARGET_BIN_DIR}/${bin}" "${STAGE_BIN_DIR}/${bin}"
    chmod +x "${STAGE_BIN_DIR}/${bin}"
    echo "    -> Staged flagship binary: ${bin}"
  else
    echo "[!] Missing expected flagship binary: ${TARGET_BIN_DIR}/${bin}" >&2
    exit 1
  fi
done

echo "[+] Building available Linux-compatible domain suite MCP binaries (offline locked)..."
for suite in forensics2rust fs2rust sys2rust net2rust chrome2rust mail2rust android2rust; do
  if [ -f "${WS_ROOT}/${suite}/Cargo.toml" ]; then
    (
      cd "${WS_ROOT}/${suite}"
      if [ "${suite}" = "forensics2rust" ]; then
        cargo build --release --offline --locked --target "${TARGET}" -p "${suite}-mcp" -p forensics2rust-cli
      else
        cargo build --release --offline --locked --target "${TARGET}" -p "${suite}-mcp"
      fi
    )
    echo "    -> Built suite: ${suite}"
  fi
done

echo "[+] Assembling verifiable USB bundle with usb-forensics profile..."
"${STAGE_BIN_DIR}/guap" \
  --workspace-root "${WS_ROOT}" \
  bundle create \
  --profile usb-forensics \
  --bin-dir "${STAGE_BIN_DIR}" \
  --out "${DIST_DIR}"

echo "[+] Verifying USB bundle Merkle manifest and file layout..."
"${STAGE_BIN_DIR}/guap" bundle verify --dir "${DIST_DIR}"

if [ -f "${WS_ROOT}/guap-e2e/Cargo.toml" ]; then
  echo "[+] Running guap-e2e R4 compliance gate..."
  cargo run --manifest-path "${WS_ROOT}/guap-e2e/Cargo.toml" \
    --release --offline --locked -p e2e-runner -- --r4-check --guap-root "${WS_ROOT}"
fi

echo "[+] Generating out-of-bundle checksums (SHA-256 / SHA-512) and SBOM..."
(
  cd "${DIST_DIR}"
  find . -type f ! -path './state/*' -print0 | sort -z | xargs -0 sha256sum > "${DIST_PARENT}/guap-usb-forensics.SHA256SUMS.txt"
  find . -type f ! -path './state/*' -print0 | sort -z | xargs -0 sha512sum > "${DIST_PARENT}/guap-usb-forensics.SHA512SUMS.txt"
)
cargo tree --manifest-path "${REPO_ROOT}/Cargo.toml" --workspace --locked > "${DIST_PARENT}/guap-usb-forensics.SBOM-crates.txt"

rm -rf "${STAGE_BIN_DIR}"
echo "[+] GUAP Live-Boot-USB Bundle Ready: ${DIST_DIR}"
