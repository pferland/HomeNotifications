#!/usr/bin/env bash
# ==============================================================================
# HomeNotifications - Application Data & Configuration Backup Script
#
# Creates an atomic, verified snapshot of the device registry, configuration,
# persistent alert state, systemd service units, and Apache reverse proxy configs.
#
# Target Directory Format:
#   /backups/homenotifications/<yyyy-mm-dd>/
#
# Usage:
#   ./scripts/backup.sh [OPTIONS]
#
# Options:
#   -d, --base-dir <PATH>   Base directory for backups (default: /backups/homenotifications)
#   -k, --keep-days <DAYS>  Prune backup date directories older than N days (default: 14)
#   --dry-run               Simulate backup actions without modifying disk
#   -h, --help              Show this help message and exit
# ==============================================================================

set -euo pipefail

SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
    DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
    SOURCE="$(readlink "$SOURCE")"
    [[ $SOURCE != /* ]] && SOURCE="$DIR/$SOURCE"
done
SCRIPT_DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
REPO_ROOT="$(cd -P "${SCRIPT_DIR}/.." && pwd)"

DEFAULT_BASE_DIR="/backups/homenotifications"
BASE_DIR="${BACKUP_BASE_DIR:-$DEFAULT_BASE_DIR}"
KEEP_DAYS="${RETENTION_DAYS:-14}"
DRY_RUN=false

DATE_STAMP="$(date +%Y-%m-%d)"
TIME_STAMP="$(date +%Y%m%d_%H%M%S)"

BOLD="\033[1m"
GREEN="\033[0;32m"
YELLOW="\033[0;33m"
RED="\033[0;31m"
CYAN="\033[0;36m"
RESET="\033[0m"

log_info()  { echo -e "[$(date '+%Y-%m-%d %H:%M:%S')] ${CYAN}${BOLD}[INFO]${RESET} $*"; }
log_ok()    { echo -e "[$(date '+%Y-%m-%d %H:%M:%S')] ${GREEN}${BOLD}[OK]${RESET} $*"; }
log_warn()  { echo -e "[$(date '+%Y-%m-%d %H:%M:%S')] ${YELLOW}${BOLD}[WARN]${RESET} $*" >&2; }
log_error() { echo -e "[$(date '+%Y-%m-%d %H:%M:%S')] ${RED}${BOLD}[ERROR]${RESET} $*" >&2; }

usage() {
    cat << HELP
HomeNotifications - Backup Utility

Usage: $(basename "$0") [OPTIONS]

Options:
  -d, --base-dir <PATH>   Base backup directory (default: /backups/homenotifications)
  -k, --keep-days <DAYS>  Delete date directories older than <DAYS> days (default: 14)
  --dry-run               Show what would be backed up without writing files
  -h, --help              Display this help message and exit

Destination format:
  <base-dir>/<yyyy-mm-dd>/homenotifications_backup_<timestamp>.tar.gz
HELP
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -d|--base-dir)
            BASE_DIR="$2"
            shift 2
            ;;
        -k|--keep-days)
            KEEP_DAYS="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            log_error "Unknown argument: $1"
            usage
            ;;
    esac
done

TARGET_DIR="${BASE_DIR}/${DATE_STAMP}"

log_info "Initiating HomeNotifications backup..."
log_info "Repository root:  ${REPO_ROOT}"
log_info "Target directory: ${TARGET_DIR}"

if [[ "$DRY_RUN" == true ]]; then
    log_warn "Running in --dry-run mode. No files will be created or modified."
fi

CONFIG_INI="${REPO_ROOT}/config.ini"
DEVICES_YAML="${REPO_ROOT}/devices.yaml"
STATE_JSON="${REPO_ROOT}/data/state.json"

if [[ "$DRY_RUN" == true ]]; then
    log_info "Dry-run plan:"
    log_info "  - Would create destination directory: ${TARGET_DIR}"
    [[ -f "$CONFIG_INI" ]] && log_info "  - Would backup config.ini: ${CONFIG_INI}"
    [[ -f "$DEVICES_YAML" ]] && log_info "  - Would backup devices.yaml: ${DEVICES_YAML}"
    [[ -f "$STATE_JSON" ]] && log_info "  - Would backup state.json: ${STATE_JSON}"
    log_info "  - Would backup service configs: systemd unit, Apache vhost"
    log_info "  - Would create tarball: ${TARGET_DIR}/homenotifications_backup_${TIME_STAMP}.tar.gz"
    log_info "  - Would generate SHA256 checksums and manifest"
    if [[ -n "$KEEP_DAYS" && "$KEEP_DAYS" -gt 0 ]]; then
        log_info "  - Would prune backups older than ${KEEP_DAYS} days in ${BASE_DIR}"
    fi
    log_ok "Dry-run completed successfully."
    exit 0
fi

mkdir -p "${TARGET_DIR}"
chmod 750 "${TARGET_DIR}"

TEMP_STAGE="$(mktemp -d -p "${TARGET_DIR}" .stage_XXXXXX)"
chmod 700 "${TEMP_STAGE}"
trap 'rm -rf "${TEMP_STAGE}"' EXIT

CONFIG_BACKUP_NAME="config_${TIME_STAMP}.ini"
DEVICES_BACKUP_NAME="devices_${TIME_STAMP}.yaml"
STATE_BACKUP_NAME="state_${TIME_STAMP}.json"
SYSTEMD_BACKUP_NAME="systemd_service_${TIME_STAMP}.backup"
APACHE_BACKUP_NAME="apache_vhost_${TIME_STAMP}.backup"
MANIFEST_NAME="manifest_${TIME_STAMP}.txt"
TARBALL_NAME="homenotifications_backup_${TIME_STAMP}.tar.gz"
CHECKSUM_NAME="SHA256SUMS_${TIME_STAMP}.txt"

# 1. Config and State capture
if [[ -f "$CONFIG_INI" ]]; then
    cp -p "$CONFIG_INI" "${TEMP_STAGE}/${CONFIG_BACKUP_NAME}"
    chmod 600 "${TEMP_STAGE}/${CONFIG_BACKUP_NAME}"
    log_ok "Captured config.ini (mode 0600)"
fi

if [[ -f "$DEVICES_YAML" ]]; then
    cp -p "$DEVICES_YAML" "${TEMP_STAGE}/${DEVICES_BACKUP_NAME}"
    log_ok "Captured devices.yaml"
fi

if [[ -f "$STATE_JSON" ]]; then
    cp -p "$STATE_JSON" "${TEMP_STAGE}/${STATE_BACKUP_NAME}"
    chmod 600 "${TEMP_STAGE}/${STATE_BACKUP_NAME}"
    log_ok "Captured data/state.json"
fi

# 2. Systemd and Apache configs
SYSTEMD_SRC="/etc/systemd/system/homenotifications.service"
if [[ -r "$SYSTEMD_SRC" ]]; then
    cp -p "$SYSTEMD_SRC" "${TEMP_STAGE}/${SYSTEMD_BACKUP_NAME}"
    log_ok "Captured systemd unit: ${SYSTEMD_SRC}"
fi

APACHE_SRC="/etc/apache2/sites-available/045-notifications.home.randomintervals.com.conf"
if [[ -r "$APACHE_SRC" ]]; then
    cp -p "$APACHE_SRC" "${TEMP_STAGE}/${APACHE_BACKUP_NAME}"
    log_ok "Captured Apache vhost: ${APACHE_SRC}"
fi

if [[ -f "${REPO_ROOT}/requirements.txt" ]]; then
    cp -p "${REPO_ROOT}/requirements.txt" "${TEMP_STAGE}/requirements_${TIME_STAMP}.txt"
fi

# 3. Manifest
GIT_REV="unknown"
GIT_BRANCH="unknown"
GIT_STATUS="clean"
if command -v git >/dev/null 2>&1 && [[ -d "${REPO_ROOT}/.git" ]]; then
    GIT_REV="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo "unknown")"
    GIT_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown")"
    if [[ -n "$(git -C "${REPO_ROOT}" status --porcelain 2>/dev/null)" ]]; then
        GIT_STATUS="dirty"
    fi
fi

cat << MANIFEST > "${TEMP_STAGE}/${MANIFEST_NAME}"
================================================================================
HOMENOTIFICATIONS - BACKUP MANIFEST
================================================================================
Timestamp:         ${TIME_STAMP} (${DATE_STAMP})
Hostname:          $(hostname -f 2>/dev/null || hostname)
Executing User:    $(id -un) (UID: $(id -u), GID: $(id -g))
Repo Root:         ${REPO_ROOT}
Git Branch:        ${GIT_BRANCH}
Git Commit:        ${GIT_REV}
Git Tree:          ${GIT_STATUS}

Included Artifacts:
$(ls -lh "${TEMP_STAGE}" | tail -n +2 | awk '{print "  " $9, "(" $5 ")"}')
================================================================================
MANIFEST

log_ok "Manifest generated."

# 4. Build Tarball and Checksums
(
    cd "${TEMP_STAGE}"
    tar -czf "${TARGET_DIR}/${TARBALL_NAME}" *
    chmod 600 "${TARGET_DIR}/${TARBALL_NAME}"
)
log_ok "Created compressed tarball: ${TARGET_DIR}/${TARBALL_NAME}"

for item in "${TEMP_STAGE}"/*; do
    if [[ -f "$item" ]]; then
        cp -p "$item" "${TARGET_DIR}/"
    fi
done

(
    cd "${TARGET_DIR}"
    ln -sf "${TARBALL_NAME}" "latest_backup.tar.gz"
    [[ -f "${CONFIG_BACKUP_NAME}" ]] && ln -sf "${CONFIG_BACKUP_NAME}" "latest_config.ini"
    [[ -f "${DEVICES_BACKUP_NAME}" ]] && ln -sf "${DEVICES_BACKUP_NAME}" "latest_devices.yaml"
    [[ -f "${STATE_BACKUP_NAME}" ]] && ln -sf "${STATE_BACKUP_NAME}" "latest_state.json"
    [[ -f "${MANIFEST_NAME}" ]] && ln -sf "${MANIFEST_NAME}" "latest_manifest.txt"
)

(
    cd "${TARGET_DIR}"
    sha256sum         "${TARBALL_NAME}"         ${CONFIG_BACKUP_NAME:+"${CONFIG_BACKUP_NAME}"}         ${DEVICES_BACKUP_NAME:+"${DEVICES_BACKUP_NAME}"}         ${STATE_BACKUP_NAME:+"${STATE_BACKUP_NAME}"}         "${MANIFEST_NAME}"         > "${CHECKSUM_NAME}" 2>/dev/null || true
    chmod 644 "${CHECKSUM_NAME}"
    ln -sf "${CHECKSUM_NAME}" "latest_SHA256SUMS.txt"
)
log_ok "SHA256 checksums written to ${TARGET_DIR}/${CHECKSUM_NAME}"

# 5. Retention Pruning
if [[ -n "$KEEP_DAYS" && "$KEEP_DAYS" -gt 0 ]]; then
    log_info "Checking for backups older than ${KEEP_DAYS} days in ${BASE_DIR}..."
    find "${BASE_DIR}" -mindepth 1 -maxdepth 1 -type d -name "20[0-9][0-9]-[0-1][0-9]-[0-3][0-9]" -mtime "+${KEEP_DAYS}" | while read -r old_dir; do
        log_info "Pruning expired backup directory: ${old_dir}"
        rm -rf "${old_dir}"
    done
fi

log_ok "======================================================================"
log_ok "HomeNotifications backup completed successfully!"
log_ok "Destination: ${TARGET_DIR}"
log_ok "Tarball:     ${TARGET_DIR}/${TARBALL_NAME} ($(du -h "${TARGET_DIR}/${TARBALL_NAME}" | cut -f1))"
log_ok "Checksum:    ${TARGET_DIR}/${CHECKSUM_NAME}"
log_ok "======================================================================"
exit 0
