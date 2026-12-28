#!/bin/sh

OPTIONS="/data/options.json"

MQTT_HOST=$(jq -r '.mqtt_host' "$OPTIONS")
MQTT_PORT=$(jq -r '.mqtt_port' "$OPTIONS")
MQTT_USER=$(jq -r '.mqtt_user // empty' "$OPTIONS")
MQTT_PASS=$(jq -r '.mqtt_pass // empty' "$OPTIONS")
VW_PACKAGE=$(jq -r '.vw_package' "$OPTIONS")
BASE_URL=$(jq -r '.base_url' "$OPTIONS")
VW_USERNAME=$(jq -r '.vw_username // empty' "$OPTIONS")
VW_PASSWORD=$(jq -r '.vw_password // empty' "$OPTIONS")
VW_SPIN=$(jq -r '.vw_spin // empty' "$OPTIONS")
GOOGLE_EMAIL=$(jq -r '.google_email // empty' "$OPTIONS")
GOOGLE_PASSWORD=$(jq -r '.google_password // empty' "$OPTIONS")
LOG_LEVEL=$(jq -r '.log_level' "$OPTIONS")
# Planned restart of the VW app (see the README).  "//" would also replace
# an explicit false, hence the longer form for the on/off option.
APP_RESTART_DAYS=$(jq -r '.app_restart_days // "sun"' "$OPTIONS")
APP_RESTART_TIME=$(jq -r '.app_restart_time // "03:00"' "$OPTIONS")
APP_RESTART_ON_LOW_MEMORY=$(jq -r 'if .app_restart_on_low_memory == false then "false" else "true" end' "$OPTIONS")

# ── Persist ADB keys across ALL addon lifecycle events ──
# /data/.android/ survives restarts/rebuilds but is WIPED on uninstall.
# /share/.vw-relay/.android/ survives everything including uninstall.
SHARE_ANDROID="/share/.vw-relay/.android"
DATA_ANDROID="/data/.android"

mkdir -p "${SHARE_ANDROID}" "${DATA_ANDROID}"

# Migrate: if key exists in /data but not /share, copy it over
if [ -f "${DATA_ANDROID}/adbkey" ] && [ ! -f "${SHARE_ANDROID}/adbkey" ]; then
    echo "Migrating ADB key from /data to /share for uninstall persistence..."
    cp "${DATA_ANDROID}/adbkey" "${SHARE_ANDROID}/adbkey"
    cp "${DATA_ANDROID}/adbkey.pub" "${SHARE_ANDROID}/adbkey.pub" 2>/dev/null || true
fi

# Symlink ~/.android → /data/.android FIRST (ADB's working copy)
rm -rf /root/.android 2>/dev/null || true
ln -sf "${DATA_ANDROID}" /root/.android

# Restore: if key exists in /share but not /data (post-uninstall reinstall or slug change)
if [ ! -f "${DATA_ANDROID}/adbkey" ] && [ -f "${SHARE_ANDROID}/adbkey" ]; then
    echo "Restoring ADB key from /share backup (survived uninstall/slug change)..."
    cp "${SHARE_ANDROID}/adbkey" "${DATA_ANDROID}/adbkey"
    cp "${SHARE_ANDROID}/adbkey.pub" "${DATA_ANDROID}/adbkey.pub" 2>/dev/null || true
    chmod 600 "${DATA_ANDROID}/adbkey" 2>/dev/null || true
fi

if [ -f "${DATA_ANDROID}/adbkey" ]; then
    echo "ADB key ready (fingerprint: $(awk '{print $NF}' "${DATA_ANDROID}/adbkey.pub" 2>/dev/null || echo 'n/a'))"
    # Ensure backup copy is current
    cp "${DATA_ANDROID}/adbkey" "${SHARE_ANDROID}/adbkey" 2>/dev/null || true
    cp "${DATA_ANDROID}/adbkey.pub" "${SHARE_ANDROID}/adbkey.pub" 2>/dev/null || true
else
    echo "No ADB key found (share=${SHARE_ANDROID}/adbkey exists=$([ -f "${SHARE_ANDROID}/adbkey" ] && echo yes || echo no))"
    echo "Key will be generated on first ADB use and backed up to /share/.vw-relay/"
fi

# After ADB generates a key, back it up to /share (runs in background)
(
    while [ ! -f "${DATA_ANDROID}/adbkey" ]; do sleep 10; done
    if [ ! -f "${SHARE_ANDROID}/adbkey" ]; then
        cp "${DATA_ANDROID}/adbkey" "${SHARE_ANDROID}/adbkey"
        cp "${DATA_ANDROID}/adbkey.pub" "${SHARE_ANDROID}/adbkey.pub" 2>/dev/null || true
        echo "ADB key backed up to /share/.vw-relay/ for uninstall persistence"
    fi
) &

# ── Play Integrity fingerprint auto-updater ──
# DISABLED: Running action.sh during/after boot caused phone boot loops.
# PIF fingerprint updates should be triggered manually via MQTT:
#   mosquitto_pub -t vw/cmd/update_pif -m ""
echo "PIF auto-updater: DISABLED (manual via vw/cmd/update_pif)"

# PIF auto-install moved to ensure_pif_installed() — runs synchronously
# inside ensure_phone_ready() BEFORE frida-server starts, so a PIF-triggered
# reboot can never kill an already-running frida-server.

# ── Web Remote Viewer ──
# Serves the phone remote control UI on the ingress port
mkdir -p /share/vw-relay
/opt/venv/bin/python3 /opt/web_remote.py &
echo "Web Remote: Phone viewer on :8099 (ingress)"

echo "============================================="
echo "  VW Token Relay — Starting"
echo "============================================="
echo "  MQTT: ${MQTT_HOST}:${MQTT_PORT}"
echo "  VW Package: ${VW_PACKAGE}"
echo "  Log Level: ${LOG_LEVEL}"
echo "  Web Remote: :8099 (ingress)"
echo "  VW app restart: ${APP_RESTART_DAYS:-off} at ${APP_RESTART_TIME}, when memory is tight: ${APP_RESTART_ON_LOW_MEMORY}"
echo "============================================="

# Export config for the relay script to pick up
export VW_PACKAGE="${VW_PACKAGE}"
export BASE_URL="${BASE_URL}"
export LOG_LEVEL="${LOG_LEVEL}"
export APP_RESTART_DAYS="${APP_RESTART_DAYS}"
export APP_RESTART_TIME="${APP_RESTART_TIME}"
export APP_RESTART_ON_LOW_MEMORY="${APP_RESTART_ON_LOW_MEMORY}"
export PYTHONUNBUFFERED=1

# Ensure ADB uses our persistent key for device authentication
export ADB_VENDOR_KEYS="${DATA_ANDROID}/adbkey"

# Build relay command args
CMD="/opt/venv/bin/python3 -u /opt/vw_token_relay.py"
CMD="${CMD} --mqtt-host ${MQTT_HOST}"
CMD="${CMD} --mqtt-port ${MQTT_PORT}"
[ -n "${MQTT_USER}" ] && CMD="${CMD} --mqtt-user ${MQTT_USER}"
[ -n "${MQTT_PASS}" ] && CMD="${CMD} --mqtt-pass ${MQTT_PASS}"
[ -n "${VW_USERNAME}" ] && CMD="${CMD} --vw-email ${VW_USERNAME}"
[ -n "${VW_PASSWORD}" ] && CMD="${CMD} --vw-password ${VW_PASSWORD}"
[ -n "${VW_SPIN}" ] && CMD="${CMD} --vw-spin ${VW_SPIN}"
[ -n "${GOOGLE_EMAIL}" ] && CMD="${CMD} --google-email ${GOOGLE_EMAIL}"
[ -n "${GOOGLE_PASSWORD}" ] && CMD="${CMD} --google-password ${GOOGLE_PASSWORD}"

wake_screen() {
    # Wake screen and dismiss lock screen (no PIN assumed)
    SCREEN_STATE=$(adb shell "dumpsys power | grep 'Display Power'" 2>/dev/null || echo "unknown")
    if echo "${SCREEN_STATE}" | grep -q "state=OFF"; then
        echo "Screen off — waking..."
        adb shell "input keyevent KEYCODE_WAKEUP" 2>/dev/null || true
        sleep 1
        # Swipe up to dismiss lock screen
        adb shell "su -c 'input swipe 540 1800 540 800 300'" 2>/dev/null || true
        sleep 1
    fi
}

# ── Phone in fastboot mode ──
# The add-on flashes nothing by itself.  (Up to v1.61.14 a phone found in
# fastboot mode at a start got a boot image flashed: one put into /share,
# or else a stock one of a single phone model that was downloaded for it.
# That was left over from recovering that one phone.)  All that is left
# is to say so, because the relay cannot work until the phone has been
# booted into Android.
report_fastboot_device() {
    if ! command -v fastboot >/dev/null 2>&1; then
        return 0
    fi

    FASTBOOT_DEV=$(fastboot devices 2>/dev/null | grep -c "fastboot")
    if [ "${FASTBOOT_DEV}" -eq 0 ]; then
        return 0
    fi

    echo "======================================"
    echo "  PHONE IS IN FASTBOOT MODE"
    echo "======================================"
    echo "Fastboot: $(fastboot devices 2>/dev/null)"
    echo "Fastboot: the add-on flashes and changes nothing by itself."
    echo "Fastboot: boot the phone into Android (\"fastboot reboot\", or its power button)."
    echo "Fastboot: vw/cmd/fastboot_cmd runs a fastboot command by hand, e.g. {\"args\": \"reboot\"}."
}

# ── Synchronous PIF install (runs BEFORE frida-server) ──
# Checks whether PlayIntegrityFork is installed on the phone.
# If missing, downloads + installs it via Magisk, reboots the phone,
# and waits for ADB to come back — all synchronously so that
# frida-server is never started on a phone that still needs a reboot.
ensure_pif_installed() {
    # APatch phones do not use Magisk for module installs.  On a pure APatch
    # setup (no Zygisk provider), no PIF module is needed and a leftover one
    # has crashed Play Store and Play Integrity on every start.
    if adb shell "su -c 'test -d /data/adb/ap'" 2>/dev/null; then
        if adb shell "su -c '(test -d /data/adb/modules/rezygisk && test ! -f /data/adb/modules/rezygisk/disable && test ! -f /data/adb/modules/rezygisk/remove) || (test -d /data/adb/modules/zygisksu && test ! -f /data/adb/modules/zygisksu/disable && test ! -f /data/adb/modules/zygisksu/remove) || (test -d /data/adb/modules/neozygisk && test ! -f /data/adb/modules/neozygisk/disable && test ! -f /data/adb/modules/neozygisk/remove)'" 2>/dev/null; then
            echo "PIF: APatch + Zygisk phone — managing PIF/AlwaysStrong modules on-device, skipping Magisk install"
            return 0
        fi
        echo "PIF: APatch phone — no PIF module needed, skipping install"
        if adb shell "su -c 'test -d /data/adb/modules/playintegrityfix && test ! -f /data/adb/modules/playintegrityfix/disable'" 2>/dev/null || \
           adb shell "su -c 'test -d /data/adb/modules/playintegrityfork && test ! -f /data/adb/modules/playintegrityfork/disable'" 2>/dev/null; then
            echo "PIF: WARNING — a PIF module is still enabled on this APatch phone."
            echo "PIF: WARNING — disable it (touch /data/adb/modules/<id>/disable as root) and reboot."
        fi
        return 0
    fi

    if adb shell "su -c 'test -d /data/adb/modules/tricky_store'" 2>/dev/null || \
       adb shell "su -c 'test -d /data/adb/modules/playintegrityfix'" 2>/dev/null || \
       adb shell "su -c 'test -d /data/adb/modules/playintegrityfork'" 2>/dev/null; then
        echo "PIF: Module already installed (or AlwaysStrong present), skipping"
        return 0
    fi

    echo "PIF: Module not found — installing PlayIntegrityFork (osm0sis)..."
    PIF_VERSION="v17"
    PIF_URL="https://github.com/osm0sis/PlayIntegrityFork/releases/download/${PIF_VERSION}/PlayIntegrityFork-${PIF_VERSION}.zip"

    echo "PIF: Downloading ${PIF_VERSION} from GitHub..."
    if ! wget -q -O /tmp/pif_module.zip "${PIF_URL}" 2>/dev/null && \
       ! /opt/venv/bin/python3 -c "import urllib.request; urllib.request.urlretrieve('${PIF_URL}', '/tmp/pif_module.zip')" 2>/dev/null; then
        echo "PIF: Download failed — check network"
        return 1
    fi

    echo "PIF: Pushing to phone..."
    adb push /tmp/pif_module.zip /data/local/tmp/pif_module.zip 2>&1

    echo "PIF: Installing via Magisk..."
    adb shell "su -c 'magisk --install-module /data/local/tmp/pif_module.zip'" 2>&1
    INSTALL_RC=$?
    rm -f /tmp/pif_module.zip

    if [ "$INSTALL_RC" -ne 0 ]; then
        echo "PIF: Install failed (rc=${INSTALL_RC})"
        return 1
    fi

    echo "PIF: Module installed successfully!"
    # Remove auto-update scripts to prevent boot loops
    adb shell "su -c 'rm -f /data/adb/modules/playintegrityfork/action.sh'" 2>/dev/null || true
    adb shell "su -c 'rm -f /data/adb/modules/playintegrityfork/autopif2.sh'" 2>/dev/null || true

    echo "PIF: Rebooting phone to activate module..."
    adb reboot 2>/dev/null || true

    # Wait for phone to come back (up to 3 minutes)
    echo "PIF: Waiting for phone to reboot..."
    PIF_WAIT=0
    PIF_TIMEOUT=180
    while [ "${PIF_WAIT}" -lt "${PIF_TIMEOUT}" ]; do
        sleep 5
        PIF_WAIT=$((PIF_WAIT + 5))
        if adb devices 2>/dev/null | grep -q "device$"; then
            echo "PIF: Phone back after ${PIF_WAIT}s"
            sleep 5  # Let boot settle
            # Unlock screen after reboot
            wake_screen
            echo "PIF: Install + reboot complete"
            return 0
        fi
    done

    echo "PIF: WARNING — phone did not come back after ${PIF_TIMEOUT}s reboot wait"
    return 1
}

ensure_phone_ready() {
    # A phone in fastboot mode is only reported (see above)
    report_fastboot_device

    # Reset ADB server to re-detect USB devices after container restart
    echo "Resetting ADB server..."
    adb kill-server 2>/dev/null || true
    sleep 2
    adb start-server 2>/dev/null || true
    sleep 2

    # Wait for ADB device (with 120s timeout)
    echo "Waiting for USB device..."
    echo "ADB devices output: $(adb devices 2>&1)"
    echo "USB bus contents: $(ls /dev/bus/usb/002/ 2>/dev/null || echo 'no bus 002')"
    USB_WAIT=0
    USB_TIMEOUT=120
    USB_UNAUTH_WARNED=0
    while ! adb devices 2>/dev/null | grep -q "device$"; do
        # Check if phone is present but unauthorized
        if adb devices 2>/dev/null | grep -q "unauthorized"; then
            if [ "${USB_UNAUTH_WARNED}" -eq 0 ]; then
                USB_UNAUTH_WARNED=1
                echo ""
                echo "══════════════════════════════════════════════════"
                echo "  PHONE DETECTED BUT ADB UNAUTHORIZED"
                echo "  Please approve the USB debugging dialog on the"
                echo "  phone screen. Check 'Always allow from this"
                echo "  computer' to prevent this in the future."
                echo "══════════════════════════════════════════════════"
                echo ""
                echo "ADB DIAG: devices=$(adb devices 2>&1 | tr '\n' ' ')"
            fi
        fi
        sleep 5
        USB_WAIT=$((USB_WAIT + 5))
        if [ "$((USB_WAIT % 30))" -eq 0 ]; then
            echo "ADB wait ${USB_WAIT}s: $(adb devices 2>&1 | tail -1)"
        fi
        if [ "${USB_WAIT}" -ge "${USB_TIMEOUT}" ]; then
            if [ "${USB_UNAUTH_WARNED}" -eq 1 ]; then
                echo "WARNING: Phone still unauthorized after ${USB_TIMEOUT}s — starting relay without phone"
                echo "NOTE: Approve ADB on phone, then restart this addon to reconnect"
            else
                echo "WARNING: No USB device after ${USB_TIMEOUT}s — starting relay without phone"
            fi
            echo "Final ADB state: $(adb devices 2>&1)"
            return 1
        fi
    done
    DEVICE=$(adb devices | grep "device$" | head -1 | awk '{print $1}')
    echo "Found ADB device: ${DEVICE}"

    # Persist ADB key on phone to prevent future "unauthorized" state
    if [ -f "${DATA_ANDROID}/adbkey.pub" ]; then
        adb push "${DATA_ANDROID}/adbkey.pub" /data/local/tmp/adbkey.pub 2>/dev/null
        # Try with su first, fall back to direct append (may work if shell has write access)
        if adb shell "su -c 'cat /data/local/tmp/adbkey.pub >> /data/misc/adb/adb_keys && sort -u -o /data/misc/adb/adb_keys /data/misc/adb/adb_keys && chmod 640 /data/misc/adb/adb_keys && chown system:shell /data/misc/adb/adb_keys'" 2>/dev/null; then
            echo "ADB key persisted on phone via su (will survive reboots)"
        elif adb shell "cat /data/local/tmp/adbkey.pub >> /data/misc/adb/adb_keys" 2>/dev/null; then
            echo "ADB key persisted on phone via direct append (will survive reboots)"
        else
            echo "ADB key persist failed (non-fatal — key accepted for this session only)"
        fi
    fi

    # ── Ensure PIF is installed BEFORE starting Frida ──
    # This is synchronous: if PIF needs installing, the phone reboots and
    # we wait here until it's back. Frida-server has not started yet, so
    # the reboot can't kill it.
    ensure_pif_installed

    # ── Frida server version check + auto-upgrade ──
    FRIDA_CLIENT_VER=$(/opt/venv/bin/python3 -c "import frida; print(frida.__version__)" 2>/dev/null || echo "unknown")
    echo "Frida client version: ${FRIDA_CLIENT_VER}"

    # Kill any existing frida-server
    adb shell "su -c 'killall frida-server'" 2>/dev/null || \
        adb shell "killall frida-server" 2>/dev/null || true
    sleep 1

    # Check server version on phone
    FRIDA_SERVER_VER=$(adb shell "su -c '/data/local/tmp/frida-server --version'" 2>/dev/null | tr -d '\r\n' || echo "")
    echo "Frida server version on phone: ${FRIDA_SERVER_VER:-not found}"

    if [ "${FRIDA_SERVER_VER}" != "${FRIDA_CLIENT_VER}" ] && [ "${FRIDA_CLIENT_VER}" != "unknown" ]; then
        echo "Frida version mismatch (client=${FRIDA_CLIENT_VER}, server=${FRIDA_SERVER_VER}) — upgrading server..."
        FRIDA_URL="https://github.com/frida/frida/releases/download/${FRIDA_CLIENT_VER}/frida-server-${FRIDA_CLIENT_VER}-android-arm64.xz"
        echo "Downloading frida-server ${FRIDA_CLIENT_VER}..."
        if wget -q -O /tmp/frida-server.xz "${FRIDA_URL}" 2>/dev/null ||            /opt/venv/bin/python3 -c "import urllib.request; urllib.request.urlretrieve('${FRIDA_URL}', '/tmp/frida-server.xz')" 2>/dev/null; then
            xz -d -f /tmp/frida-server.xz
            chmod +x /tmp/frida-server
            echo "Pushing frida-server ${FRIDA_CLIENT_VER} to phone..."
            adb push /tmp/frida-server /data/local/tmp/frida-server
            adb shell "su -c 'chmod 755 /data/local/tmp/frida-server'"
            rm -f /tmp/frida-server
            NEW_VER=$(adb shell "su -c '/data/local/tmp/frida-server --version'" 2>/dev/null | tr -d '\r\n')
            echo "Frida server upgraded: ${FRIDA_SERVER_VER:-none} → ${NEW_VER}"
        else
            echo "WARNING: Failed to download frida-server ${FRIDA_CLIENT_VER} — using existing"
        fi
    else
        echo "Frida server version matches client (${FRIDA_CLIENT_VER})"
    fi

    echo "Starting frida-server on phone..."
    adb shell "su -c '/data/local/tmp/frida-server -D &'" 2>/dev/null || true
    sleep 3

    # Wake screen so app can launch properly
    wake_screen

    # Force-restart VW app to ensure fresh API calls on launch
    echo "Force-restarting VW app..."
    adb shell "am force-stop ${VW_PACKAGE}" 2>/dev/null || true
    sleep 2
    adb shell "am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER ${VW_PACKAGE}" 2>/dev/null || true
    sleep 5

    # Keep screen on while plugged in (developer setting)
    adb shell "settings put global stay_on_while_plugged_in 3" 2>/dev/null || true

    # Disable Google Autofill & Credential Manager — their popups block VW login flow
    echo "Disabling Google Autofill & Credential Manager..."
    adb shell "settings put secure autofill_service none" 2>/dev/null || true
    adb shell "settings put secure credential_service none" 2>/dev/null || true

    echo "Phone ready — web remote viewer available via ingress"
}

# ── Watchdog loop: auto-restart on crash/disconnect ──
RESTART_DELAY=10
MAX_DELAY=120
CONSECUTIVE_FAST_EXITS=0
while true; do
    ensure_phone_ready

    echo "Starting relay at $(date '+%H:%M:%S')..."
    START_TIME=$(date +%s)
    ${CMD}
    EXIT_CODE=$?
    END_TIME=$(date +%s)
    RUNTIME=$((END_TIME - START_TIME))

    echo "Relay exited with code ${EXIT_CODE} after ${RUNTIME}s. Restarting in ${RESTART_DELAY}s..."

    # Track rapid crashes for exponential backoff
    if [ "${RUNTIME}" -lt 30 ]; then
        CONSECUTIVE_FAST_EXITS=$((CONSECUTIVE_FAST_EXITS + 1))
        echo "Fast exit #${CONSECUTIVE_FAST_EXITS}"
        # Exponential backoff: 10, 20, 40, 80, 120 (cap) — POSIX sh compatible
        RESTART_DELAY=$((RESTART_DELAY * 2))
        [ "${RESTART_DELAY}" -gt "${MAX_DELAY}" ] && RESTART_DELAY=${MAX_DELAY}
    else
        CONSECUTIVE_FAST_EXITS=0
        RESTART_DELAY=10
    fi

    sleep ${RESTART_DELAY}

    # Only kill ADB server after persistent failures (not every restart)
    if [ "${CONSECUTIVE_FAST_EXITS}" -ge 3 ]; then
        echo "Multiple fast crashes — resetting ADB server..."
        adb kill-server 2>/dev/null || true
        sleep 2
    fi
done
