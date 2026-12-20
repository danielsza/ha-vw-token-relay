#!/bin/sh

OPTIONS="/data/options.json"

MQTT_HOST=$(jq -r '.mqtt_host' "$OPTIONS")
MQTT_PORT=$(jq -r '.mqtt_port' "$OPTIONS")
MQTT_USER=$(jq -r '.mqtt_user // empty' "$OPTIONS")
MQTT_PASS=$(jq -r '.mqtt_pass // empty' "$OPTIONS")
MQTT_TOPIC=$(jq -r '.mqtt_topic' "$OPTIONS")
VW_PACKAGE=$(jq -r '.vw_package' "$OPTIONS")
BASE_URL=$(jq -r '.base_url' "$OPTIONS")
VW_USERNAME=$(jq -r '.vw_username // empty' "$OPTIONS")
VW_PASSWORD=$(jq -r '.vw_password // empty' "$OPTIONS")
VW_SPIN=$(jq -r '.vw_spin // empty' "$OPTIONS")
GOOGLE_EMAIL=$(jq -r '.google_email // empty' "$OPTIONS")
GOOGLE_PASSWORD=$(jq -r '.google_password // empty' "$OPTIONS")
LOG_LEVEL=$(jq -r '.log_level' "$OPTIONS")
VNC_ENABLED=$(jq -r '.vnc_enabled // true' "$OPTIONS")
VNC_PASSWORD=$(jq -r '.vnc_password // empty' "$OPTIONS")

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
# Serves phone remote control UI on ingress port (replaces old VNC + file server)
mkdir -p /share/vw-relay
python3 /opt/web_remote.py &
echo "Web Remote: Phone viewer on :8099 (ingress)"

# ── Persist boot images from /share/ to /data/ ──
# /share/ may not survive container restarts; /data/ does.
(
    while true; do
        if [ -f "/share/new-boot.img" ]; then
            cp /share/new-boot.img /data/new-boot.img 2>/dev/null && \
                echo "Boot image persisted: /share/ -> /data/"
        fi
        sleep 10
    done
) &

echo "============================================="
echo "  VW Token Relay — Starting"
echo "============================================="
echo "  MQTT: ${MQTT_HOST}:${MQTT_PORT}"
echo "  Topic: ${MQTT_TOPIC}"
echo "  VW Package: ${VW_PACKAGE}"
echo "  Log Level: ${LOG_LEVEL}"
echo "  Web Remote: :8099 (ingress)"
echo "============================================="

# Export config for the relay script to pick up
export VW_PACKAGE="${VW_PACKAGE}"
export BASE_URL="${BASE_URL}"
export LOG_LEVEL="${LOG_LEVEL}"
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

# ── VNC Server (droidVNC-NG) ──
VNC_PKG="net.christianbeier.droidvnc_ng"
VNC_APK_CACHE="/share/.vw-relay/droidvnc-ng.apk"
VNC_ACCESS_KEY="vwrelay_vnc_local"

setup_vnc() {
    if [ "${VNC_ENABLED}" != "true" ]; then
        echo "VNC: Disabled in config"
        return 0
    fi

    echo "VNC: Setting up droidVNC-NG..."

    # 1) Install or update APK — check version, force update if < 2.1.0
    vnc_install_if_needed

    # 2) Set up accessibility service and wait for it to connect
    VNC_A11Y_CONNECTED=false
    vnc_setup_accessibility

    # 3) Accessibility binding is optional — it enables input (touch/keyboard).
    #    Screen capture uses MediaProjection (VirtualDisplay) which does NOT need
    #    InputService. If a11y didn't bind, VNC will show the screen but input
    #    may not work. That's acceptable for monitoring.
    if [ "${VNC_A11Y_CONNECTED}" = "false" ]; then
        echo "VNC: InputService did NOT bind — input may be limited"
        echo "VNC: Screen capture will use MediaProjection (no a11y needed)"
    fi

    # 4) Grant ALL permissions
    vnc_grant_permissions

    # 5) Deploy config via SharedPreferences
    vnc_deploy_config

    # 6) Wake screen
    wake_screen

    # 7) Start VNC server using MediaProjection for screen capture.
    #    MediaProjection uses a VirtualDisplay — no InputService needed for capture.
    #    The bypass flow accepts the system's MediaProjection consent dialog via ADB.
    echo "VNC: Starting VNC server (MediaProjection mode, a11y=${VNC_A11Y_CONNECTED})"
    start_vnc_server

    # 8) Wait for VNC to finish its multi-step permission flow
    sleep 5

    # 10) Verify VNC is actually listening on phone
    verify_vnc_listening

    # 11) Set up port forwarding: phone:5900 → container:0.0.0.0:5900
    setup_vnc_forwarding
}

vnc_download_apk() {
    mkdir -p "$(dirname "${VNC_APK_CACHE}")"
    echo "VNC: Downloading latest release from GitHub..."
    /opt/venv/bin/python3 -c "
import urllib.request, json, sys
try:
    data = json.loads(urllib.request.urlopen(
        'https://api.github.com/repos/bk138/droidVNC-NG/releases/latest',
        timeout=30).read())
    apks = [a for a in data['assets'] if a['name'].endswith('.apk')]
    if not apks:
        sys.exit('No APK in release assets')
    urllib.request.urlretrieve(apks[0]['browser_download_url'], '${VNC_APK_CACHE}')
    print('VNC: Downloaded ' + apks[0]['name'])
except Exception as e:
    sys.exit('VNC: Download failed: ' + str(e))
" 2>&1
    if [ $? -ne 0 ]; then
        echo "VNC: APK download failed"
        rm -f "${VNC_APK_CACHE}"
        return 1
    fi
    return 0
}

vnc_install_if_needed() {
    VNC_INSTALLED_VER=$(adb shell "dumpsys package ${VNC_PKG}" 2>/dev/null | grep "versionName" | head -1 | sed 's/.*versionName=//' | tr -d '[:space:]')
    echo "VNC: Installed version: ${VNC_INSTALLED_VER:-not installed}"

    VNC_NEED_INSTALL=false
    if [ -z "${VNC_INSTALLED_VER}" ]; then
        VNC_NEED_INSTALL=true
    else
        VNC_MAJOR=$(echo "${VNC_INSTALLED_VER}" | cut -d. -f1)
        VNC_MINOR=$(echo "${VNC_INSTALLED_VER}" | cut -d. -f2)
        if [ "${VNC_MAJOR}" -lt 2 ] 2>/dev/null || { [ "${VNC_MAJOR}" -eq 2 ] && [ "${VNC_MINOR}" -lt 1 ]; } 2>/dev/null; then
            echo "VNC: Version ${VNC_INSTALLED_VER} too old — need >= 2.1.0"
            VNC_NEED_INSTALL=true
            rm -f "${VNC_APK_CACHE}"
        fi
    fi

    if [ "${VNC_NEED_INSTALL}" = "true" ]; then
        echo "VNC: Installing/updating droidVNC-NG..."
        if [ ! -f "${VNC_APK_CACHE}" ]; then
            vnc_download_apk || return 1
        fi
        if [ -n "${VNC_INSTALLED_VER}" ]; then
            echo "VNC: Removing old version..."
            adb shell "pm uninstall ${VNC_PKG}" 2>/dev/null || true
            sleep 2
        fi
        adb install "${VNC_APK_CACHE}" 2>&1
        if [ $? -ne 0 ]; then
            echo "VNC: Install failed"
            rm -f "${VNC_APK_CACHE}"
            return 1
        fi
        VNC_INSTALLED_VER=$(adb shell "dumpsys package ${VNC_PKG}" 2>/dev/null | grep "versionName" | head -1 | sed 's/.*versionName=//' | tr -d '[:space:]')
        echo "VNC: Installed version: ${VNC_INSTALLED_VER}"
    else
        echo "VNC: Stopping app for clean restart..."
        adb shell "am force-stop ${VNC_PKG}" 2>/dev/null
        sleep 1
    fi
}

vnc_check_a11y_connected() {
    # Returns 0 if InputService is connected, 1 otherwise
    A11Y_DUMP=$(adb shell "dumpsys accessibility" 2>/dev/null)
    A11Y_VNC=$(echo "${A11Y_DUMP}" | grep -A15 "droidvnc_ng")
    if echo "${A11Y_VNC}" | grep -qi "mIsConnected=true"; then
        echo "VNC: InputService connected (mIsConnected=true)!"
        return 0
    fi
    if echo "${A11Y_VNC}" | grep -qi "Bound services:.*droidvnc"; then
        A11Y_CRASHED=$(echo "${A11Y_VNC}" | grep -i "Crashed services:" | head -1)
        if ! echo "${A11Y_CRASHED}" | grep -qi "droidvnc"; then
            echo "VNC: InputService connected (in Bound services)!"
            return 0
        fi
    fi
    if echo "${A11Y_VNC}" | grep -qi "mIsSystemBoundAsClient=true"; then
        echo "VNC: InputService connected (mIsSystemBoundAsClient=true)!"
        return 0
    fi
    return 1
}

vnc_wait_a11y_bind() {
    # Wait up to $1 seconds for a11y to bind (default 30)
    local MAX_WAIT="${1:-30}"
    local INTERVAL=3
    local ATTEMPTS=$((MAX_WAIT / INTERVAL))
    for i in $(seq 1 ${ATTEMPTS}); do
        if vnc_check_a11y_connected; then
            VNC_A11Y_CONNECTED=true
            return 0
        fi
        echo "VNC: Waiting for bind... (${i}/${ATTEMPTS})"
        sleep ${INTERVAL}
    done
    return 1
}

vnc_setup_accessibility() {
    echo "VNC: Setting up accessibility input service (best-effort)..."
    echo "VNC: NOTE: Input will work via ADB proxy even if a11y binding fails"

    # Enable a11y via settings (works on some devices)
    adb shell settings put secure enabled_accessibility_services "${VNC_PKG}/.InputService" 2>/dev/null
    adb shell settings put secure accessibility_enabled 1 2>/dev/null
    sleep 3

    # Quick check — if it binds, great; if not, the proxy handles input
    if vnc_wait_a11y_bind 10; then
        echo "VNC: InputService bound — native input active"
        return 0
    fi

    echo "VNC: InputService did not bind — VNC input proxy will handle input via ADB"
}

vnc_grant_permissions() {
    echo "VNC: Granting permissions..."
    adb shell "su -c 'pm grant ${VNC_PKG} android.permission.WRITE_EXTERNAL_STORAGE'" 2>/dev/null || true
    adb shell "su -c 'pm grant ${VNC_PKG} android.permission.READ_EXTERNAL_STORAGE'" 2>/dev/null || true
    adb shell "su -c 'appops set ${VNC_PKG} MANAGE_EXTERNAL_STORAGE allow'" 2>/dev/null || true
    adb shell "su -c 'appops set ${VNC_PKG} android:legacy_storage allow'" 2>/dev/null || true
    adb shell "su -c 'appops set ${VNC_PKG} PROJECT_MEDIA allow'" 2>/dev/null
    adb shell "su -c 'pm grant ${VNC_PKG} android.permission.FOREGROUND_SERVICE'" 2>/dev/null || true
    adb shell "su -c 'pm grant ${VNC_PKG} android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION'" 2>/dev/null || true
    adb shell "su -c 'pm grant ${VNC_PKG} android.permission.SYSTEM_ALERT_WINDOW'" 2>/dev/null || true
    adb shell "su -c 'appops set ${VNC_PKG} SYSTEM_ALERT_WINDOW allow'" 2>/dev/null || true
}

vnc_deploy_config() {
    echo "VNC: Writing config via SharedPreferences..."
    VNC_APP_UID=$(adb shell "su -c 'stat -c %u /data/data/${VNC_PKG}'" 2>/dev/null || echo "")
    echo "VNC: App UID=${VNC_APP_UID}"

    VNC_PREFS_DIR="/data/data/${VNC_PKG}/shared_prefs"
    adb shell "su -c 'mkdir -p ${VNC_PREFS_DIR}'" 2>/dev/null
    VNC_PASS_PREF=""
    if [ -n "${VNC_PASSWORD}" ]; then
        VNC_PASS_PREF="    <string name=\"settings_password\">${VNC_PASSWORD}</string>"
    fi
    cat > /tmp/vnc_prefs.xml << PREFSEOF
<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <int name="settings_port" value="5900" />
    <string name="settings_access_key">${VNC_ACCESS_KEY}</string>
    <boolean name="settings_start_on_boot" value="false" />
    <int name="settings_start_on_boot_delay" value="5" />
    <boolean name="settings_view_only" value="false" />
    <boolean name="settings_file_transfer" value="false" />
    <float name="settings_scaling" value="0.5" />
    <boolean name="write_storage_permission_asked_before" value="true" />
${VNC_PASS_PREF}
</map>
PREFSEOF
    adb push /tmp/vnc_prefs.xml /data/local/tmp/vnc_prefs.xml 2>/dev/null
    adb shell "su -c 'cp /data/local/tmp/vnc_prefs.xml ${VNC_PREFS_DIR}/${VNC_PKG}_preferences.xml'" 2>/dev/null
    if [ -n "${VNC_APP_UID}" ]; then
        adb shell "su -c 'chown ${VNC_APP_UID}:${VNC_APP_UID} ${VNC_PREFS_DIR}/${VNC_PKG}_preferences.xml'" 2>/dev/null
        adb shell "su -c 'chmod 660 ${VNC_PREFS_DIR}/${VNC_PKG}_preferences.xml'" 2>/dev/null
    fi
    echo "VNC: SharedPreferences written"

    # Place defaults.json in EXTERNAL files dir — Defaults.kt reads from
    # context.getExternalFilesDir(null) = /storage/emulated/0/Android/data/<pkg>/files/
    VNC_DEFAULTS="/tmp/vnc_defaults.json"
    VNC_EXT_DIR="/storage/emulated/0/Android/data/${VNC_PKG}/files"
    VNC_PASS_JSON=""
    if [ -n "${VNC_PASSWORD}" ]; then
        VNC_PASS_JSON="\"password\": \"${VNC_PASSWORD}\","
    fi
    cat > "${VNC_DEFAULTS}" << VNCEOF
{
    "port": 5900,
    ${VNC_PASS_JSON}
    "accessKey": "${VNC_ACCESS_KEY}",
    "startOnBoot": false,
    "startOnBootDelay": 5,
    "viewOnly": false,
    "fileTransfer": false,
    "scaling": 0.5
}
VNCEOF
    adb push "${VNC_DEFAULTS}" /data/local/tmp/vnc_defaults.json 2>/dev/null
    # External files dir (where the app reads from)
    adb shell "su -c 'mkdir -p ${VNC_EXT_DIR}'" 2>/dev/null
    adb shell "su -c 'cp /data/local/tmp/vnc_defaults.json ${VNC_EXT_DIR}/defaults.json'" 2>/dev/null
    if [ -n "${VNC_APP_UID}" ]; then
        adb shell "su -c 'chown -R ${VNC_APP_UID}:${VNC_APP_UID} /storage/emulated/0/Android/data/${VNC_PKG}'" 2>/dev/null
    fi
    # Also place in internal files dir as a fallback
    adb shell "su -c 'mkdir -p /data/data/${VNC_PKG}/files'" 2>/dev/null
    adb shell "su -c 'cp /data/local/tmp/vnc_defaults.json /data/data/${VNC_PKG}/files/defaults.json'" 2>/dev/null
    if [ -n "${VNC_APP_UID}" ]; then
        adb shell "su -c 'chown ${VNC_APP_UID}:${VNC_APP_UID} /data/data/${VNC_PKG}/files/defaults.json'" 2>/dev/null
    fi
    rm -f "${VNC_DEFAULTS}" /tmp/vnc_prefs.xml
}

start_vnc_server() {
    echo "VNC: Starting server..."

    # Keep screen on while plugged in (phone is always on USB)
    adb shell "svc power stayon usb" 2>/dev/null || true
    wake_screen

    # Force stop first to ensure clean state
    adb shell "am force-stop ${VNC_PKG}" 2>/dev/null
    sleep 2

    # Debug: verify access key in SharedPreferences matches what we'll send
    PREFS_KEY=$(adb shell "su -c 'cat /data/data/${VNC_PKG}/shared_prefs/${VNC_PKG}_preferences.xml'" 2>/dev/null | grep -o 'name="settings_access_key">[^<]*' | sed 's/.*>//')
    DEFAULTS_KEY=$(adb shell "su -c 'cat /data/data/${VNC_PKG}/shared_prefs/${VNC_PKG}_preferences.xml'" 2>/dev/null | grep -o 'name="defaults_access_key">[^<]*' | sed 's/.*>//')
    echo "VNC: Access key in intent: '${VNC_ACCESS_KEY}'"
    echo "VNC: settings_access_key in prefs: '${PREFS_KEY}'"
    echo "VNC: defaults_access_key in prefs: '${DEFAULTS_KEY}'"

    # Clear logcat for clean capture
    adb shell "logcat -c" 2>/dev/null || true

    # Launch main activity so the app initializes
    echo "VNC: Launching main activity..."
    adb shell "am start -n ${VNC_PKG}/.MainActivity" 2>&1
    sleep 3

    # Start the foreground service with flags that make the permission flow
    # auto-complete without any dialogs:
    #   EXTRA_VIEW_ONLY=true       → inputRequested=false (skips InputRequestActivity)
    #   settings_start_on_boot=false (in prefs) → startOnBootRequested=false
    #   settings_file_transfer=false (in prefs) → WriteStorageRequestActivity skips
    #   EXTRA_FALLBACK_SCREEN_CAPTURE=true → vncStartServer() runs without MediaProjection
    # Flow: ACTION_START → auto-postResult(a11y) → auto-postResult(storage) → vncStartServer()
    VNC_START_CMD="am start-foreground-service"
    VNC_START_CMD="${VNC_START_CMD} -n ${VNC_PKG}/.MainService"
    VNC_START_CMD="${VNC_START_CMD} -a ${VNC_PKG}.ACTION_START"
    VNC_START_CMD="${VNC_START_CMD} --es ${VNC_PKG}.EXTRA_ACCESS_KEY ${VNC_ACCESS_KEY}"
    VNC_START_CMD="${VNC_START_CMD} --ei ${VNC_PKG}.EXTRA_PORT 5900"
    VNC_START_CMD="${VNC_START_CMD} --ef ${VNC_PKG}.EXTRA_SCALING 0.5"
    VNC_START_CMD="${VNC_START_CMD} --ez ${VNC_PKG}.EXTRA_VIEW_ONLY true"
    VNC_START_CMD="${VNC_START_CMD} --ez ${VNC_PKG}.EXTRA_FALLBACK_SCREEN_CAPTURE true"
    if [ -n "${VNC_PASSWORD}" ]; then
        VNC_START_CMD="${VNC_START_CMD} --es ${VNC_PKG}.EXTRA_PASSWORD ${VNC_PASSWORD}"
    fi
    echo "VNC: Sending ACTION_START (auto-skip dialogs + fallback capture)..."
    adb shell "${VNC_START_CMD}" 2>&1
    sleep 5

    # Wait for VNC server to start (port 5900) — should be fast since no dialogs
    VNC_CHECK=""
    for wait_round in 1 2 3 4 5 6; do
        VNC_CHECK=$(adb shell "su -c 'ss -tlnp'" 2>/dev/null | grep ":5900 " || echo "")
        if [ -n "${VNC_CHECK}" ]; then
            echo "VNC: Port 5900 open — server started in fallback mode!"
            break
        fi
        echo "VNC: Port 5900 not yet open — waiting (${wait_round}/6)..."
        # Capture logcat for diagnostics on last round
        if [ "${wait_round}" -eq 6 ]; then
            echo "VNC: --- diagnostic logcat ---"
            adb shell "logcat -d -t 50" 2>&1 | grep -i "MainService\|InputRequest\|WriteStorage\|Access key\|vncStart\|stopSelf\|onStartCommand\|Defaults\|fallback" | tail -20
            echo "VNC: --- end diagnostic ---"
        fi
        sleep 3
    done

    if [ -z "${VNC_CHECK}" ]; then
        echo "VNC: Port 5900 not open after auto-skip flow"
        echo "VNC: Foreground activity:"
        adb shell "dumpsys activity activities" 2>/dev/null | grep "mResumedActivity" | head -1
        return 1
    fi

    # Upgrade to MediaProjection for real screen capture (fallback is blank/low-quality)
    echo "VNC: Upgrading to MediaProjection capture..."
    wake_screen
    sleep 1
    # omit_fallback_screen_capture_dialog=true skips droidVNC's own "upgrade?" dialog
    # and goes directly to the system MediaProjection consent dialog
    adb shell "am start -n ${VNC_PKG}/.MediaProjectionRequestActivity \
        --ez upgrading_from_no_or_fallback_screen_capture true \
        --ez omit_fallback_screen_capture_dialog true" 2>/dev/null
    sleep 3
    accept_media_projection
    echo "VNC: VNC setup complete"
}

vnc_click_dialog_button() {
    # Click a dialog button by searching for text in uiautomator dump.
    # Args: button texts to search for (tries each in order).
    # Falls back to coordinate-based tapping if uiautomator fails.
    sleep 2
    DUMP=$(adb shell "uiautomator dump /dev/tty" 2>/dev/null || echo "")

    if [ ${#DUMP} -gt 100 ]; then
        echo "VNC: UI dump: ${#DUMP} chars"
        for BTN_TEXT in "$@"; do
            BOUNDS=$(echo "${DUMP}" | grep -oi "text=\"${BTN_TEXT}\"[^/]*bounds=\"\[[0-9]*,[0-9]*\]\[[0-9]*,[0-9]*\]\"" | head -1 | grep -o 'bounds="\[[0-9]*,[0-9]*\]\[[0-9]*,[0-9]*\]"')
            if [ -n "${BOUNDS}" ]; then
                X1=$(echo "${BOUNDS}" | sed 's/bounds="\[\([0-9]*\),.*/\1/')
                Y1=$(echo "${BOUNDS}" | sed 's/bounds="\[[0-9]*,\([0-9]*\)\].*/\1/')
                X2=$(echo "${BOUNDS}" | sed 's/.*\]\[\([0-9]*\),.*/\1/')
                Y2=$(echo "${BOUNDS}" | sed 's/.*\]\[[0-9]*,\([0-9]*\)\].*/\1/')
                CX=$(( (X1 + X2) / 2 ))
                CY=$(( (Y1 + Y2) / 2 ))
                echo "VNC: Found '${BTN_TEXT}' at ${CX},${CY} — tapping..."
                adb shell "input tap ${CX} ${CY}" 2>/dev/null
                return 0
            fi
        done
        echo "VNC: Button not found by text in UI dump"
        # Log first 500 chars of dump for debugging
        echo "VNC: UI dump excerpt: $(echo "${DUMP}" | head -c 500)"
    else
        echo "VNC: UI dump too short (${#DUMP} chars)"
    fi

    # Fallback: on Moto G Pure (720x1600) with Material AlertDialog,
    # the "No" button (negative/left) is roughly at these coordinates.
    # Dialog buttons are right-aligned; negative is left of positive.
    echo "VNC: Trying coordinate fallback for negative button..."
    adb shell "input tap 364 874" 2>/dev/null
    return 1
}

accept_media_projection() {
    # On Android 10+, MediaProjection shows a system consent dialog.
    # CRITICAL: Never send keypresses to droidVNC's normal UI (MainActivity,
    # WebViewActivity) — that navigates the app and can STOP the VNC server.
    # Only interact when we positively identify the system consent dialog.
    echo "VNC: Checking for MediaProjection consent dialog..."

    # Ensure screen is on and unlocked
    wake_screen
    sleep 2

    for attempt in 1 2 3 4 5; do
        RESUMED=$(adb shell "dumpsys activity activities" 2>/dev/null | grep "mResumedActivity" | head -1)
        echo "VNC: Attempt ${attempt} — resumed: ${RESUMED}"

        # --- SAFE: droidVNC's normal UI (MainActivity, WebViewActivity, etc.) ---
        # Do NOT send any keypresses — this would navigate the UI and kill VNC
        if echo "${RESUMED}" | grep -qi "droidvnc" && ! echo "${RESUMED}" | grep -q "MediaProjectionRequestActivity"; then
            echo "VNC: droidVNC normal UI — not interfering"
            sleep 2
            continue
        fi

        # --- WAIT: droidVNC's MediaProjectionRequestActivity ---
        # With omit_fallback_screen_capture_dialog=true, this auto-launches
        # the system consent dialog. Just wait for it to appear.
        if echo "${RESUMED}" | grep -q "MediaProjectionRequestActivity"; then
            echo "VNC: MediaProjectionRequestActivity — waiting for system consent..."
            sleep 3
            continue
        fi

        # --- ACCEPT: System consent dialog ---
        # On Android 11 (Moto G Pure), the system MediaProjection consent dialog
        # comes from com.android.systemui (MediaProjectionPermissionActivity)
        if echo "${RESUMED}" | grep -qi "systemui\|PermissionActivity\|GrantPermission\|chooser"; then
            echo "VNC: System consent dialog detected — accepting..."
            # Try coordinate tap first: "Start now" button on Moto G Pure 720x1600
            adb shell "input tap 540 880" 2>/dev/null
            sleep 2
            # Verify
            RESUMED2=$(adb shell "dumpsys activity activities" 2>/dev/null | grep "mResumedActivity" | head -1)
            if ! echo "${RESUMED2}" | grep -qi "systemui\|PermissionActivity\|GrantPermission"; then
                echo "VNC: Consent dialog dismissed successfully"
                return 0
            fi
            # Tap didn't work — try keyboard (Tab to "Start now", Enter)
            adb shell "input keyevent KEYCODE_TAB" 2>/dev/null
            sleep 0.3
            adb shell "input keyevent KEYCODE_ENTER" 2>/dev/null
            sleep 2
            echo "VNC: Sent keyboard accept"
            return 0
        fi

        # --- FALLBACK: Unknown activity — try uiautomator to find consent button ---
        # Only if we don't recognize the foreground activity
        DUMP=$(adb shell "uiautomator dump /dev/tty" 2>/dev/null || echo "")
        if [ ${#DUMP} -gt 100 ]; then
            if echo "${DUMP}" | grep -qi "start now\|Start recording\|start capturing\|screen capture"; then
                echo "VNC: Found consent text in UI dump — tapping..."
                BOUNDS=""
                for BTN_TEXT in "Start now" "START NOW" "Start" "OK"; do
                    BOUNDS=$(echo "${DUMP}" | grep -oi "text=\"${BTN_TEXT}\"[^/]*bounds=\"\[[0-9]*,[0-9]*\]\[[0-9]*,[0-9]*\]\"" | head -1 | grep -o 'bounds="\[[0-9]*,[0-9]*\]\[[0-9]*,[0-9]*\]"')
                    [ -n "${BOUNDS}" ] && break
                done
                if [ -n "${BOUNDS}" ]; then
                    X1=$(echo "${BOUNDS}" | sed 's/bounds="\[\([0-9]*\),.*/\1/')
                    Y1=$(echo "${BOUNDS}" | sed 's/bounds="\[[0-9]*,\([0-9]*\)\].*/\1/')
                    X2=$(echo "${BOUNDS}" | sed 's/.*\]\[\([0-9]*\),.*/\1/')
                    Y2=$(echo "${BOUNDS}" | sed 's/.*\]\[[0-9]*,\([0-9]*\)\].*/\1/')
                    CX=$(( (X1 + X2) / 2 ))
                    CY=$(( (Y1 + Y2) / 2 ))
                    adb shell "input tap ${CX} ${CY}" 2>/dev/null
                    echo "VNC: Tapped '${BTN_TEXT}' at ${CX},${CY}"
                    sleep 2
                    return 0
                fi
            fi
        fi

        sleep 2
    done
    echo "VNC: No MediaProjection consent dialog detected after 5 attempts"
    echo "VNC: Server will continue in fallback capture mode"
}

verify_vnc_listening() {
    echo "VNC: Verifying server is listening on phone..."
    sleep 5
    # Check if port 5900 is open on the phone
    LISTENING=$(adb shell "su -c 'ss -tlnp'" 2>/dev/null | grep 5900 || \
                adb shell "su -c 'netstat -tlnp'" 2>/dev/null | grep 5900 || echo "")
    if [ -n "${LISTENING}" ]; then
        echo "VNC: ✓ Confirmed — phone listening on port 5900"
        echo "VNC: ${LISTENING}"
        return 0
    fi

    echo "VNC: ✗ Port 5900 NOT open on phone!"

    # Full diagnostic dump
    echo "VNC: ═══ DIAGNOSTICS ═══"
    VNC_PID=$(adb shell pidof "${VNC_PKG}" 2>/dev/null || echo "")
    if [ -n "${VNC_PID}" ]; then
        echo "VNC: App running as PID ${VNC_PID}"
    else
        echo "VNC: App NOT running (crashed?)"
    fi
    echo "VNC: --- VNC-related logcat (all PIDs) ---"
    adb shell "logcat -d -t 200" 2>&1 | grep -i "MainService\|Access key\|vncStart\|stopSelf\|ACTION_START\|action_handle\|onStartCommand.*start\|Defaults" | tail -30
    echo "VNC: --- Service state ---"
    adb shell "dumpsys activity services ${VNC_PKG}" 2>/dev/null | head -20
    echo "VNC: --- All listening ports ---"
    adb shell "su -c 'ss -tlnp'" 2>/dev/null | head -15
    echo "VNC: ═══ END DIAGNOSTICS ═══"

    # Retry: re-grant and restart
    echo "VNC: Retrying..."
    adb shell "su -c 'appops set ${VNC_PKG} PROJECT_MEDIA allow'" 2>/dev/null
    adb shell "am force-stop ${VNC_PKG}" 2>/dev/null || true
    sleep 2
    start_vnc_server
    sleep 5

    LISTENING2=$(adb shell "su -c 'ss -tlnp'" 2>/dev/null | grep 5900 || echo "")
    if [ -n "${LISTENING2}" ]; then
        echo "VNC: ✓ Confirmed after retry — phone listening on port 5900"
    else
        echo "VNC: ✗ Still not listening after retry"
        VNC_PID2=$(adb shell pidof "${VNC_PKG}" 2>/dev/null || echo "")
        if [ -n "${VNC_PID2}" ]; then
            echo "VNC: Post-retry logcat (PID ${VNC_PID2}):"
            adb shell "logcat -d -t 30 --pid=${VNC_PID2}" 2>&1 | tail -30
        fi
    fi
}

setup_vnc_forwarding() {
    # ADB forward binds to localhost only; socat bridges to 0.0.0.0
    echo "VNC: Setting up port forwarding..."
    adb forward tcp:15900 tcp:5900 2>/dev/null

    # Kill any existing VNC proxy or socat for VNC
    pkill -f "socat.*TCP-LISTEN:5900" 2>/dev/null || true
    pkill -f "vnc_input_proxy" 2>/dev/null || true
    sleep 1

    # Get phone screen resolution for coordinate scaling
    VNC_SCREEN_RES=$(adb shell "wm size" 2>/dev/null | grep "Physical" | sed 's/Physical size: //' || echo "720x1600")
    VNC_SCR_W=$(echo "${VNC_SCREEN_RES}" | cut -dx -f1)
    VNC_SCR_H=$(echo "${VNC_SCREEN_RES}" | cut -dx -f2)
    echo "VNC: Phone screen resolution: ${VNC_SCR_W}x${VNC_SCR_H}"

    # VNC Input Proxy: intercepts mouse/keyboard from VNC client and injects via ADB.
    # This bypasses the broken InputService/AccessibilityService entirely.
    # external:5900 → [proxy] → localhost:15900 (ADB forward) → phone:5900
    # Screen dimensions are passed so the proxy can scale VNC coords to ADB coords.
    VNC_PROXY_PORT=5900 VNC_BACKEND_PORT=15900 \
        VNC_SCREEN_WIDTH="${VNC_SCR_W}" VNC_SCREEN_HEIGHT="${VNC_SCR_H}" \
        python3 /opt/vnc_input_proxy.py &
    echo "VNC: Input proxy active — connect to port 5900 (input via ADB injection)"
}

ensure_vnc() {
    if [ "${VNC_ENABLED}" != "true" ]; then
        return 0
    fi

    # Check if VNC input proxy is still running
    if ! pgrep -f "vnc_input_proxy" > /dev/null 2>&1; then
        echo "VNC: input proxy died — restarting forwarding..."
        setup_vnc_forwarding
    fi

    # Check if VNC service is running on phone
    if ! adb shell "dumpsys activity services ${VNC_PKG}" 2>/dev/null | grep -q "ServiceRecord"; then
        echo "VNC: Service not running — restarting..."
        start_vnc_server
        sleep 2
        # Re-establish ADB forward (may have been lost)
        adb forward tcp:15900 tcp:5900 2>/dev/null
    fi
}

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

# ── Fastboot auto-flash ──
# If phone is in fastboot mode and a patched boot image exists in /share/,
# flash it automatically and reboot to Android before proceeding.
check_fastboot_flash() {
    if ! command -v fastboot >/dev/null 2>&1; then
        return 0
    fi

    FASTBOOT_DEV=$(fastboot devices 2>/dev/null | grep -c "fastboot")
    if [ "${FASTBOOT_DEV}" -eq 0 ]; then
        return 0
    fi

    echo "======================================"
    echo "  FASTBOOT DEVICE DETECTED"
    echo "======================================"
    echo "Fastboot: $(fastboot devices 2>/dev/null)"

    BOOT_IMG="/data/new-boot.img"
    if [ ! -f "${BOOT_IMG}" ]; then
        BOOT_IMG="/share/new-boot.img"
    fi
    if [ ! -f "${BOOT_IMG}" ]; then
        echo "Fastboot: No boot image found — downloading stock boot.img from Motorola firmware..."
        echo "Fastboot: Switching to slot a first..."
        fastboot set_active a 2>&1 || true
        /opt/venv/bin/python3 -c "
import urllib.request, struct, zlib, sys
URL='https://mirrors.lolinet.com/firmware/lenomola/2024/lamu/official/RETEU/fastboot_lamu_g_user_15_VVTA35.51-137_7eabca_release-keys.zip'
# boot.img: offset 17577023, compressed 14550207 bytes, DEFLATE
DATA_OFF=17577023; COMP_SZ=14550207
print('Downloading stock boot.img (14.5 MB compressed)...',flush=True)
req=urllib.request.Request(URL)
req.add_header('Range',f'bytes={DATA_OFF}-{DATA_OFF+COMP_SZ-1}')
resp=urllib.request.urlopen(req,timeout=120)
data=resp.read()
print(f'Downloaded {len(data)} bytes, decompressing...',flush=True)
img=zlib.decompress(data,-15)
print(f'Decompressed: {len(img)} bytes',flush=True)
with open('/data/stock_boot.img','wb') as f: f.write(img)
print('Saved /data/stock_boot.img',flush=True)
" 2>&1
        DL_RC=$?
        if [ ${DL_RC} -eq 0 ] && [ -f "/data/stock_boot.img" ]; then
            BOOT_IMG="/data/stock_boot.img"
            echo "Fastboot: Stock boot.img downloaded successfully"
        else
            echo "Fastboot: Download failed (rc=${DL_RC}) — rebooting phone"
            fastboot reboot 2>&1 || true
            sleep 20
            return 0
        fi
    fi

    IMG_SIZE=$(stat -c%s "${BOOT_IMG}" 2>/dev/null || echo 0)
    echo "Fastboot: Found ${BOOT_IMG} (${IMG_SIZE} bytes)"
    echo "Fastboot: Flashing to boot_a..."
    fastboot flash boot_a "${BOOT_IMG}" 2>&1
    FLASH_RC=$?

    if [ ${FLASH_RC} -eq 0 ]; then
        echo "Fastboot: Flash SUCCESSFUL"
        mv "${BOOT_IMG}" "${BOOT_IMG}.flashed" 2>/dev/null || true
        rm -f /data/new-boot.img /share/new-boot.img 2>/dev/null || true
        fastboot set_active a 2>&1 || true
        rm -f /data/new-boot.img /share/new-boot.img 2>/dev/null || true
        echo "Fastboot: Rebooting to Android..."
        fastboot reboot 2>&1 || true
        sleep 20
        echo "Fastboot: Reboot issued — ADB should appear shortly"
    else
        echo "Fastboot: Flash FAILED (rc=${FLASH_RC})"
        echo "Fastboot: Rebooting phone anyway..."
        fastboot reboot 2>&1 || true
        sleep 20
    fi
}

# ── Fix missing su binary via recovery mode ──
# When Magisk's su binary is not available (e.g. zygisksu module disabled),
# Checks if su/root access is available and tries non-disruptive fixes.
# DOES NOT reboot the phone — reboots cause ADB authorization loss on this
# device and the LineageOS recovery doesn't expose ADB shell anyway.
# Instead: tries alternative su paths, tries to find Magisk Manager app,
# and if nothing works, continues without root (Frida can still attempt
# direct start, and MQTT commands remain available for manual fixing).
fix_missing_su() {
    # Quick test: can we run su?
    if adb shell "su -c 'id'" 2>/dev/null | grep -q "uid=0"; then
        echo "SU: Root access working"
        return 0
    fi

    echo "SU: Root access NOT available — su binary not in PATH"

    # ── Strategy 1: Try alternative su binary paths ──
    echo "SU: Trying alternative su binary paths..."
    for SU_PATH in \
        /debug_ramdisk/su \
        /debug_ramdisk/.magisk/su \
        /debug_ramdisk/.magisk/busybox/su \
        /system/xbin/su \
        /system/bin/.ext/su \
        /sbin/su \
        /data/adb/magisk/su \
        /data/adb/magisk/magisk64; do
        SU_TEST=$(adb shell "${SU_PATH} -c 'id'" 2>/dev/null | tr -d '\r')
        if echo "${SU_TEST}" | grep -q "uid=0"; then
            echo "SU: Found working su at ${SU_PATH}!"
            # Create a wrapper script in /data/local/tmp for convenience
            adb shell "echo '#!/system/bin/sh' > /data/local/tmp/su_wrapper.sh && echo 'exec ${SU_PATH} \"\$@\"' >> /data/local/tmp/su_wrapper.sh && chmod 755 /data/local/tmp/su_wrapper.sh" 2>/dev/null
            return 0
        fi
    done
    echo "SU: No alternative su paths found"

    # ── Strategy 2: Try magisk64 binary directly ──
    echo "SU: Looking for magisk binary..."
    MAGISK_BIN=$(adb shell "find /debug_ramdisk /data/adb/magisk 2>/dev/null -name 'magisk64' -o -name 'magisk32' | head -1" 2>/dev/null | tr -d '\r')
    if [ -n "${MAGISK_BIN}" ]; then
        echo "SU: Found magisk binary at ${MAGISK_BIN}"
        SU_TEST=$(adb shell "${MAGISK_BIN} su -c 'id'" 2>/dev/null | tr -d '\r')
        if echo "${SU_TEST}" | grep -q "uid=0"; then
            echo "SU: magisk binary provides root!"
            return 0
        fi
        echo "SU: magisk binary found but su subcommand failed"
    fi

    # ── Strategy 3: Try to find and use Magisk Manager app ──
    echo "SU: Looking for Magisk Manager app..."
    # Magisk Manager may have a randomized package name, search for its activity
    MGISK_PKG=""
    for PKG in $(adb shell "pm list packages -3 2>/dev/null" | sed 's/package://g' | tr -d '\r'); do
        # Check if this package has Magisk's main activity class
        PKG_INFO=$(adb shell "dumpsys package ${PKG} 2>/dev/null | grep -i 'com.topjohnwu.magisk.ui.MainActivity'" 2>/dev/null | tr -d '\r')
        if [ -n "${PKG_INFO}" ]; then
            MGISK_PKG="${PKG}"
            break
        fi
    done

    if [ -n "${MGISK_PKG}" ]; then
        echo "SU: Found Magisk Manager: ${MGISK_PKG}"
        echo "SU: Note — Magisk Manager can manage modules but module changes require a reboot"
    else
        echo "SU: Magisk Manager not found (may be uninstalled or hidden)"
    fi

    # ── Strategy 4: Check magiskd process and mount state ──
    echo "SU: Diagnostic info:"
    echo "SU: magiskd process: $(adb shell 'ps -A 2>/dev/null | grep magiskd' 2>/dev/null | tr -d '\r')"
    echo "SU: magisk mounts: $(adb shell 'mount 2>/dev/null | grep magisk | head -5' 2>/dev/null | tr -d '\r')"
    echo "SU: verifiedbootstate: $(adb shell 'getprop ro.boot.verifiedbootstate' 2>/dev/null | tr -d '\r')"
    echo "SU: Module disable files: $(adb shell 'ls /data/adb/modules/*/disable 2>/dev/null || echo none-visible' 2>/dev/null | tr -d '\r')"

    echo ""
    echo "SU: ════════════════════════════════════════════════"
    echo "SU: ROOT ACCESS NOT AVAILABLE"
    echo "SU: The su binary is missing. This typically means the zygisksu"
    echo "SU: Magisk module is disabled. To fix:"
    echo "SU:   1. Open Magisk Manager on the phone"
    echo "SU:   2. Go to Modules tab"
    echo "SU:   3. Enable the 'zygisksu' module"
    echo "SU:   4. Reboot the phone"
    echo "SU: Or via MQTT: publish to vw/cmd/adb_shell with 'reboot recovery'"
    echo "SU: then manually fix in recovery mode."
    echo "SU: Continuing startup without root — Frida will try direct start."
    echo "SU: ════════════════════════════════════════════════"
    return 1
}

# ── Synchronous PIF install (runs BEFORE frida-server) ──
# Checks whether PlayIntegrityFork is installed on the phone.
# If missing, downloads + installs it via Magisk, reboots the phone,
# and waits for ADB to come back — all synchronously so that
# frida-server is never started on a phone that still needs a reboot.
ensure_pif_installed() {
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
    # Check for fastboot-mode phone BEFORE starting ADB
    check_fastboot_flash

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

    # ── Ensure su/root access is available ──
    # If su is missing (e.g. zygisksu module disabled), fix via recovery mode.
    # Must run before PIF/Frida checks which all require su.
    fix_missing_su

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

    # Check server version on phone (try with su first, then without)
    FRIDA_SERVER_VER=$(adb shell "su -c '/data/local/tmp/frida-server --version'" 2>/dev/null | tr -d '\r\n' || echo "")
    if [ -z "${FRIDA_SERVER_VER}" ]; then
        FRIDA_SERVER_VER=$(adb shell "/data/local/tmp/frida-server --version" 2>/dev/null | tr -d '\r\n' || echo "")
    fi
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
    if ! adb shell "su -c '/data/local/tmp/frida-server -D &'" 2>/dev/null; then
        echo "WARNING: su -c failed for frida-server, trying direct start..."
        adb shell "/data/local/tmp/frida-server -D &" 2>/dev/null || true
    fi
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

    # VNC setup removed — replaced by web remote viewer on :8099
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
