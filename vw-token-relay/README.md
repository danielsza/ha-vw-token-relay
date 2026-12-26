# VW Token Relay — Home Assistant Add-on

Captures Play Integrity tokens and OAuth credentials from the VW myVW app via Frida over USB, and relays them via MQTT for [CarConnectivity](https://github.com/tillsteinbach/CarConnectivity).

## Why this exists

VW's North American API requires every request to carry a Play Integrity–attested token. This is already enforced in the US and is expected to roll out to Canada. The official myVW app passes Google's device attestation check; a headless Python connector cannot. This add-on bridges the gap: a rooted Android phone runs the real myVW app, Frida hooks intercept the attested tokens in real-time, and MQTT delivers them to CarConnectivity or Home Assistant automations. Without this (or a similar relay), the [VW NA connector](https://github.com/zackcornelius/CarConnectivity-connector-volkswagen-na) cannot authenticate.

**Note:** Tested on the Canadian endpoint. As of December 2026, the phone achieves **MEETS_STRONG_INTEGRITY** on a Moto G15 Power running **stock Motorola Android 15** (build VVTA35.51-153) with [APatch](https://github.com/bmax121/APatch) for root — no Magisk, no Zygisk, no PIF, no keybox needed. APatch patches the kernel in `boot.img` and hides root at the kernel level, so GMS never detects it and the phone's genuine TEE attestation keys provide STRONG PI natively. See [Play Integrity Result](#play-integrity-result) below.

## Architecture

```
Phone (VW app + Frida) ──USB/ADB──▸ This add-on ──MQTT──▸ Home Assistant / CarConnectivity
```

A rooted Android phone runs the official myVW app. Frida's native `Interceptor.attach` hooks BoringSSL's `SSL_write`/`SSL_read` at the C level to capture OAuth tokens from HTTP traffic. ALPN negotiation is forced to HTTP/1.1 for parseable traffic. This approach is **GC-safe on Android 16** — no ART method structs are modified, avoiding the SIGSEGV crashes that occur with Java-level `.implementation` hooks. Tokens are published to MQTT, where CarConnectivity or HA automations consume them.

## Requirements

- Rooted Android phone with:
  - Stock manufacturer firmware (custom ROMs like LineageOS cause vbmeta hash mismatches that prevent full Play Integrity — see [Play Integrity Result](#play-integrity-result))
  - [APatch](https://github.com/bmax121/APatch) for root (patches `boot.img` kernel — hides root at kernel level, no Zygisk/PIF needed). **Magisk is NOT recommended** — Zygisk is broken on some devices (confirmed broken on MediaTek Helio G37 / Android 15), and without Zygisk, PIF can't inject, so GMS detects root and PI drops to BASIC after the GMS attestation cache refreshes.
  - myVW app installed and logged in
  - USB debugging enabled
  - Frida server running (`frida-server-17.22.2-android-arm64` recommended — must match your `frida-tools` version)
- USB connection from phone to HA host
- Mosquitto MQTT broker on HA

## Features

### Token Relay
- Captures Play Integrity tokens, OAuth access, refresh, and ID tokens from the VW app via Frida hooks
- Publishes all tokens to MQTT (`vw/token_relay`) with retain for CarConnectivity consumption
- Keeps tokens current without restarting a healthy app: with several cars the app is moved to the next car every 25 minutes, 5 minutes before the 30-minute vehicle token of the car on screen runs out, and the next car gets a full 30-minute token. The app is reopened when the global token expires. A car that is waiting for its turn has an expired vehicle token; that is expected and not treated as a failure
- Follows the car the app is actually showing (the one it sends requests for), so a car that comes back on screen with an older token, or an app that reopens on the other car, is noticed and its token renewed when it runs out. `vw/pipeline_health` reports it as `on_screen`
- A swap brings a new token only to a car whose token has run out, so after something else put a car on screen (a remote start, a restart) the next car's turn waits until its token has run out; both cars hold a valid token in the meantime
- Force-restarts the app only once a token that should be valid has been expired for 5 minutes
- Auto-recovers from Frida crashes, silent detaches, ADB disconnects, and app restarts

### Vehicle Commands (via MQTT)
- **Lock/Unlock:** `vw/cmd/lock` / `vw/cmd/unlock` — send vehicle UUID as payload
- **Climate start/stop:** `vw/cmd/climate_start` / `vw/cmd/climate_stop` — send vehicle UUID as payload. Every command ends with exactly one message on `vw/<first 8 chars of UUID>/climate` with `status`, `outcome` and `ok` (`true` when the car took the command, `false` when it did not): `COMPLETED`/`ACKNOWLEDGED` with VW's outcome, `TIMEOUT` if the car did not answer within ~2 minutes, `REJECTED` if VW stayed busy, `FAILED` if the command could not be sent, `SKIPPED` for a duplicate of a command the car took less than 5 minutes ago. `pending`, `waiting` and in-progress polls go to `vw/<first 8 chars>/climate/progress`. While VW is still processing another request for the car (`403 EV_THRESHOLD_EXCEEDED` — typically a temperature change sent just before the start) the relay offers the command again every 20 s for up to 5 minutes instead of failing, so a script can set the temperature and send the start right after. In a Home Assistant `wait_for_trigger`, an MQTT trigger on the result topic ends on that one final message; read `{{ wait.trigger.payload_json.ok }}`. A command that failed or timed out can be retried right away; a stop re-opens start and the reverse.
- **Remote start (ICE):** `vw/cmd/ui_remote_start` / `vw/cmd/ui_remote_start_stop` — drives the app's UI to start/stop the engine (see below)
- **Vehicle status:** `vw/cmd/vehicle_status` — queries vehicle data
- **Wake app:** `vw/cmd/wake_app` — force token refresh
- **Vehicle rotation:** `vw/cmd/vehicle_swap` — `now` moves the app to the next car at once, `off`/`on` stops and resumes the rotation, a number (5–240) sets the minutes between swaps until the relay restarts (default 25), `status` publishes the state to `vw/vehicle_swap`. `vw/cmd/switch_vehicle` with a vehicle UUID puts that car on screen

### Remote Start (ICE/hybrid vehicles)

Two approaches were tested:

| Approach | How it works | Status |
|----------|-------------|--------|
| **Native API** | Two-challenge SPIN flow → roToken → POST/DELETE to `/rst/v1`. | Blocked — `/climateControl/check` returns 403 without a server-side captcha that only the VW app's native `SpinService.createCaptcha()` can create. Dead end for pure API. |
| **UI-driven** | Relay drives the VW app's own Remote Start button via uiautomator. Handles SPIN entry, device pairing, and result detection. | **Working** — this is the only viable approach. |

The UI-driven path is the only way to do remote start. The relay navigates the VW app's UI automatically: vehicle dashboard → "Remote start" → "Start/Stop" → enter SPIN → confirm.

### Vehicle Data (published to MQTT)
- `vw/{vehicle_id}/power` — fuel/charge level, range
- `vw/{vehicle_id}/odometer` — mileage
- `vw/{vehicle_id}/location` — GPS coordinates
- `vw/{vehicle_id}/doors` — door/window/lock status
- `vw/{vehicle_id}/climate` — climatization state
- `vw/{vehicle_id}/charging` — EV charging data

### Play Integrity Auto-Fix
- Monitors token freshness (PIF health check every ~20 min)
- If tokens go stale (>45 min), escalates through three levels:
  1. **Level 1:** Updates PIF fingerprint + reboots phone with boot-loop protection. Only on Magisk/KernelSU phones with an enabled PIF module — skipped on APatch, where there is no fingerprint to update (send `force` to `vw/cmd/update_pif` to run it anyway)
  2. **Level 2:** Removes and re-adds the Google account on the phone (fixes stale Finsky credentials that cause PI to drop to BASIC). Requires `google_email` and `google_password` in config.
  3. **Level 3+:** Notifies user, keeps retrying PIF updates
- Unlocks screen after reboot (wake + dismiss-keyguard + swipe + home)
- Publishes health status to `vw/pif_health` (healthy/degraded/cooldown/critical)
- Google account refresh status published to `vw/google_refresh`

### Error Notifications
- Publishes errors to `vw/error`, `vw/pif_health`, `vw/pif_update`, `vw/auto_login`
- Designed to pair with HA automations for iOS/Android push notifications

## Frida Agent — Native SSL Hooks (v3.1)

The Frida agent captures tokens by hooking BoringSSL at the native (C) level rather than at Java. This is critical for Android 16 compatibility:

| Approach | How | Android 16 |
|----------|-----|------------|
| Java `.implementation` | Replaces ART method entry points | **Crashes** — GC walks corrupted `CodeInfo` metadata → SIGSEGV at ~20s |
| `Java.registerClass` | Registers new Java class via JNI | **Crashes** — null pointer in `art::JNI::CallObjectMethod` at ~4s |
| **Native `Interceptor.attach`** | Patches first instruction of C functions | **Works** — no ART structs modified, GC-safe |

The agent hooks three BoringSSL functions:

- **`SSL_set_alpn_protos`** — Strips `h2` from ALPN negotiation, forcing HTTP/1.1 so traffic is parseable as plain text
- **`SSL_write`** — Captures outgoing HTTP requests (method, path, Host, Authorization headers)
- **`SSL_read`** — Captures incoming HTTP responses, handles chunked transfer encoding and gzip decompression via native zlib

Since v1.59.4 the agent uses no Java at all: `frida-java-bridge` itself crashed the app, so it was removed, and the RPC exports that needed it (`readSharedPrefs`, `signWithKeystore`, `listKeystoreAliases`, `evalReactNative`) only return an error. The relay no longer calls `readSharedPrefs` to look for tokens (v1.61.14); every token comes from the native hooks.

The agent is a single file with no imports and is copied into the image as it is (no `frida-compile` step). Native exports are looked up via `Process.enumerateModules()`.

## Quickstart

1. Root your Android phone and pass Play Integrity (see Phone Setup Guide below)
2. Connect the phone via USB to your Home Assistant host
3. Install this add-on from the [add-on repository](https://github.com/danielsza/ha-vw-token-relay)
4. Configure MQTT credentials and VW account details
5. Start the add-on — tokens should appear on `vw/token_relay` within 2 minutes
6. Point your CarConnectivity config at the MQTT token source

## Configuration

Add-on settings (Settings → Add-ons → VW Token Relay → Configuration):

| Option | Description |
|--------|-------------|
| `mqtt_host` | MQTT broker hostname (default: `core-mosquitto`) |
| `mqtt_port` | MQTT broker port (default: `1883`) |
| `mqtt_user` | MQTT username |
| `mqtt_pass` | MQTT password |
| `mqtt_topic` | Base MQTT topic (default: `vw/token_relay`) |
| `vw_package` | VW app package name (default: `com.vw.carnet.releaseca` for Canada) |
| `base_url` | VW API base URL |
| `vw_username` | VW account email (for auto-login after app crash) |
| `vw_password` | VW account password |
| `vw_spin` | Vehicle S-PIN (for remote start, lock/unlock) |
| `google_email` | Google account email on phone (for auto-refresh when PI drops) |
| `google_password` | Google account password (for auto-refresh when PI drops) |
| `log_level` | Log verbosity: info, debug, warning, error |

## Phone Setup Guide

1. **Unlock bootloader** — `fastboot oem unlock` (Qualcomm/standard). For MediaTek devices (e.g., Moto G15 Power), use [kaeru](https://github.com/R0rt1z2/kaeru) instead — see the [XDA kaeru thread](https://xdaforums.com/t/kaeru-arbitrary-code-execution-on-mediatek-bootloaders.4729227/).
2. **Keep stock firmware** — Do **not** flash a custom ROM. Stock manufacturer firmware is required for STRONG Play Integrity. Custom ROMs (LineageOS, etc.) cause vbmeta hash mismatches — the TEE's RKP CSR contains a non-certified `vbmeta_digest`, so Google marks the attestation keys as `NOT_APPROVED`, which limits PI to BASIC. Stock firmware's vbmeta hash matches the certified build, so Google issues `APPROVED` RKP keys natively. If you've already flashed a custom ROM, flash back to stock (skip `lk.img` if using kaeru to preserve bootloader unlock).
3. **Root with APatch** — Download [APatch](https://github.com/bmax121/APatch/releases) and install the APK on the phone. Use APatch to patch your stock `boot.img` (not `init_boot.img` — APatch patches the kernel, not the ramdisk). Flash the patched image to the active boot slot (e.g., `fastboot flash boot_a apatch_patched.img -S 32M`). Open the APatch app, install AndroidPatch when prompted, and grant root to `shell`. **Important:** Keep `init_boot` stock — do not install Magisk on it. **Coming from Magisk?** Disable or remove everything left in `/data/adb/modules` (Play Integrity Fix/Fork, Zygisk Next/NeoZygisk, Tricky Store) and delete `/data/adb/pif.prop` — APatch loads whatever is in that folder, just like Magisk did (see [Troubleshooting](#troubleshooting)).
4. **Why APatch over Magisk?** APatch hides root at the kernel level — it modifies the kernel in `boot.img` but leaves `init_boot` (ramdisk) completely stock. GMS attestation checks the ramdisk and sees no modifications, so it never detects root. This means no Zygisk module manager, no PIF fingerprint spoofing, and no external keybox — the phone's genuine identity passes STRONG PI on its own. Magisk modifies `init_boot` and relies on Zygisk + PIF to hide those changes from GMS. On some devices (confirmed: MediaTek Helio G37 / Android 15), **both** Magisk's built-in Zygisk and NeoZygisk's ptrace injection fail silently, leaving root completely exposed to GMS. Even when Magisk "works" initially, it only lasts until GMS refreshes its attestation cache (typically minutes to hours) — then PI drops to BASIC and VW login fails.
5. **Install Frida server** — download `frida-server-17.22.2-android-arm64` (or `-arm` for 32-bit) from [Frida releases](https://github.com/frida/frida/releases). Push to `/data/local/tmp/frida-server`, chmod +x. The add-on starts it automatically via ADB.
6. **Install myVW** — sideload APK, log in, grant all permissions
7. **Enable USB debugging** — Developer Options → USB Debugging
8. **Keep screen on** — `adb shell settings put global stay_on_while_plugged_in 3`
9. **Verify PI** — VW login success is the best test. With stock firmware + APatch, **MEETS_STRONG_INTEGRITY** is achieved using the phone's genuine TEE attestation keys — no PIF, no fingerprint spoofing, no external keybox needed. If VW login fails, clear GMS data (`adb shell su -c "pm clear com.google.android.gms"`) and reboot.

> **Why stock firmware?** The phone's TEE (Trustzone) computes a `vbmeta_digest` hash and includes it in the RKP certificate signing request. Google's RKP server checks this hash against known-good certified builds. A custom ROM's partitions produce a different hash, so Google marks the keys `NOT_APPROVED` → BASIC PI only. Stock firmware's hash matches → `APPROVED` keys → STRONG PI. This is the phone's own genuine attestation — nothing external that can be revoked.
>
> **Why not Magisk?** Magisk modifies `init_boot` (the ramdisk) to inject its `su` binary and hooks. It relies on Zygisk to load PIF into GMS processes to hide these modifications. If Zygisk fails to inject (confirmed broken on MediaTek Helio G37 / Android 15 — both Magisk's native bridge Zygisk and NeoZygisk's ptrace injection fail silently), GMS sees the modified ramdisk and reports root → PI drops. With Magisk, VW login may appear to work right after a fresh install or GMS data clear because GMS hasn't yet refreshed its attestation cache. Once GMS re-attests (minutes to hours later), it detects the modifications and PI drops to BASIC permanently until the next cache clear. APatch avoids this entirely by hiding root below GMS's detection level.

## Reference Setup (known-good)

| Component | Version / Detail |
|-----------|-----------------|
| Phone | Motorola Moto G15 Power (`lamu`, XT2521-5, MediaTek Helio G37, arm64) |
| OS | Stock Motorola Android 15 (build VVTA35.51-153) |
| Root | [APatch](https://github.com/bmax121/APatch) v11307 (KernelPatch 0.14.0) — patches `boot.img` kernel, not `init_boot` ramdisk |
| PI spoofing | None needed — no Zygisk, no PIF, no keybox. APatch kernel-level hiding + stock firmware = genuine STRONG PI |
| Frida server | 17.22.2-android-arm64 |
| Frida agent | v3.1 — native SSL hooks via `Interceptor.attach` (GC-safe) |
| myVW package | `com.vw.carnet.releaseca` (Canada) |
| PI verdict | **MEETS_STRONG_INTEGRITY** |
| Bootloader | Unlocked via [kaeru](https://github.com/R0rt1z2/kaeru) v2.0.0 (spoofs locked state) |
| HA host | Home Assistant OS on HP mini PC (x86, USB connection to phone) |
| MQTT broker | Mosquitto (HA add-on) |

### Previous Setup

The relay was originally developed on a Moto G Pure (XT2163-4, `ellis`, armeabi-v7a, Android 12) with Frida 16.5.9. That device was bricked during bootloader experiments. The current Moto G15 Power uses a MediaTek SoC — bootloader unlock was achieved using [kaeru](https://github.com/R0rt1z2/kaeru) v2.0.0 (an ARMv7 payload for MediaTek LK bootloaders). The phone went through several configurations before finding the working setup:

1. **LineageOS 23.2** (Android 16) — custom ROM partitions caused vbmeta hash mismatches → BASIC PI only
2. **Stock firmware + Magisk 31.1 + PIF** — Magisk's built-in Zygisk is broken on MediaTek Helio G37 / Android 15 (native bridge injection fails silently). NeoZygisk v2.4 (ptrace-based) also fails — daemon starts but TracerPid stays 0 on zygote64, zero injection into any process. Without working Zygisk, PIF can't inject into GMS to hide root. VW login appeared to work briefly after clearing GMS data, but only until GMS refreshed its attestation cache (minutes to hours), at which point it detected the modified init_boot and PI dropped to BASIC permanently.
3. **Stock firmware + APatch** — **the working solution**. APatch patches the kernel in `boot.img` and hides root at kernel level. `init_boot` stays completely stock. GMS never detects root → STRONG PI stays permanent. No Zygisk, no PIF, no fingerprint spoofing needed.

## Tested Vehicles

| Vehicle | Platform | TSP | Features tested |
|---------|----------|-----|----------------|
| 2025 VW ID. Buzz 1st Edition | MEB/EV | WCT | lock, unlock, climate, charging, status |
| 2024 VW Atlas | MQB/ICE | ATC | lock, unlock, climate, remote start, status |

## Play Integrity Result

**MEETS_STRONG_INTEGRITY** achieved on a rooted Moto G15 Power running stock Motorola Android 15 with APatch. No PIF, no Zygisk, no keybox, no fingerprint spoofing — just the phone's own genuine TEE attestation keys.

### Key factors

1. **Stock firmware** — the single most important factor. The phone's TEE computes a `vbmeta_digest` from the actual vbmeta partition and includes it in the RKP certificate signing request. Google's RKP server checks this hash against certified builds. Stock firmware produces a matching hash → Google issues `APPROVED` attestation keys → STRONG PI. Custom ROMs (LineageOS, etc.) produce a non-certified hash → `NOT_APPROVED` keys → BASIC PI only.
2. **APatch kernel-level root hiding** — APatch patches the kernel in `boot.img` but leaves `init_boot` (ramdisk) completely stock. GMS attestation checks the ramdisk and finds no modifications → root is invisible. Unlike Magisk (which modifies `init_boot` and needs Zygisk + PIF to hide those changes), APatch needs no additional modules to pass PI.
3. **No keybox, no PIF, no Tricky Store, no Shamiko** — the phone uses its own genuine Trustonic TEE attestation keys with its real build fingerprint. Nothing external, nothing spoofed, nothing that can be revoked.
4. **kaeru bootloader unlock** — required for Moto G15 Power (MediaTek SoC). kaeru's `bldr_spoof` makes the bootloader report as locked to the TEE. See [kaeru on GitHub](https://github.com/R0rt1z2/kaeru).

### Why Magisk doesn't work on some devices

Magisk modifies `init_boot` to inject its `su` binary and hooks, then relies on Zygisk to load PIF into GMS processes to hide those modifications. This has two failure modes:

1. **Zygisk injection fails** — confirmed broken on MediaTek Helio G37 / Android 15. Both Magisk's built-in Zygisk (native bridge mechanism) and NeoZygisk v2.4 (ptrace-based) fail silently. The daemon starts but never attaches to zygote — TracerPid stays 0, no libraries are injected into any process, and no log entries are generated. Without injection, PIF is completely non-functional.
2. **GMS attestation cache creates a false positive** — after clearing GMS data or a fresh Magisk install, PI appears to pass because GMS hasn't yet re-attested the device. This creates a window (minutes to hours) where VW login works, giving the false impression that the setup is correct. Once GMS refreshes its attestation cache and detects the modified ramdisk, PI drops to BASIC permanently until the next GMS data clear.

APatch avoids both problems: root hides at kernel level (no Zygisk needed), and `init_boot` is stock (nothing for GMS to detect).

### The vbmeta problem with custom ROMs

This was the root cause of months of debugging. On Android, the TEE internally computes a SHA-256 hash of the vbmeta partition (`vbmeta_digest`) and embeds it in the RKP (Remote Key Provisioning) certificate signing request. Google's RKP server compares this digest against known-good certified builds:

- **Stock firmware** → vbmeta hash matches Motorola's certified build → `APPROVED` RKP keys → STRONG PI
- **Custom ROM** → vbmeta hash doesn't match any certified build → `NOT_APPROVED` RKP keys → BASIC PI only

No amount of property spoofing, fingerprint manipulation, or module stacking can fix this — the hash is computed by the TEE from the actual partition contents, below the OS level. The only fix is to run stock firmware so the hash matches.

## Region Notes

Tested on Canadian endpoint (`b-h-s.spr.ca00.p.con-veh.net`). For the US
endpoint, set both add-on options — the app flavour and the API host must
match, as they share the same region token (`ca00` vs `us00`):

| Option | Canada | US |
|--------|--------|----|
| `vw_package` | `com.vw.carnet.releaseca` | `com.vw.carnet.release` |
| `base_url` | `https://b-h-s.spr.ca00.p.con-veh.net` | `https://b-h-s.spr.us00.p.con-veh.net` |

With those two set, the relay derives everything else per-region:

- The OIDC `client_id` and token-endpoint URL are **captured from the app's own
  token requests** (and persisted over retained MQTT), so the direct refresh
  fallback always targets the IDP that minted your refresh_token. A US
  refresh_token posted to the CA IDP (or vice versa) fails
  `invalid_client`/`invalid_grant`, which previously caused needless re-login
  and reboot escalation.
- `x-user-country` / `x-user-locale` API headers are derived from the
  `base_url` region (`CA`/`en-CA` vs `US`/`en-US`); mismatched headers get
  market-gating 403s from the middleware. Override manually with the
  `VW_USER_COUNTRY`, `VW_USER_LOCALE`, and `VW_APP_VERSION` environment
  variables if needed.
- Auto-login (`vw_auto_login.py`) follows `vw_package` automatically.

> **Note:** `x-app-uuid` is currently a fixed constant. If it turns out to be
> flavour-specific, capture it from a US token request and report it.

## Troubleshooting

- **"No tokens received"** — check that Frida server is running on the phone (`adb shell su -c "ps | grep frida"`), the VW app is logged in, and USB debugging is enabled.
- **"Google Play Store keeps stopping" / "Google Play services keeps stopping", VW app stuck on its login screen (APatch)** — check for a Play Integrity Fix module left over from an earlier Magisk install: `adb shell su -c "ls /data/adb/modules"`. APatch still loads it, and its hooks can crash exactly the two processes it targets — Play Store (`com.android.vending`) and the Play Integrity process (`com.google.android.gms.unstable`) — a few milliseconds after they start. The VW app gets its integrity token from Play Store, so every login then fails. Confirm with `adb shell dumpsys dropbox | grep -c system_app_native_crash` (should stay at 0 new entries) and `adb logcat -b crash -d`. Fix: `adb shell su -c "touch /data/adb/modules/playintegrityfix/disable"`, delete `/data/adb/pif.prop`, reboot. Clearing GMS data does not help and signs the phone's Google account out of Play Store. A black screen right after choosing "Use password" in Play Store is not a crash: that password prompt is a secure window, which screenshots and the web remote cannot show.
- **Tokens go stale after a few hours** — PIF fingerprint may have been revoked or expired. The add-on monitors this, but if `vw/pif_health` stays `critical`, check the PIF module configuration.
- **Remote start fails with "device pairing required"** — first-time remote start requires pairing the phone with VW's server. Use `vw/cmd/ui_remote_start` to trigger the pairing flow through the app UI.
- **"Media Storage keeps stopping" dialog** — common on Moto G Pure. The relay auto-dismisses this, but if it persists, clear Media Storage data in Android settings.
- **Screen stays locked after reboot** — the add-on unlocks the screen automatically (wake → dismiss-keyguard → swipe → home). If this fails, ensure the phone has no PIN/pattern lock set.
- **SIGSEGV crash ~20s after Frida attach (Android 16)** — this is the ART GC crash caused by Java-level `.implementation` hooks. The v3.1 agent avoids this entirely with native SSL hooks. If you see this, ensure you're running v1.28.3+ of the add-on.
- **`Module.findExportByName is not a function`** — frida-compile's bundler shadows Frida's `Module` global. Fixed in v1.28.3 by using `Process.enumerateModules()` instead.
- **`Java is not defined` (Frida 17+)** — Frida 17 decoupled the Java bridge. The add-on uses `frida-compile` to bundle it automatically. If you see this error, the compiled agent isn't being loaded — check the build log.
