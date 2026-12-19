# VW Token Relay — Home Assistant Add-on

Captures Play Integrity tokens and OAuth credentials from the VW myVW app via Frida over USB, and relays them via MQTT for [CarConnectivity](https://github.com/tillsteinbach/CarConnectivity).

## Why this exists

VW's North American API requires every request to carry a Play Integrity–attested token. This is already enforced in the US and is expected to roll out to Canada. The official myVW app passes Google's device attestation check; a headless Python connector cannot. This add-on bridges the gap: a rooted Android phone runs the real myVW app, Frida hooks intercept the attested tokens in real-time, and MQTT delivers them to CarConnectivity or Home Assistant automations. Without this (or a similar relay), the [VW NA connector](https://github.com/zackcornelius/CarConnectivity-connector-volkswagen-na) cannot authenticate.

**Note:** Tested on the Canadian endpoint. As of December 2026, the phone achieves **MEETS_DEVICE_INTEGRITY** on a Moto G15 Power running **stock Motorola Android 15** (build VVTA35.51-153) with Magisk 31.0 and PIF, using the device's own fingerprint and TEE attestation keys (no keybox needed). DEVICE-level integrity is sufficient for VW authentication on both the Canadian and US endpoints. See [Play Integrity Result](#play-integrity-result) below.

## Architecture

```
Phone (VW app + Frida) ──USB/ADB──▸ This add-on ──MQTT──▸ Home Assistant / CarConnectivity
```

A rooted Android phone runs the official myVW app. Frida's native `Interceptor.attach` hooks BoringSSL's `SSL_write`/`SSL_read` at the C level to capture OAuth tokens from HTTP traffic. ALPN negotiation is forced to HTTP/1.1 for parseable traffic. This approach is **GC-safe on Android 16** — no ART method structs are modified, avoiding the SIGSEGV crashes that occur with Java-level `.implementation` hooks. Tokens are published to MQTT, where CarConnectivity or HA automations consume them.

## Requirements

- Rooted Android phone with:
  - Stock manufacturer firmware (custom ROMs like LineageOS cause vbmeta hash mismatches that prevent DEVICE-level Play Integrity — see [Play Integrity Result](#play-integrity-result))
  - Magisk (28.1+) with Zygisk enabled in settings
  - Play Integrity Fix (PIF) module — configured with the device's own fingerprint (no keybox needed)
  - myVW app installed and logged in
  - USB debugging enabled
  - Frida server running (`frida-server-17.22.2-android-arm64` recommended — must match your `frida-tools` version)
- USB connection from phone to HA host
- Mosquitto MQTT broker on HA

## Features

### Token Relay
- Captures Play Integrity tokens, OAuth access, refresh, and ID tokens from the VW app via Frida hooks
- Publishes all tokens to MQTT (`vw/token_relay`) with retain for CarConnectivity consumption
- 20-minute keepalive cycle wakes the app to force token refresh
- Auto-recovers from Frida crashes, silent detaches, ADB disconnects, and app restarts

### Vehicle Commands (via MQTT)
- **Lock/Unlock:** `vw/cmd/lock` / `vw/cmd/unlock` — send vehicle UUID as payload
- **Climate start/stop:** `vw/cmd/climate_start` / `vw/cmd/climate_stop`
- **Remote start (ICE):** `vw/cmd/ui_remote_start` / `vw/cmd/ui_remote_start_stop` — drives the app's UI to start/stop the engine (see below)
- **Vehicle status:** `vw/cmd/vehicle_status` — queries vehicle data
- **Wake app:** `vw/cmd/wake_app` — force token refresh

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
  1. **Level 1:** Updates PIF fingerprint + reboots phone with boot-loop protection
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

Java is used **only** for RPC exports (`readSharedPrefs`, `signWithKeystore`) via `Java.performNow` — one-shot JNI calls that don't modify ART method structs.

The agent is compiled with `frida-compile` to bundle `frida-java-bridge` (required since Frida 17 decoupled it from core). Frida globals (`Module`, etc.) are accessed via `Process.enumerateModules()` to avoid shadowing by the bundler.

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
2. **Keep stock firmware** — Do **not** flash a custom ROM. Stock manufacturer firmware is required for DEVICE-level Play Integrity. Custom ROMs (LineageOS, etc.) cause vbmeta hash mismatches — the TEE's RKP CSR contains a non-certified `vbmeta_digest`, so Google marks the attestation keys as `NOT_APPROVED`, which limits PI to BASIC. Stock firmware's vbmeta hash matches the certified build, so Google issues `APPROVED` RKP keys natively. If you've already flashed a custom ROM, flash back to stock (skip `lk.img` if using kaeru to preserve bootloader unlock).
3. **Root with Magisk** — patch `init_boot.img` with Magisk and flash via fastboot. On Android 13+ devices, patch `init_boot.img` (not `boot.img` — boot contains only the kernel, init_boot has the ramdisk). On older devices, patch `boot.img`. **Important:** Flash to the active slot (e.g., `fastboot flash init_boot_a` if booting from slot A).
4. **Enable Zygisk** — Magisk → Settings → Enable Zygisk (built-in to Magisk 28.1+)
5. **Install PIF module** — Install [Play Integrity Fix](https://github.com/KOWX712/PlayIntegrityFix) (PIF inject-s). Configure `/data/adb/pif.prop` with the device's own fingerprint — the same build you're running. No keybox, no Tricky Store, no Shamiko needed.
6. **Install Frida server** — download `frida-server-17.22.2-android-arm64` (or `-arm` for 32-bit) from [Frida releases](https://github.com/frida/frida/releases). Push to `/data/local/tmp/frida-server`, chmod +x. The add-on starts it automatically via ADB.
7. **Install myVW** — sideload APK, log in, grant all permissions
8. **Enable USB debugging** — Developer Options → USB Debugging
9. **Keep screen on** — `adb shell settings put global stay_on_while_plugged_in 3`
10. **Verify PI** — VW login success is the best test. If needed, verify with SPIC (`com.henrikherzig.playintegritychecker`) — must show `MEETS_DEVICE_INTEGRITY`. BASIC alone is not sufficient — VW requires DEVICE. With stock firmware and PIF using the device's own fingerprint, DEVICE integrity is achieved using the phone's genuine TEE attestation keys — no external keybox needed. If PI drops to BASIC, remove and re-add the Google account on the phone (stale credentials cause Finsky to fall back to basic-only mode).

> **Why stock firmware?** The phone's TEE (Trustzone) computes a `vbmeta_digest` hash and includes it in the RKP certificate signing request. Google's RKP server checks this hash against known-good certified builds. A custom ROM's partitions produce a different hash, so Google marks the keys `NOT_APPROVED` → BASIC PI only. Stock firmware's hash matches → `APPROVED` keys → DEVICE PI. This is the phone's own genuine attestation — nothing external that can be revoked.

## Reference Setup (known-good)

| Component | Version / Detail |
|-----------|-----------------|
| Phone | Motorola Moto G15 Power (`lamu`, XT2521-5, MediaTek Helio G37, arm64) |
| OS | Stock Motorola Android 15 (build VVTA35.51-153) |
| Root | Magisk v31.0 |
| Zygisk | Magisk's built-in Zygisk (enabled in settings) |
| PIF module | Play Integrity Fix v4.10 (inject-s) — device's own fingerprint, no keybox |
| Frida server | 17.22.2-android-arm64 |
| Frida agent | v3.1 — native SSL hooks via `Interceptor.attach` (GC-safe) |
| myVW package | `com.vw.carnet.releaseca` (Canada) |
| PI verdict | **MEETS_DEVICE_INTEGRITY** (sufficient for VW) |
| Bootloader | Unlocked via [kaeru](https://github.com/R0rt1z2/kaeru) v2.0.0 (spoofs locked state) |
| HA host | Home Assistant OS on HP mini PC (x86, USB connection to phone) |
| MQTT broker | Mosquitto (HA add-on) |

### Previous Setup

The relay was originally developed on a Moto G Pure (XT2163-4, `ellis`, armeabi-v7a, Android 12) with Frida 16.5.9. That device was bricked during bootloader experiments. The current Moto G15 Power uses a MediaTek SoC — bootloader unlock was achieved using [kaeru](https://github.com/R0rt1z2/kaeru) v2.0.0 (an ARMv7 payload for MediaTek LK bootloaders). The phone was initially set up with LineageOS 23.2 (Android 16), but custom ROM partitions caused vbmeta hash mismatches that limited PI to BASIC. Switching to stock Motorola firmware (VVTA35.51-153) while keeping kaeru for bootloader unlock resolved this — the phone's genuine TEE attestation keys now pass DEVICE-level PI natively.

## Tested Vehicles

| Vehicle | Platform | TSP | Features tested |
|---------|----------|-----|----------------|
| 2025 VW ID. Buzz 1st Edition | MEB/EV | WCT | lock, unlock, climate, charging, status |
| 2024 VW Atlas | MQB/ICE | ATC | lock, unlock, climate, remote start, status |

## Play Integrity Result

**MEETS_DEVICE_INTEGRITY** achieved on a rooted Moto G15 Power running stock Motorola Android 15, using the phone's own genuine TEE attestation keys. No keybox needed.

### Why DEVICE (not STRONG)?

DEVICE-level integrity is **sufficient for VW authentication** — VW's servers accept both DEVICE and STRONG. The difference is academic for this use case.

### Key factors

1. **Stock firmware** — the single most important factor. The phone's TEE computes a `vbmeta_digest` from the actual vbmeta partition and includes it in the RKP certificate signing request. Google's RKP server checks this hash against certified builds. Stock firmware produces a matching hash → Google issues `APPROVED` attestation keys → DEVICE PI. Custom ROMs (LineageOS, etc.) produce a non-certified hash → `NOT_APPROVED` keys → BASIC PI only.
2. **Device's own fingerprint via PIF** — PIF is configured with the same build fingerprint the phone is running (e.g., `motorola/lamu_g/lamu:15/VVTA35.51-153/...`). No autopif rotation, no borrowed Pixel fingerprint — the real device fingerprint.
3. **No keybox, no Tricky Store, no Shamiko** — the phone uses its own genuine Trustonic TEE attestation keys. Nothing external that can be revoked. Shamiko is not needed on stock firmware.
4. **Fresh Google account credentials** — stale Google credentials cause Finsky to throw `IntegrityException` and fall back to basic-only mode. If PI drops to BASIC, remove the Google account and re-add it.
5. **kaeru bootloader unlock** — required for Moto G15 Power (MediaTek SoC). kaeru's `bldr_spoof` makes the bootloader report as locked to the TEE. See [kaeru on GitHub](https://github.com/R0rt1z2/kaeru).

### The vbmeta problem with custom ROMs

This was the root cause of months of debugging. On Android, the TEE internally computes a SHA-256 hash of the vbmeta partition (`vbmeta_digest`) and embeds it in the RKP (Remote Key Provisioning) certificate signing request. Google's RKP server compares this digest against known-good certified builds:

- **Stock firmware** → vbmeta hash matches Motorola's certified build → `APPROVED` RKP keys → DEVICE PI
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
- **Tokens go stale after a few hours** — PIF fingerprint may have been revoked or expired. The add-on monitors this, but if `vw/pif_health` stays `critical`, check the PIF module configuration.
- **Remote start fails with "device pairing required"** — first-time remote start requires pairing the phone with VW's server. Use `vw/cmd/ui_remote_start` to trigger the pairing flow through the app UI.
- **"Media Storage keeps stopping" dialog** — common on Moto G Pure. The relay auto-dismisses this, but if it persists, clear Media Storage data in Android settings.
- **Screen stays locked after reboot** — the add-on unlocks the screen automatically (wake → dismiss-keyguard → swipe → home). If this fails, ensure the phone has no PIN/pattern lock set.
- **SIGSEGV crash ~20s after Frida attach (Android 16)** — this is the ART GC crash caused by Java-level `.implementation` hooks. The v3.1 agent avoids this entirely with native SSL hooks. If you see this, ensure you're running v1.28.3+ of the add-on.
- **`Module.findExportByName is not a function`** — frida-compile's bundler shadows Frida's `Module` global. Fixed in v1.28.3 by using `Process.enumerateModules()` instead.
- **`Java is not defined` (Frida 17+)** — Frida 17 decoupled the Java bridge. The add-on uses `frida-compile` to bundle it automatically. If you see this error, the compiled agent isn't being loaded — check the build log.
