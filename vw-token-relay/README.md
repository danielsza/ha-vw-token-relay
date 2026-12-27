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
  - Frida server on the phone in the same version as the Frida client inside the add-on: `frida-server-17.32.2-android-arm64` as of v1.61.16. The add-on compares the two at every start and, when they differ, downloads the matching arm64 server and pushes it to the phone itself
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
- Restarts the app on purpose at set times (Sundays at 03:00 unless set otherwise) and when its memory fills up, because the app keeps a little more memory with every reopen. See [Planned restart of the VW app](#planned-restart-of-the-vw-app)
- Auto-recovers from Frida crashes, silent detaches, ADB disconnects, and app restarts
- Reports its state on `vw/pipeline_health` (retained JSON: `status` is `healthy`, `degraded`, `critical`, `dead`, `maintenance` or `auto_paused`, plus `frida`, `tokens_valid`, `on_screen`, token age and failure counters) and the expiry of every token it holds on `vw/tokens`
- Pauses itself after 10 failed logins in a row instead of hammering VW's login. It first checks whether Play Store is still signed in (`vw/playstore_health`); if not, it tries to sign it in again and, when that does not help, clears the data of Google Play services and reboots the phone. Only after that does it stop, and it says so on `vw/auto_paused`, `vw/maintenance` and `vw/notify`. `vw/cmd/resume` or the web remote starts it again, and the pause also ends by itself once the app has logged in again

### Vehicle Commands (via MQTT)
- **Lock/Unlock:** `vw/cmd/lock` / `vw/cmd/unlock` — send vehicle UUID as payload
- **Climate start/stop:** `vw/cmd/climate_start` / `vw/cmd/climate_stop` — send vehicle UUID as payload. This is the EV pre-trip climatisation (`/ev/v1/vehicle/{vehicle_id}/pretripclimate/start|stop`). Every command ends with exactly one message on `vw/<first 8 chars of UUID>/climate` with `status`, `outcome` and `ok` (`true` when the car took the command, `false` when it did not): `COMPLETED`/`ACKNOWLEDGED` with VW's outcome, `TIMEOUT` if the car did not answer within ~2 minutes, `REJECTED` if VW stayed busy, `FAILED` if the command could not be sent, `SKIPPED` for a duplicate of a command the car took less than 5 minutes ago. `pending`, `waiting` and in-progress polls go to `vw/<first 8 chars>/climate/progress`. While VW is still processing another request for the car (`403 EV_THRESHOLD_EXCEEDED` — typically a temperature change sent just before the start) the relay offers the command again every 20 s for up to 5 minutes instead of failing, so a script can set the temperature and send the start right after. In a Home Assistant `wait_for_trigger`, an MQTT trigger on the result topic ends on that one final message; read `{{ wait.trigger.payload_json.ok }}`. A command that failed or timed out can be retried right away; a stop re-opens start and the reverse.
- **Remote start (ICE):** `vw/cmd/ui_remote_start` / `vw/cmd/ui_remote_start_stop` — drives the app's UI to start/stop the engine (see below)
- **Vehicle status:** `vw/cmd/vehicle_status` — queries vehicle data
- **Wake app:** `vw/cmd/wake_app` — brings the VW app to the front and back to a car's screen
- **Pause / resume:** `vw/cmd/pause` stops the keepalive (reopening and restarting the app, auto-login) and the vehicle rotation so the phone can be used by hand; Frida stays attached, so tokens the app renews by itself are still relayed. `vw/cmd/resume` continues. `vw/cmd/maintenance` with `on`/`off` does the same. The state is on `vw/maintenance`
- **Force recovery:** `vw/cmd/force_recovery` — restarts the VW app and reattaches Frida; the outcome goes to `vw/recovery_result`. Meant for a Home Assistant automation that watches `vw/pipeline_health`
- **Token state:** `vw/cmd/get_tokens` — publishes `vw/tokens` again
- **Restart the app:** `vw/cmd/app_restart` — `now` restarts the VW app the way the planned restart does (see [Planned restart of the VW app](#planned-restart-of-the-vw-app)); `status` reads the app's memory and publishes it on `vw/app_memory`
- **Vehicle rotation:** `vw/cmd/vehicle_swap` — `now` moves the app to the next car at once, `off`/`on` stops and resumes the rotation, a number (5–240) sets the minutes between swaps until the relay restarts (default 25), `status` publishes the state to `vw/vehicle_swap`. `vw/cmd/switch_vehicle` with a vehicle UUID puts that car on screen

The relay has more commands for debugging the phone (screenshots, taps, shell commands with or without root, file transfer, fastboot; see `_on_mqtt_message` in the source). Whoever may publish to `vw/cmd/#` on the broker can therefore run commands as root on the phone, so keep the broker's access limited. Two commands should not be used on a working setup:

- `vw/cmd/clear_data` wipes the VW app's data (`pm clear`). That also destroys the phone's pairing with each car, which remote start needs, and the app has to be logged in again. No recovery path of the relay uses it.
- `vw/cmd/remote_start` / `vw/cmd/remote_start_stop` are the API-based remote start described below. Use the `ui_` commands instead.

### Remote Start (ICE/hybrid vehicles)

Two approaches were tested:

| Approach | How it works | Status |
|----------|-------------|--------|
| **Native API** | Two-challenge SPIN flow → roToken → POST/DELETE to `/rst/v1`. | **Do not use.** `/climateControl/check` returns 403 without a server-side captcha that only the VW app's native `SpinService.createCaptcha()` can create, so the relay first moves the app to the car and then sends the requests itself. On the 2024 Atlas the POST caused the car to lock up. |
| **UI-driven** | Relay drives the VW app's own Remote Start button via uiautomator. Handles SPIN entry, device pairing, and result detection. | **Working** — this is the only viable approach. |

The UI-driven path is the only way to do remote start. The relay force-stops the VW app, starts it again and navigates its UI automatically: vehicle dashboard → "Remote start" → "Start/Stop" → enter SPIN → confirm. While it does, the keepalive and the vehicle rotation are paused (`vw/maintenance` is `on`), and a second request is turned away (`blocked`) until the first has finished.

Progress and the result are published on `vw/{vehicle_id}/remote_start`: `command_received`, `ui_start_initiated` / `ui_stop_initiated`, then `ui_start_completed` / `ui_stop_completed` with the text the app showed (the relay got through the app's flow and the app reported no error; it does not check the engine itself), or `error` with the app's message, `pairing_required` if the app asks to pair the phone first, `failed` if the phone cannot be reached. `vw/cmd/ui_remote_start_dry` opens the Remote start sheet and stops there, without starting the engine.

**Do not use the API commands (`vw/cmd/remote_start`, `vw/cmd/remote_start_stop`) on a car** (see the table above). They are still in the code for reference; `vw/cmd/remote_start_dry` runs the API steps up to `/check` and stops before the POST. More history in [DEV_NOTES_REMOTE_START.md](DEV_NOTES_REMOTE_START.md).

### Vehicle Data (published to MQTT)

The relay republishes what the VW app itself fetches. The app only asks about the car it is showing, about every 10 seconds, so a car's topics are fresh while it is on screen and keep their last value (retained) while another car has its turn: 25 minutes on, 25 minutes off with two cars and the default rotation. VW's cloud answers with the car's last report, so asking often does not make the data newer than that report. For values that have to be current for every car, use CarConnectivity, which asks for each car itself.

- `vw/{vehicle_id}/power` — range and fuel level from the general status. **Not usable for an EV:** for the ID. Buzz it read 243 km and 0 % on 27 December 2026 while the battery status said 246 km at 79 %, and the same 243 km a few days earlier when the app showed 221 km. The battery values are in the EV summary below
- `vw/{vehicle_id}/odometer` — mileage
- `vw/{vehicle_id}/location` — parked position with its timestamp
- `vw/{vehicle_id}/doors` — door and lock status
- `vw/{vehicle_id}/windows`, `vw/{vehicle_id}/lights`
- `vw/{vehicle_id}/rvs_raw` — the whole status response (not retained)
- `vw/{vehicle_id}/capabilities`, `vw/garage` — what the account may do with the car, and the list of cars
- `vw/api_response` — every other API response the app receives, as `{"url", "method", "body"}` (not retained, body cut at 4000 characters). With an EV on screen this includes `/ev/v1/user/{user_id}/vehicle/{vehicle_id}/summary` every 10 seconds: battery, plug, charging and climate status in one response. The relay passes it on unparsed
- `vw/{vehicle_id}/climate`, `vw/{vehicle_id}/charging` — filled from the separate EV endpoints (`/ev/v1/vehicle/{vehicle_id}/…`). With app version 2026.10.23 the car's screen asks for the combined summary instead, so its regular polling no longer refreshes these two: in December 2026 `climate` held nothing and `charging` only the acknowledgement of a charging command, which is taken from the same URLs. Neither is the result of a climate command; that goes to `vw/<first 8 chars of UUID>/climate`

For an ICE car the app sometimes polls only the location (`/rvs/v1/location/vehicle/{vehicle_id}`, on `vw/api_response`), and the status topics above are then not refreshed. This was seen after the app had been moved to the car by a swap; reopening the app brought the status requests back.

### Play Integrity Auto-Fix
- At start: on an APatch phone the add-on installs nothing and warns in its log if a PIF module is still enabled. On a phone without APatch that has neither a PIF module nor Tricky Store it downloads PlayIntegrityFork v17, installs it through Magisk and reboots the phone
- Monitors token freshness as part of the keepalive loop. The scheduled PIF fingerprint updater is off; `vw/cmd/update_pif` runs it by hand
- If no new token has arrived for more than 45 minutes, escalates through three levels, at most one step every 30 minutes. A logged-out app that is still being logged back in is not counted as a Play Integrity failure (`login_recovering`):
  1. **Level 1:** Updates PIF fingerprint + reboots phone with boot-loop protection. Only on Magisk/KernelSU phones with an enabled PIF module — skipped on APatch, where there is no fingerprint to update (send `force` to `vw/cmd/update_pif` to run it anyway)
  2. **Level 2:** Removes and re-adds the Google account on the phone (fixes stale Finsky credentials that cause PI to drop to BASIC). Requires `google_email` and `google_password` in config.
  3. **Level 3+:** Notifies user, keeps retrying PIF updates
- Unlocks screen after reboot (wake + dismiss-keyguard + swipe + home)
- Publishes health status to `vw/pif_health` (healthy/login_recovering/degraded/cooldown/critical)
- Google account refresh status published to `vw/google_refresh`

### Error Notifications
- Publishes errors to `vw/error`, `vw/pif_health`, `vw/pif_update`, `vw/auto_login`
- Designed to pair with HA automations for iOS/Android push notifications

## Frida Agent — Native SSL Hooks (v3.4)

The Frida agent captures tokens by hooking BoringSSL at the native (C) level rather than at Java. This is critical for Android 16 compatibility:

| Approach | How | Android 16 |
|----------|-----|------------|
| Java `.implementation` | Replaces ART method entry points | **Crashes** — GC walks corrupted `CodeInfo` metadata → SIGSEGV at ~20s |
| `Java.registerClass` | Registers new Java class via JNI | **Crashes** — null pointer in `art::JNI::CallObjectMethod` at ~4s |
| **Native `Interceptor.attach`** | Patches first instruction of C functions | **Works** — no ART structs modified, GC-safe |

The agent hooks four BoringSSL functions:

- **`SSL_set_alpn_protos`** and **`SSL_CTX_set_alpn_protos`** — Strip `h2` from ALPN negotiation, per connection and per context, forcing HTTP/1.1 so traffic is parseable as plain text
- **`SSL_write`** — Captures outgoing HTTP requests (method, path, Host, Authorization headers) and the app's own `x-app-*` / `x-user-*` headers, which the relay then uses for its own API calls instead of built-in defaults
- **`SSL_read`** — Captures incoming HTTP responses, handles chunked transfer encoding and gzip decompression via native zlib

Since v1.59.4 the agent uses no Java at all: `frida-java-bridge` itself crashed the app, so it was removed, and the RPC exports that needed it (`readSharedPrefs`, `signWithKeystore`, `listKeystoreAliases`, `evalReactNative`) only return an error. The relay no longer calls `readSharedPrefs` to look for tokens (v1.61.14); every token comes from the native hooks.

The agent is a single file with no imports and is copied into the image as it is (no `frida-compile` step). Native exports are looked up via `Process.enumerateModules()`.

## Quickstart

1. Root your Android phone and pass Play Integrity (see Phone Setup Guide below)
2. Connect the phone via USB to your Home Assistant host
3. Install this add-on from the [add-on repository](https://github.com/danielsza/ha-vw-token-relay)
4. Configure MQTT credentials and VW account details
5. Start the add-on — tokens should appear on `vw/token_relay` within 2 minutes
6. Point your CarConnectivity config at the MQTT token source (see [Connecting CarConnectivity](#connecting-carconnectivity))

## Configuration

Add-on settings (Settings → Add-ons → VW Token Relay → Configuration):

| Option | Description |
|--------|-------------|
| `mqtt_host` | MQTT broker hostname (default: `core-mosquitto`) |
| `mqtt_port` | MQTT broker port (default: `1883`) |
| `mqtt_user` | MQTT username |
| `mqtt_pass` | MQTT password |
| `mqtt_topic` | Not used: the relay always publishes under `vw/`, the tokens on `vw/token_relay` |
| `vw_package` | VW app package name (default: `com.vw.carnet.releaseca` for Canada) |
| `base_url` | VW API base URL |
| `vw_username` | VW account email (for auto-login after app crash) |
| `vw_password` | VW account password |
| `vw_spin` | Vehicle S-PIN (for remote start, lock/unlock) |
| `google_email` | Google account email on phone (for auto-refresh when PI drops) |
| `google_password` | Google account password (for auto-refresh when PI drops) |
| `log_level` | Log verbosity: info, debug, warning, error |
| `app_restart_days` | Days on which the VW app is restarted: `sun` (default), several like `mon,thu`, or `daily`. `off` for no planned restart |
| `app_restart_time` | Time of day for that restart, `HH:MM` in Home Assistant's time zone (default: `03:00`) |
| `app_restart_on_low_memory` | Also restart the app when its memory fills up: at that time of day once it is half full, at once when it is nearly full (default: on) |

### Planned restart of the VW app

The relay reopens the VW app every half hour to renew the global token, and the app does not let go of the screen it was showing: on 27 December 2026, 20 hours into one run of the app, it held one more Activity with about 100 views after each reopen (none after a vehicle swap) and had grown from 439 MB to about 550 MB. Up to v1.61.11 that never added up, because the keepalive restarted the app every half hour anyway. Now that the app runs for days, the relay restarts it on purpose:

- **At set times.** `app_restart_days` and `app_restart_time`, by default Sundays at 03:00. The restart takes about a minute; the tokens the relay holds stay valid through it, the relay takes the app back to the car it was showing, and the rotation carries on. (Should the app come up on the other car by itself, the rotation goes on from that one.) It is not a recovery: nothing is counted as a failure and `vw/pipeline_health` stays `healthy`.
- **When memory fills up** (`app_restart_on_low_memory`). Every 30 minutes the relay reads the app's memory from the phone. The app gains about 1.3 MB of Java heap with every reopen, some 60 MB a day (11 MB three minutes after a start, 61 MB after 21.7 hours), and Android lets it have 512 MB on the reference phone; at 100% it would crash. So:
  - once the heap in use has reached **50%** of that limit, the app is restarted at the planned time of day on whatever day it is. With the default plan and the rate above that is Sundays and about once more in the middle of the week, always at 03:00;
  - when memory is **tight**, the app is restarted at once: the heap at 75% of its limit, or the phone with 10% or less of its memory left while the app holds at least 15% of it.

  At most one restart for memory in 6 hours, and none for an app that was started less than an hour ago, so a phone that is short of memory for another reason does not get the app restarted over and over.

A restart waits while the relay is paused and while a remote start, a login, a recovery or a climate command is running. One that is due at the planned time of day and cannot be done within 2 hours is dropped until the next time, so it never moves into the day; it is also left out when the app was started less than an hour before, or restarted for another reason in the meantime.

- `vw/app_memory` (retained, every 30 minutes): the app's process (`pid`, `started_at`, `uptime_h`), its memory (`rss_mb`, `pss_mb`, `java_heap_mb`, `java_heap_limit_mb`, `java_heap_pct`, `activities`), the phone's (`phone_available_mb`, `phone_total_mb`), `filling` and `tight` (why a restart is called for at the planned time of day or at once, or `null`), the plan (`planned_restart`, `next_planned_restart`, `restart_when_tight`) and `last_restart`
- `vw/app_restart` (retained): the last restart on purpose, with `reason` (`schedule`, `memory` or `command`), `why`, `at`, `took_s`, `ok` and the app's memory before and after
- `vw/cmd/app_restart` with `now` restarts the app at the keepalive's next cycle, `status` publishes `vw/app_memory` at once

### Web remote

**Open Web UI** on the add-on page shows the phone's screen and lets you tap, long-press, swipe, press keys and type on it. It also has a button to pause and resume the relay, one to reboot the phone, and a field for the Google 2-step code that the Google account refresh may ask for. Screens that Android marks as secure, such as the Play Store's password prompt, show up black there and in screenshots.

### Connecting CarConnectivity

The relay only publishes tokens; CarConnectivity needs a Volkswagen North America connector that reads them from MQTT instead of logging in at VW:

- **[danielsza/CarConnectivity-connector-volkswagen-na](https://github.com/danielsza/CarConnectivity-connector-volkswagen-na)**, the connector of the reference setup. Set `"token_source": "mqtt"` and the broker (`mqtt_host`, `mqtt_port`, `mqtt_user`, `mqtt_pass`, `mqtt_token_topic`) in the connector's config; its README has an example. In Home Assistant the [CarConnectivity add-on fork](https://github.com/danielsza/carconnectivity-addon) installs this connector and has a **Token relay** section for these settings.
- The upstream connector, [zackcornelius/CarConnectivity-connector-volkswagen-na](https://github.com/zackcornelius/CarConnectivity-connector-volkswagen-na), has a relay mode of its own (`"play_integrity_mqtt"`, default topic `vw/token_relay`); see its README.

Either way the connector uses the token on `vw/token_relay`. When that token has expired, the fork's connector publishes to `vw/cmd/wake_app` and waits for a new one.

### What the add-on does to the phone when it starts

Every time the relay process starts (add-on start, and again after a crash), the start script `rootfs/opt/entrypoint.sh`:

- stores the add-on's ADB key on the phone, so that the phone keeps accepting it after a reboot
- replaces `frida-server` when its version differs from the add-on's Frida client, then starts it
- handles the PIF module as described under [Play Integrity Auto-Fix](#play-integrity-auto-fix)
- force-stops and starts the VW app, keeps the screen on while plugged in, and switches off Google Autofill and Credential Manager (their pop-ups get in the way of the VW login)

A phone that is in fastboot mode at that moment is only named in the log; the add-on flashes and changes nothing by itself. (Up to v1.61.14 the start script flashed a boot image onto such a phone.) `vw/cmd/fastboot_cmd` runs a fastboot command by hand.

## Phone Setup Guide

1. **Unlock bootloader** — `fastboot oem unlock` (Qualcomm/standard). For MediaTek devices (e.g., Moto G15 Power), use [kaeru](https://github.com/R0rt1z2/kaeru) instead — see the [XDA kaeru thread](https://xdaforums.com/t/kaeru-arbitrary-code-execution-on-mediatek-bootloaders.4729227/).
2. **Keep stock firmware** — Do **not** flash a custom ROM. Stock manufacturer firmware is required for STRONG Play Integrity. Custom ROMs (LineageOS, etc.) cause vbmeta hash mismatches — the TEE's RKP CSR contains a non-certified `vbmeta_digest`, so Google marks the attestation keys as `NOT_APPROVED`, which limits PI to BASIC. Stock firmware's vbmeta hash matches the certified build, so Google issues `APPROVED` RKP keys natively. If you've already flashed a custom ROM, flash back to stock (skip `lk.img` if using kaeru to preserve bootloader unlock).
3. **Root with APatch** — Download [APatch](https://github.com/bmax121/APatch/releases) and install the APK on the phone. Use APatch to patch your stock `boot.img` (not `init_boot.img` — APatch patches the kernel, not the ramdisk). Flash the patched image to the active boot slot (e.g., `fastboot flash boot_a apatch_patched.img -S 32M`). Open the APatch app, install AndroidPatch when prompted, and grant root to `shell`. **Important:** Keep `init_boot` stock — do not install Magisk on it. **Coming from Magisk?** Disable or remove everything left in `/data/adb/modules` (Play Integrity Fix/Fork, Zygisk Next/NeoZygisk, Tricky Store) and delete `/data/adb/pif.prop` — APatch loads whatever is in that folder, just like Magisk did (see [Troubleshooting](#troubleshooting)).
4. **Why APatch over Magisk?** APatch hides root at the kernel level — it modifies the kernel in `boot.img` but leaves `init_boot` (ramdisk) completely stock. GMS attestation checks the ramdisk and sees no modifications, so it never detects root. This means no Zygisk module manager, no PIF fingerprint spoofing, and no external keybox — the phone's genuine identity passes STRONG PI on its own. Magisk modifies `init_boot` and relies on Zygisk + PIF to hide those changes from GMS. On some devices (confirmed: MediaTek Helio G37 / Android 15), **both** Magisk's built-in Zygisk and NeoZygisk's ptrace injection fail silently, leaving root completely exposed to GMS. Even when Magisk "works" initially, it only lasts until GMS refreshes its attestation cache (typically minutes to hours) — then PI drops to BASIC and VW login fails.
5. **Install Frida server** — download `frida-server-17.32.2-android-arm64` (or `-arm` for 32-bit) from [Frida releases](https://github.com/frida/frida/releases); the version has to match the Frida client pinned in the add-on's `Dockerfile`. Push to `/data/local/tmp/frida-server`, chmod +x. The add-on starts it automatically via ADB. When a later add-on version moves to a newer Frida, the add-on replaces the server on the phone with the matching arm64 build at its next start (a 32-bit phone gets the arm64 build too and needs the right one pushed by hand).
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
| Frida server | 17.32.2-android-arm64 (client in the add-on: `frida` 17.32.2) |
| Frida agent | v3.4 — native SSL hooks via `Interceptor.attach` (GC-safe), no Java bridge |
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
  token requests** and published with the tokens on `vw/token_relay`
  (`idp_client_id`, `idp_token_url`). The relay itself no longer refreshes
  tokens at VW's login server (switched off in v1.60.7): every token comes from the
  app's own renewals, which the relay triggers by reopening the app and by
  moving it to the next car.
- `x-user-country` / `x-user-locale` API headers are derived from the
  `base_url` region (`CA`/`en-CA` vs `US`/`en-US`); mismatched headers get
  market-gating 403s from the middleware. Override manually with the
  `VW_USER_COUNTRY`, `VW_USER_LOCALE`, and `VW_APP_VERSION` environment
  variables if needed.
- Auto-login (`vw_auto_login.py`) follows `vw_package` automatically.

> **Note:** for its own API calls the relay sends the app's request headers
> (`x-app-uuid`, `x-app-version`, `x-user-country`, `x-user-locale`, device
> model and OS, `User-Agent`), captured from the app's traffic and shown on
> `vw/app_headers`. The values built into the relay, and the three environment
> variables above, only apply until the app's own headers have been captured.

## Troubleshooting

- **"No tokens received"** — check that Frida server is running on the phone (`adb shell su -c "ps | grep frida"`), the VW app is logged in, and USB debugging is enabled.
- **"Google Play Store keeps stopping" / "Google Play services keeps stopping", VW app stuck on its login screen (APatch)** — check for a Play Integrity Fix module left over from an earlier Magisk install: `adb shell su -c "ls /data/adb/modules"`. APatch still loads it, and its hooks can crash exactly the two processes it targets — Play Store (`com.android.vending`) and the Play Integrity process (`com.google.android.gms.unstable`) — a few milliseconds after they start. The VW app gets its integrity token from Play Store, so every login then fails. Confirm with `adb shell dumpsys dropbox | grep -c system_app_native_crash` (should stay at 0 new entries) and `adb logcat -b crash -d`. Fix: `adb shell su -c "touch /data/adb/modules/playintegrityfix/disable"`, delete `/data/adb/pif.prop`, reboot. Clearing GMS data does not help and signs the phone's Google account out of Play Store. A black screen right after choosing "Use password" in Play Store is not a crash: that password prompt is a secure window, which screenshots and the web remote cannot show.
- **Tokens go stale after a few hours** — on the reference setup (stock firmware + APatch) there is no PIF module and nothing that can be revoked; look at `vw/pipeline_health`, `vw/auto_paused` and the add-on log instead (is the app logged in, is Play Store signed in, did a module from an earlier Magisk install come back). On a Magisk + PIF setup the fingerprint may have been revoked or expired: if `vw/pif_health` stays `critical`, check the PIF module configuration.
- **Remote start fails with "device pairing required"** — first-time remote start requires pairing the phone with VW's server. Use `vw/cmd/ui_remote_start` to trigger the pairing flow through the app UI.
- **"Media Storage keeps stopping" dialog** — common on Moto G Pure. The relay auto-dismisses this, but if it persists, clear Media Storage data in Android settings.
- **Screen stays locked after reboot** — the add-on unlocks the screen automatically (wake → dismiss-keyguard → swipe → home). If this fails, ensure the phone has no PIN/pattern lock set.
- **SIGSEGV crash ~20s after Frida attach (Android 16)** — this is the ART GC crash caused by Java-level `.implementation` hooks. The agent avoids this entirely with native SSL hooks. If you see this, ensure you're running v1.28.3+ of the add-on.
- **`Module.findExportByName is not a function`** — fixed in v1.28.3: the agent looks up native exports via `Process.enumerateModules()`.
- **`Java is not defined` (Frida 17+)** — the agent has not used Java since v1.59.4. If you see this error, the add-on did not find its agent file (`/opt/compiled_agent.js`) and fell back to the old script built into `vw_token_relay.py`, which needs the Java bridge; the log then says "Compiled agent not found". Rebuild the add-on.
