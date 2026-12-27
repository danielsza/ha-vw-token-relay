# Remote Start (RST) — Dev Notes

> **Status, December 2026.** The UI-driven remote start (approach 2 below) is
> the only supported way: `vw/cmd/ui_remote_start` and
> `vw/cmd/ui_remote_start_stop`, described in the [README](README.md#remote-start-icehybrid-vehicles).
> **Do not send `vw/cmd/remote_start` or `vw/cmd/remote_start_stop` to a car:**
> on the 2024 Atlas the POST to `/rst/v1` caused the car to lock up.
>
> Most of this file was written in August 2026 (v1.10.42) on the first relay
> phone, a Moto G Pure (720x1600, Android 12). That phone is gone; the relay
> now runs on a Moto G15 Power (1080x2400, Android 15). What has changed since:
>
> - The API flow moves the app to the car first, so that the app creates the
>   captcha. Once the URLs carried the full vehicle UUID (v1.40.0), a dry run
>   got through steps 1 to 4, and since v1.41.0 the POST carries only the
>   `roToken`. The XTEA payload and the ECDSA signature described below are no
>   longer sent: with them VW answered `PAIRING_ERROR_ON_REMOTE_START`.
> - The UI flow was reworked several times (v1.19.x, v1.42.0 to v1.55.0). It
>   finds its buttons in the screen's UI dump by resource id or text. The
>   screen positions listed below are from the 720x1600 phone; a few of them
>   are still in the code as a last fallback and have not been adapted to the
>   current screen.

## Overview

Remote start on the 2024 Atlas (ICE/MQB/ATC platform) requires an encrypted SPIN
payload sent via the ATC (Automotive Telematics Cloud) API. Unlike the ID. Buzz
(MEB/EV platform) which uses simpler climate control, the Atlas RST flow involves:

- XTEA encryption of SPIN + timestamps + captcha
- Device pairing (one-time, per-device)
- Server-side captcha creation (triggered by navigating the VW app to the vehicle)
- ECDSA signing of the encrypted payload

## Two Approaches

### 1. API-Only (not to be used)

**Flow:**
1. GET challenge → SHA-512(challenge + SPIN) → spinHash
2. POST /ss/.../session with {idToken, spinHash, tsp:"ATC"} → carnetVehicleToken
3. GET fresh challenge for /check
4. POST /ss/.../climateControl/check with {spinHash} → roToken
5. POST /rst/v1/vehicle/{vid} with XTEA-encrypted payload

**Problem:** Step 4 returns 403 because the captcha (SpinService) is a server-side
resource that must be created by the VW app navigating to the vehicle. The API-only
approach cannot create the captcha — the app's React Native bridge calls
`SpinService.createCaptcha()` which is a native Android method that sets up the
server-side state. Without it, `/check` always returns 403.

**Status (August 2026):** Dead end for now. Steps 1-3 work perfectly; step 4 is blocked.

**Later:** the relay moves the app to the car before step 1, so that the app
creates the captcha. With that and the full vehicle UUID in the URLs a dry run
completed steps 1 to 4 (v1.40.0), and the POST in step 5 was reduced to
`{"roToken": …}` (v1.41.0), which is what the CarConnectivity connector sends.
On the 2024 Atlas that POST caused the car to lock up, so the API path is not
to be used. `vw/cmd/remote_start_dry` runs the steps up to `/check` without the POST.

### 2. UI-Driven (current approach)

**Flow:** Drive the VW app's own "Remote start" button via uiautomator, letting the
app handle captcha creation internally.

**MQTT commands:**
- `vw/cmd/ui_remote_start` — payload = vehicle_id
- `vw/cmd/ui_remote_start_stop` — payload = vehicle_id

**Implementation (v1.61.14):** `_ui_remote_start_flow()`, which runs under a
lock (a second request while one is running is answered with `blocked`) and
switches maintenance mode on, so that the keepalive and the vehicle rotation
leave the screen alone:
1. Wake the screen, keep it on, dismiss the keyguard and system dialogs
2. Force-stop the VW app and start it again (a running app keeps its old
   scroll position and car)
3. Check which car is shown and switch to the requested one if needed
4. Find the "Remote start" button in the UI dump and tap it → bottom sheet
5. Tap "Start" or "Stop" (`ui_remote_start_dry` stops before this)
6. Accept the device pairing dialog if it appears, enter the S-PIN if asked;
   a pairing form that asks for a phone number ends the run with `pairing_required`
7. Read the text the app shows and take a screencap for debugging

**Status:** in use (see the README). Reports on `vw/{vehicle_id}/remote_start`:
`command_received`, `ui_start_initiated` / `ui_stop_initiated`, then
`ui_start_completed` / `ui_stop_completed` with the text the app showed, or
`error`, `pairing_required`, `failed`, `blocked`.

## XTEA Cipher Details

*Not sent since v1.41.0 (see the status note at the top); kept as a record of the format.*

- 64-bit blocks, 128-bit key, 32 rounds
- Delta = 0x9E3779B9
- Key derivation from pairingKeySeed:
  1. pairingKeySeed (16 hex chars) → 64-bit integer
  2. Split to (hi, lo) = (upper 32 bits, lower 32 bits)
  3. temp_key = [hi, lo, ~hi & 0xFFFFFFFF, ~lo & 0xFFFFFFFF]
  4. XTEA-encrypt one block of zeros with temp_key
  5. final_key = [encrypted_hi, encrypted_lo, 0, 0]

## Encrypted Payload Construction

*Not sent since v1.41.0.*

24 bytes (3 XTEA blocks):
```
ts[0] || ts[1] || hashedPinBytes(4) || ts[2] || captchaIndex(1) || captchaValue(1) || CRC8(1) || 0x00(1)
```

- Timestamps: [now_ms-4000, now_ms-2000, now_ms] / 1000 as uint32 BE (seconds)
- hashedPinBytes: First 4 bytes of SHA-512 hash of SPIN
- captchaIndex/captchaValue: From `/check` response, parsed as hex to bytes
- CRC-8: Polynomial 0x2F (SAE J1850), result inverted, over first 22 bytes + 0x00 pad
- Encoding: Hex-encoded uppercase (NOT base64)

## ECDSA Signing

*Not sent since v1.41.0.*

- Signs: `pairingId.encode("utf-8") + encrypted_bytes`
- Key stored in Android Keystore, accessed via Frida `_sign_with_keystore()`.
  Since v1.59.4 the agent has no Java bridge and its `signWithKeystore` only
  returns an error, so this step can no longer be run from the relay
- rstSpinHash in payload = first 16 chars of SHA-512(SPIN) ONLY

## Device Pairing

Required before remote start can work. Per-device, one-time setup.

**Pairing data:** a pairing consists of a `pairingId`, a `pairingKeySeed` and a
`mobileAppId`, issued per phone and car. `vw/cmd/get_pairing` publishes them on
`vw/{vehicle_id}/pairing`, from the relay's cache (filled from the app's
traffic) or, without a cached entry, from VW. (The values of the first phone's
pairing that were listed here have been removed.)

**UI Flow:**
1. Tap "Remote start" → bottom sheet
2. Tap "Start" → Device pairing dialog appears
3. Tap "Accept" → Pairing form (phone number + nickname)
4. Enter phone number → tap checkmark (submit)
5. [Unknown — not yet completed]

**Status (August 2026, first phone):** the phone number was entered but the form
was never submitted. Since v1.42.0 the UI flow taps "Accept" on the pairing
dialog itself; when the app shows the form with the phone number, the relay
reports `pairing_required` and the form has to be completed by hand (web
remote). Clearing the VW app's data destroys an existing pairing.

## VW App UI Elements (720x1600 phone, August 2026)

### Garage Screen
- "Log out" button: [28,90][137,129] (clickable)
- "Garage" title: [308,90][412,130]
- "Add" button: [636,90][692,129] (clickable)
- "2025 ID. Buzz 1st Edition": [63,229][622,269]
- "2024 Atlas": [63,615][622,655]

### Atlas Dashboard
- remoteStartButton: [35,822][685,934]
- "Remote start" text: [126,863][636,894]
- lockButton (Doors): [35,955][350,1067]
- honkFlashButton: [371,955][685,1067]
- Google Map: [35,1095][685,1319]
- "Updated at" text: [35,257][263,288] (clickable)

### Remote Start Bottom Sheet
- touch_outside: [0,0][720,1600]
- actionTitleTextView "Remote start": [35,1253][685,1335]
- firstCommandTextView "Stop": [35,1377][349,1481]
- secondCommandTextView "Start": [371,1377][685,1481]

## Known Issues (Moto G Pure, August 2026)

### "Media Storage keeps stopping" Dialog
- System crash dialog that appears randomly on Moto G Pure
- Blocks ALL touch events on the VW app
- Must be dismissed by tapping "Close app" button
- `_dismiss_system_dialogs()` helper handles this automatically
- Also handled in `_switch_vehicle()` dismiss loop

### su -c Required for All Input Commands
- `adb shell input tap` hangs as shell user on Moto G Pure
- Must use `adb shell su -c "input tap x y"` instead
- Fixed in all MQTT handlers and internal methods (v1.10.40)

### screencap Timeout When Screen Off
- `su -c screencap -p` hangs when display is off
- Fixed by calling `_wake_screen()` before screencap (v1.10.42)

## API Endpoints

- Base URL: `https://b-h-s.spr.ca00.p.con-veh.net`
- Challenge: GET `/ss/v1/user/{uid}/vehicle/{vid}/pairing/{pid}/challenge`
- Session: POST `/ss/v1/user/{uid}/vehicle/{vid}/pairing/{pid}/session`
- Check: POST `/ss/v1/user/{uid}/vehicle/{vid}/pairing/{pid}/climateControl/check`
- RST start: POST `/rst/v1/vehicle/{vid}`
- RST stop: DELETE `/rst/v1/vehicle/{vid}`
- RST history: GET `/rst/v1/vehicle/{vid}/history`
- Pairing: GET `/pair/v1/vehicle/{vid}`
- Eligibility: GET `/pair/v1/vehicle/{vid}/eligibity`

## MQTT Commands (Topic Prefix: vw/cmd/)

| Command | Payload | Description |
|---------|---------|-------------|
| remote_start | vehicle_id | API-driven RST. **Do not use on a car** |
| remote_start_dry | vehicle_id | API steps up to `/check`, without the POST to `/rst` |
| remote_start_stop | vehicle_id | API-driven RST stop. **Do not use on a car** |
| ui_remote_start | vehicle_id | UI-driven RST via app buttons |
| ui_remote_start_dry | vehicle_id | Opens the Remote start sheet, does not start |
| ui_remote_start_stop | vehicle_id | UI-driven RST stop via app |
| get_pairing | vehicle_id | Fetch pairing data |
| screencap | (empty) | Take phone screenshot |
| ui_xml | (empty) | Dump UI hierarchy |
| ui_tap | element_text | Find and tap UI element |
| ui_find | search_text | Find UI elements |
| adb_tap | x,y | Tap coordinates |
| adb_shell | command | Run shell command |
| adb_swipe | x1,y1,x2,y2,ms | Swipe gesture |
| switch_vehicle | vehicle_id | Navigate to vehicle |
| wake_app | (empty) | Wake VW app |
| auto_login | (empty) | Full login flow |
| get_tokens | (empty) | Publish current tokens |
| clear_data | (empty) | Clear app data. **Destroys the vehicle pairings; do not use on a working setup** |

## Version History (RST-related)

- **v1.10.42** — Wake screen before screencap; prevent timeout
- **v1.10.41** — _dismiss_system_dialogs helper; _ui_remote_start_flow; MQTT ui_remote_start commands
- **v1.10.40** — Fix su -c in all MQTT tap handlers; exact text match preference
- **v1.10.x** — XTEA cipher, ATC session flow, encrypted payload construction

## Next Steps (as of August 2026)

Covered by later versions: the UI flow (lock against parallel runs v1.19.1,
"Accept" dialog v1.42.0, acknowledgement on MQTT v1.48.0, choosing the right
car v1.52.2 and v1.55.0), and Home Assistant scripts that send the two `ui_`
commands.

Still open, and not being worked on:

1. Capture API traffic during a successful UI-driven remote start
2. Determine if the captcha can be extracted from traffic for an API-only approach
