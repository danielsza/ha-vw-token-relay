# VW Token Relay — Home Assistant Add-on Repository

Captures Play Integrity tokens and OAuth credentials from the VW myVW app via Frida over USB, and relays them via MQTT for [CarConnectivity](https://github.com/tillsteinbach/CarConnectivity).

## Installation

1. In Home Assistant, go to **Settings → Add-ons → Add-on Store**
2. Click the three dots (⋮) → **Repositories**
3. Add: `https://github.com/danielsza/ha-vw-token-relay`
4. Find "VW Token Relay" in the store and install

## Documentation

See the [add-on README](vw-token-relay/README.md) for full documentation, setup guide, and troubleshooting.

Other documents in this repository:

- [Remote start dev notes](vw-token-relay/DEV_NOTES_REMOTE_START.md): how the remote start for ICE cars was worked out, and why only the UI-driven way is used
- [Play Integrity recovery log](docs/PLAY_INTEGRITY_RECOVERY.md): historical, about the first relay phone; not a procedure for the current setup

Related repositories:

- [danielsza/CarConnectivity-connector-volkswagen-na](https://github.com/danielsza/CarConnectivity-connector-volkswagen-na): the CarConnectivity connector that reads the relay's tokens from MQTT
- [danielsza/carconnectivity-addon](https://github.com/danielsza/carconnectivity-addon): CarConnectivity as a Home Assistant add-on with that connector and a token relay setting
