# Quiver

Quiver is a single-file Python script for managing a TP-Link Archer C64 router from the terminal. It logs in the same way the router's web page does (including its encrypted session) and gives you an interactive menu.

Tested on the Archer C64 only; other TP-Link models with similar firmware may or may not work.

## Features

- **Status screen**: connection state, connection type, WAN IP, gateway and DNS servers
- **Reboot** the router
- **WLAN**: turn the 2.4 GHz / 5 GHz networks on or off, show or change the Wi-Fi password, and show a QR code for joining the network
- **Devices**: list connected devices (IP, MAC, connection type, manufacturer) and block them
- **Access control**: turn the blacklist on or off and unblock devices
- **LEDs**: turn the router's LEDs on or off
- **WPS**: turn WPS on or off, start push-button pairing, or pair with a PIN
- **UPnP**: turn UPnP on or off
- **Speed monitor**: live total download and upload speed
- **Log**: view the router's system log
- **Admin password**: change the router's admin password

## Requirements

- Python 3.6 or newer (standard library only)
- Linux, or Android with Termux and Termux:API app

## Usage

1. Put `quiver.config` next to `quiver.py` and fill in the router's IP address and admin password (see below).
2. Connect to the router's Wi-Fi.
3. Run:

   ```sh
   python3 quiver.py
   ```

## Configuration

Settings are read from `quiver.config` in the same folder as `quiver.py`.

```toml
[router]
ip = "192.168.0.1"
password = "your-admin-password"

[system]
default_input = false
no_encryption_cache = false

[connection]
connection_timeout = 10
connection_attempts = 3
```

| Section        | Key                   | Type    | Default       | Meaning |
|----------------|-----------------------|---------|---------------|---------|
| `[router]`     | `ip`                  | string  | `192.168.0.1` | Router address |
| `[router]`     | `password`            | string  | empty         | Router admin password |
| `[system]`     | `default_input`       | boolean | `false`       | Use plain line-by-line input instead of single-key input and the live status screen. Turn on if your terminal behaves oddly |
| `[system]`     | `no_encryption_cache` | boolean | `false`       | Don't cache results of encrypting and decrypting requests |
| `[connection]` | `connection_timeout`  | integer | `5`           | Seconds to wait for the router before giving up on a request |
| `[connection]` | `connection_attempts` | integer | `3`           | How many times to try a request before failing |

### Environment variables

If there is no `quiver.config` file, Quiver reads the same settings from
environment variables instead:

| Variable                      | Same as               |
|-------------------------------|-----------------------|
| `QUIVER_IP`                   | `ip`                  |
| `QUIVER_PASSWORD`             | `password`            |
| `QUIVER_DEFAULT_INPUT`        | `default_input`       |
| `QUIVER_NO_ENCRYPTION_CACHE`  | `no_encryption_cache` |
| `QUIVER_CONNECTION_TIMEOUT`   | `connection_timeout`  |
| `QUIVER_CONNECTION_ATTEMPTS`  | `connection_attempts` |

Booleans are `1` (on) or `0` (off). These
variables are ignored when `quiver.config` exists.

```sh
QUIVER_PASSWORD='your-admin-password' python3 quiver.py
```

## Optional lookup databases

Quiver runs without these two files. If they are present, it shows extra information. Put them in the same folder as `quiver.py`. If several files match a name pattern, Quiver uses the one with the newest modification time, so you can keep dated copies side by side.

### IP66 database (`ip66*.mmdb`)

Used to show who runs the router's DNS servers on the status screen, for example `Cloudflare, Inc., United States`.

- Source: [IP66](https://ip66.dev) by Cloud 66, a free MMDB database with ASN and country data, rebuilt daily
- Download: <https://downloads.ip66.dev/db/ip66.mmdb>
- File name: anything matching `ip66*.mmdb`, e.g. `ip66.mmdb` or
  `ip66_2027-01-01.mmdb`

### OUI database (`oui*.csv`)

Used to show the manufacturer of each device, based on the first half of its MAC address, in the Devices and Access control lists. Devices using a randomized (private) MAC address are marked `[randomized]` and aren't looked up.

- Source: the IEEE MA-L (OUI) public registry
- Download: <https://standards-oui.ieee.org/oui/oui.csv>
- File name: anything matching `oui*.csv`, e.g. `oui.csv`
- Format: the IEEE CSV as published. The first line is a header; the second column is the 6-hex-digit prefix and the third is the organization name
