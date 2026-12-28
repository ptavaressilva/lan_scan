# LAN Scan

A small browser-based scanner for discovering devices on your local network. The Python application uses only the standard library; host discovery also uses the operating system's `ping` and neighbor-cache tools when available.

## Setup and run

```sh
python3 run.py
```

On first launch, `run.py` downloads the IEEE MA-L, MA-M, and MA-S registries if `data/oui.csv` is missing, then starts the app. This initial setup requires internet access; subsequent scans and vendor lookups use the local file and work offline. The database is generated locally and ignored by Git.

Open [http://127.0.0.1:8765](http://127.0.0.1:8765). The app suggests a `/24` based on the active network interface; you can enter another private IPv4 CIDR if needed. Scans are limited to private IPv4 networks with at most 256 addresses.

LAN Scan can be installed from supported browsers as a PWA. Its app shell is cached for offline viewing; starting scans still requires the local Python server to be running.

Refresh the local OUI database at any time with:

```sh
python3 download_oui.py
```

This contacts only the official IEEE registry endpoints and saves assignment prefixes and organization names locally (not registrant addresses). Restart the scanner after refreshing.
The downloader reports progress for each registry, including downloaded bytes, validated assignment counts, and the final database path.

Discovery combines ICMP ping, selected TCP ports, and the local IPv4/IPv6 neighbor tables. The table includes IPv4 and IPv6 addresses, MAC addresses, open ports, and best-effort names. DNS names are resolved with local multicast DNS; SMB/NetBIOS names use a local UDP node-status query. When OUI lookup is unavailable, local HTTP(S) headers/page titles, UPnP device descriptions, and advertised names provide service fingerprints and cautious vendor guesses. OUI matches take precedence; the UI labels each vendor's source and displays the raw fingerprint. UPnP description requests are restricted to the responding device's IP within the scanned CIDR. These probes stay on the scanned private network and do not use a cloud service or public DNS. Randomized/private MAC addresses may not have a resolvable OUI vendor. Devices that block ping and selected ports may still appear if present in the operating system's neighbor table. Neighbor entries can be stale, and names/vendors are not always published or available.

Use the **Local name** field in a discovered device row to assign a name to its MAC address. Names are saved in the local, Git-ignored `device_names.json` file and shown when that MAC is found in a later scan. Leave the field empty and save to remove a name.

The server binds to loopback, so the interface is available only on the computer running it. Press Ctrl+C in the terminal to stop the server.

## Test

```sh
python3 -m unittest
```
