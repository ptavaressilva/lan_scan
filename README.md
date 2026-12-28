<div align="center">
  <img src="icon.svg" alt="LAN Scan icon" width="96">
  <h1>LAN Scan</h1>
  <p>A simple way to see what's connected to your local network.</p>
</div>

LAN Scan finds devices on your home or work network and presents them in one easy-to-read list. You can spot familiar devices, see the services they offer, and give them names that make sense to you.

## Get started

1. Install [Astral uv](https://docs.astral.sh/uv/getting-started/installation/).
   uv will install the required Python version if needed.
2. Open a terminal and run:

   ```sh
   git clone https://github.com/ptavaressilva/lan_scan.git
   cd lan_scan
   uv sync
   uv run python run.py
   ```

3. Open [http://127.0.0.1:8765](http://127.0.0.1:8765) in your browser.

The first launch needs an internet connection to download a local list of device makers. After that, scans and lookups run on your computer without internet access.

## How to use

### 1. Start a scan

LAN Scan suggests the network range it found on your computer. Leave it as is, or enter another private network range if needed, then choose **Start scan**. Scans are limited to private networks with up to 256 addresses.

![LAN Scan ready to scan a private network](docs/screenshots/scan-setup.png)

### 2. Explore the results

Found devices appear in the list as the scan runs. Depending on what each device shares, you may see its network address, name, maker, and available services.

![Example LAN Scan results with sample devices](docs/screenshots/scan-results.png)

*These screen captures use example addresses and sample devices; they are not results from a real network.*

### 3. Give devices friendly names

Use the **Local name** field next to a device, then choose **Save**. LAN Scan remembers the name on this computer and shows it in future scans. Leave the field empty and save to clear it.

## A few things to know

- LAN Scan only scans private network ranges, and its page is available only on the computer running it.
- Scan results and name lookups stay on your local network; they are not sent to a cloud service.
- Some devices may not respond or share identifying details, so a missing device name or maker is normal.
- To stop LAN Scan, return to the terminal and press **Ctrl+C**.

<details>
  <summary>For contributors and maintainers</summary>

  Refresh the local device-maker list with `uv run python download_oui.py`. Run the test suite with `uv run python -m unittest`.
</details>
