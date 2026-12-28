#!/usr/bin/env python3
"""A small, local-only LAN scanner with a browser interface."""

from __future__ import annotations

import asyncio
import csv
import html
import http.client
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse, urlsplit


ROOT = Path(__file__).resolve().parent
DEVICE_NAMES_FILE = ROOT / "device_names.json"
DEFAULT_PORTS = (22, 53, 80, 139, 443, 445, 554, 631, 8080, 8443, 9100)
MAX_DEVICE_NAME_LENGTH = 80
SERVICE_NAMES = {
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    554: "RTSP",
    631: "IPP",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
    9100: "JetDirect",
}
MAX_HOSTS = 256
MAX_PORTS = 32
MAX_CONCURRENT_PROBES = 256
MAX_CONCURRENT_PINGS = 64
PROBE_TIMEOUT = 0.45
PING_TIMEOUT = 1.5
DETAIL_TIMEOUT = 0.4
HTTP_FINGERPRINT_TIMEOUT = 1.0
SSDP_SCAN_TIMEOUT = 1.5
MAX_DEVICE_DESCRIPTION_SIZE = 65536
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


@dataclass
class ScanJob:
    id: str
    total: int
    scanned: int = 0
    devices: dict[str, dict] = field(default_factory=dict)
    status: str = "running"
    phase: str = "discovering"
    error: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def snapshot(self) -> dict:
        with self.lock:
            devices = list(self.devices.values())
            return {
                "id": self.id,
                "status": self.status,
                "phase": self.phase,
                "total": self.total,
                "scanned": self.scanned,
                "devices": sorted(
                    devices,
                    key=lambda device: (
                        device["ipv4"] is None,
                        int(ipaddress.ip_address(device["ipv4"]))
                        if device["ipv4"]
                        else int(ipaddress.ip_address(device["ipv6"][0].split("%")[0]))
                        if device["ipv6"]
                        else 0,
                    ),
                ),
                "error": self.error,
            }


jobs: dict[str, ScanJob] = {}
jobs_lock = threading.Lock()
active_job_id: str | None = None
device_names_lock = threading.Lock()


class DeviceNamesFileError(RuntimeError):
    pass


def detected_network() -> str | None:
    """Guess a /24 on the interface used for the default route."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        address = sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()

    ip = ipaddress.ip_address(address)
    if ip.is_private and not ip.is_loopback and not ip.is_link_local:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    return None


def validate_scan_request(data: object) -> tuple[ipaddress.IPv4Network, list[int]]:
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object.")

    try:
        network = ipaddress.ip_network(data.get("cidr", ""), strict=False)
    except (ValueError, TypeError):
        raise ValueError("Enter a valid IPv4 network in CIDR notation.") from None

    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 networks are supported.")
    if not any(network.subnet_of(private) for private in PRIVATE_NETWORKS):
        raise ValueError("Scans are limited to private IPv4 networks.")
    if network.num_addresses > MAX_HOSTS + 2:
        raise ValueError(f"Choose a network with no more than {MAX_HOSTS} addresses.")

    raw_ports = data.get("ports", list(DEFAULT_PORTS))
    if not isinstance(raw_ports, list) or not raw_ports or len(raw_ports) > MAX_PORTS:
        raise ValueError(f"Choose between 1 and {MAX_PORTS} ports.")
    if any(type(port) is not int or not 1 <= port <= 65535 for port in raw_ports):
        raise ValueError("Ports must be whole numbers between 1 and 65535.")
    ports = list(dict.fromkeys(raw_ports))
    return network, ports


async def probe_port(
    address: str, port: int, semaphore: asyncio.Semaphore
) -> bool:
    async with semaphore:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(address, port), timeout=PROBE_TIMEOUT
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (OSError, asyncio.TimeoutError):
            return False


async def ping_host(
    address: str, semaphore: asyncio.Semaphore
) -> bool:
    ping = shutil.which("ping")
    if ping is None:
        return False
    timeout = "1000" if platform.system() == "Darwin" else "1"
    async with semaphore:
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                ping,
                "-n",
                "-c",
                "1",
                "-W",
                timeout,
                address,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(process.wait(), timeout=PING_TIMEOUT)
            return process.returncode == 0
        except asyncio.TimeoutError:
            if process and process.returncode is None:
                process.kill()
                await process.wait()
            return False
        except OSError:
            return False


def normalize_mac(value: str) -> str | None:
    parts = re.split(r"[:-]", value)
    if len(parts) == 6 and all(1 <= len(part) <= 2 for part in parts):
        return ":".join(part.zfill(2).lower() for part in parts)
    compact = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(compact) != 12:
        return None
    return ":".join(compact[index : index + 2].lower() for index in range(0, 12, 2))


def load_device_names() -> dict[str, str]:
    try:
        data = json.loads(DEVICE_NAMES_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as exc:
        raise DeviceNamesFileError("The local device names file is invalid.") from exc

    if not isinstance(data, dict):
        raise DeviceNamesFileError(
            "The local device names file must contain an object."
        )

    names = {}
    for raw_mac, name in data.items():
        mac = normalize_mac(raw_mac) if isinstance(raw_mac, str) else None
        if (
            not mac
            or not isinstance(name, str)
            or not name.strip()
            or len(name.strip()) > MAX_DEVICE_NAME_LENGTH
            or mac in names
        ):
            raise DeviceNamesFileError(
                "The local device names file contains invalid data."
            )
        names[mac] = name.strip()
    return names


def save_device_name(mac: object, name: object) -> tuple[str, str | None]:
    normalized_mac = normalize_mac(mac) if isinstance(mac, str) else None
    if not normalized_mac:
        raise ValueError("Enter a valid MAC address.")
    if not isinstance(name, str):
        raise ValueError("Device name must be text.")
    name = name.strip()
    if len(name) > MAX_DEVICE_NAME_LENGTH:
        raise ValueError(
            f"Device names must be {MAX_DEVICE_NAME_LENGTH} characters or fewer."
        )

    with device_names_lock:
        names = load_device_names()
        if name:
            names[normalized_mac] = name
        else:
            names.pop(normalized_mac, None)

        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=DEVICE_NAMES_FILE.parent,
                prefix=f".{DEVICE_NAMES_FILE.name}.",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)
                json.dump(names, temporary_file, ensure_ascii=False, indent=2)
                temporary_file.write("\n")
            temporary_path.replace(DEVICE_NAMES_FILE)
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)
    return normalized_mac, name or None


def apply_device_names(job: ScanJob) -> None:
    with device_names_lock:
        names = load_device_names()
        with job.lock:
            for device in job.devices.values():
                device["user_name"] = names.get(device["mac"])


def parse_arp_output(
    output: str, network: ipaddress.IPv4Network
) -> dict[str, str]:
    neighbors = {}
    pattern = re.compile(
        r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+(?P<mac>[0-9a-fA-F:.-]+)"
    )
    for match in pattern.finditer(output):
        address = ipaddress.ip_address(match.group("ip"))
        mac = normalize_mac(match.group("mac"))
        is_broadcast = (
            network.num_addresses > 2 and address == network.broadcast_address
        )
        if (
            address in network
            and not is_broadcast
            and mac
            and mac != "ff:ff:ff:ff:ff:ff"
        ):
            neighbors[str(address)] = mac
    return neighbors


def parse_ip_neigh_output(
    output: str, network: ipaddress.IPv4Network
) -> dict[str, str]:
    neighbors = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[1] != "dev" or "lladdr" not in fields:
            continue
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            continue
        mac_index = fields.index("lladdr") + 1
        if address in network and mac_index < len(fields):
            mac = normalize_mac(fields[mac_index])
            if mac:
                neighbors[str(address)] = mac
    return neighbors


def parse_ndp_output(output: str) -> list[dict[str, str]]:
    neighbors = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        address_text = fields[0].split("%", 1)[0]
        try:
            address = ipaddress.IPv6Address(address_text)
        except ValueError:
            continue
        mac = normalize_mac(fields[1])
        interface = fields[2]
        if (
            not mac
            or address.is_multicast
            or interface.startswith(("lo", "awdl", "llw", "utun", "nan"))
        ):
            continue
        scoped_address = (
            f"{address}%{interface}" if address.is_link_local else str(address)
        )
        neighbors.append({"ipv6": scoped_address, "mac": mac})
    return neighbors


def _run_command(*args: str) -> str:
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=3, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""


def get_ipv4_neighbors(network: ipaddress.IPv4Network) -> dict[str, str]:
    if platform.system() == "Darwin":
        return parse_arp_output(_run_command("arp", "-an"), network)
    ip_command = shutil.which("ip")
    if ip_command:
        return parse_ip_neigh_output(
            _run_command(ip_command, "-4", "neigh", "show"), network
        )
    arp_command = shutil.which("arp")
    if arp_command:
        return parse_arp_output(_run_command(arp_command, "-an"), network)
    return {}


def get_ipv6_neighbors() -> list[dict[str, str]]:
    if platform.system() == "Darwin":
        return parse_ndp_output(_run_command("ndp", "-an"))
    ip_command = shutil.which("ip")
    if not ip_command:
        return []
    output = _run_command(ip_command, "-6", "neigh", "show")
    neighbors = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[1] != "dev" or "lladdr" not in fields:
            continue
        mac_index = fields.index("lladdr") + 1
        if mac_index >= len(fields):
            continue
        mac = normalize_mac(fields[mac_index])
        if not mac:
            continue
        interface = fields[2]
        address = fields[0].split("%", 1)[0]
        try:
            ipv6 = ipaddress.IPv6Address(address)
        except ValueError:
            continue
        if ipv6.is_multicast or interface.startswith(("lo", "utun", "tun")):
            continue
        scoped_address = (
            f"{ipv6}%{interface}" if ipv6.is_link_local else str(ipv6)
        )
        neighbors.append({"ipv6": scoped_address, "mac": mac})
    return neighbors


def add_device(
    job: ScanJob,
    *,
    ipv4: str | None = None,
    ipv6: str | None = None,
    mac: str | None = None,
    ports: list[dict] | None = None,
    source: str | None = None,
) -> None:
    with job.lock:
        device = job.devices.get(ipv4) if ipv4 else None
        if device is None and mac:
            device = next(
                (item for item in job.devices.values() if item["mac"] == mac), None
            )
        if device is None:
            key = ipv4 or (f"mac:{mac}" if mac else f"ipv6:{ipv6}")
            oui_vendor = vendor_for_mac(mac) if mac else None
            device = {
                "ipv4": ipv4,
                "ipv6": [],
                "mac": mac,
                "vendor": oui_vendor,
                "vendor_source": "MAC OUI" if oui_vendor else None,
                "fingerprints": [],
                "hostname": None,
                "dns_name": None,
                "smb_name": None,
                "user_name": None,
                "ports": [],
                "discovery": [],
            }
            job.devices[key] = device
        elif ipv4 and device["ipv4"] is None:
            device["ipv4"] = ipv4
            existing_key = next(
                key for key, item in job.devices.items() if item is device
            )
            job.devices[ipv4] = job.devices.pop(existing_key)
        if mac and not device["mac"]:
            device["mac"] = mac
            oui_vendor = vendor_for_mac(mac)
            if oui_vendor:
                device["vendor"] = oui_vendor
                device["vendor_source"] = "MAC OUI"
        if ipv6 and ipv6 not in device["ipv6"]:
            device["ipv6"].append(ipv6)
        for port in ports or []:
            if port not in device["ports"]:
                device["ports"].append(port)
        if source and source not in device["discovery"]:
            device["discovery"].append(source)


def parse_vendor_database(text: str, filename: str) -> dict[str, str]:
    vendors = {}
    if filename.endswith(".csv"):
        rows = list(csv.reader(text.splitlines()))
        if rows and "assignment" in [column.strip().lower() for column in rows[0]]:
            header = [column.strip().lower() for column in rows.pop(0)]
            prefix_index = header.index("assignment")
            vendor_index = next(
                (
                    index
                    for index, column in enumerate(header)
                    if column in ("organization name", "organization")
                ),
                None,
            )
            if vendor_index is None:
                return vendors
        else:
            prefix_index, vendor_index = 0, 1
        for row in rows:
            if len(row) <= max(prefix_index, vendor_index):
                continue
            prefix = re.sub(r"[^0-9a-fA-F]", "", row[prefix_index]).upper()
            if len(prefix) in (6, 7, 9, 10, 12):
                vendors[prefix] = row[vendor_index].strip()
        return vendors

    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(None, 1)
        if len(fields) != 2:
            continue
        if "(base 16)" in fields[1]:
            continue
        prefix = re.sub(r"[^0-9a-fA-F]", "", fields[0].split("/", 1)[0]).upper()
        if len(prefix) in (6, 7, 9, 10, 12):
            vendors[prefix] = fields[1].replace("(hex)", "").strip()
    return vendors


@lru_cache(maxsize=1)
def load_vendor_database() -> dict[str, str]:
    paths = tuple(
        path
        for path in (
            os.environ.get("LAN_SCAN_OUI_DB"),
            str(ROOT / "data" / "oui.csv"),
            "/usr/share/wireshark/manuf",
            "/opt/homebrew/share/wireshark/manuf",
            "/usr/local/share/wireshark/manuf",
            "/Applications/Wireshark.app/Contents/Resources/share/wireshark/manuf",
            "/usr/share/nmap/nmap-mac-prefixes",
            "/usr/share/misc/oui.txt",
            "/var/lib/ieee-data/oui.txt",
        )
        if path
    )
    for path in paths:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        vendors = parse_vendor_database(text, path)
        if vendors:
            return vendors
    return {}


def vendor_for_mac(mac: str) -> str | None:
    vendors = load_vendor_database()
    compact = re.sub(r"[^0-9a-fA-F]", "", mac).upper()
    if len(compact) != 12 or int(compact[:2], 16) & 0x03:
        return None
    for length in (12, 10, 9, 7, 6):
        vendor = vendors.get(compact[:length])
        if vendor:
            return vendor
    return None


FINGERPRINT_VENDOR_PATTERNS = {
    "Apple": r"\bapple\b",
    "Amazon": r"\bamazon\b|\becho[- ]?(?:dot|show|studio)\b",
    "ASUS": r"\basus\b|\basustek\b",
    "Belkin": r"\bbelkin\b",
    "Brother": r"\bbrother\b",
    "Canon": r"\bcanon\b",
    "Cisco": r"\bcisco\b",
    "D-Link": r"\bd[- ]?link\b",
    "Epson": r"\bepson\b",
    "Google": r"\bgoogle\b|\bchromecast\b",
    "Huawei": r"\bhuawei\b",
    "LG": r"\blg electronics\b",
    "Netgear": r"\bnetgear\b",
    "Philips": r"\bphilips\b",
    "QNAP": r"\bqnap\b",
    "Roku": r"\broku\b",
    "Sagemcom": r"\bsagemcom\b",
    "Samsung": r"\bsamsung\b",
    "Sennheiser": r"\bsennheiser\b",
    "Sonos": r"\bsonos\b",
    "Sony": r"\bsony\b|\bbravia\b",
    "Synology": r"\bsynology\b",
    "TP-Link": r"\btp[- ]?link\b",
    "Ubiquiti": r"\bubiquiti\b|\bunifi\b",
    "Xiaomi": r"\bxiaomi\b|\bredmi\b",
    "Zyxel": r"\bzyxel\b",
}


def set_vendor_fallback(device: dict) -> None:
    if device["vendor"]:
        return
    text = " ".join(
        [
            device.get("dns_name") or "",
            device.get("smb_name") or "",
            *(
                fingerprint.get("details", "")
                for fingerprint in device["fingerprints"]
            ),
        ]
    )
    for vendor, pattern in FINGERPRINT_VENDOR_PATTERNS.items():
        if re.search(pattern, text, re.IGNORECASE):
            device["vendor"] = vendor
            device["vendor_source"] = "Service fingerprint"
            return


def record_fingerprint(device: dict, fingerprint: dict[str, str]) -> None:
    if fingerprint not in device["fingerprints"]:
        device["fingerprints"].append(fingerprint)
    manufacturer = fingerprint.get("manufacturer")
    if manufacturer and device["vendor_source"] != "MAC OUI":
        device["vendor"] = manufacturer
        device["vendor_source"] = "UPnP manufacturer"
    set_vendor_fallback(device)


def encode_dns_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    return (
        b"".join(
            bytes((len(label),)) + label.encode("ascii") for label in labels
        )
        + b"\0"
    )


def read_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels = []
    next_offset = offset
    jumped = False
    visited = set()
    while offset < len(packet):
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer.")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer in visited:
                raise ValueError("DNS compression pointer loop.")
            visited.add(pointer)
            if not jumped:
                next_offset = offset + 2
                jumped = True
            offset = pointer
            continue
        offset += 1
        if length == 0:
            if not jumped:
                next_offset = offset
            break
        if length > 63 or offset + length > len(packet):
            raise ValueError("Invalid DNS label.")
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
        if len(labels) > 127:
            raise ValueError("DNS name is too long.")
    return ".".join(labels), next_offset


def parse_mdns_ptr_response(packet: bytes) -> str | None:
    if len(packet) < 12:
        return None
    _, flags, questions, answers, _, _ = struct.unpack_from("!HHHHHH", packet)
    if flags & 0x8000 == 0:
        return None
    offset = 12
    try:
        for _ in range(questions):
            _, offset = read_dns_name(packet, offset)
            offset += 4
        for _ in range(answers):
            _, offset = read_dns_name(packet, offset)
            if offset + 10 > len(packet):
                return None
            record_type, _, _, rdlength = struct.unpack_from(
                "!HHIH", packet, offset
            )
            offset += 10
            if offset + rdlength > len(packet):
                return None
            if record_type == 12:
                target, _ = read_dns_name(packet, offset)
                if target:
                    return target.rstrip(".")
            offset += rdlength
    except (ValueError, IndexError):
        return None
    return None


def mdns_reverse_lookup(address: str) -> str | None:
    octets = address.split(".")
    if len(octets) != 4:
        return None
    question = ".".join(reversed(octets)) + ".in-addr.arpa"
    transaction_id = os.urandom(2)
    packet = (
        transaction_id
        + b"\0\0\0\1\0\0\0\0\0\0"
        + encode_dns_name(question)
        + b"\0\x0c\x80\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            sock.settimeout(DETAIL_TIMEOUT)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.sendto(packet, ("224.0.0.251", 5353))
            response, _ = sock.recvfrom(9000)
        if response[:2] != transaction_id:
            return None
        return parse_mdns_ptr_response(response)
    except (OSError, ValueError):
        return None


def netbios_status_query() -> tuple[bytes, bytes]:
    transaction_id = os.urandom(2)
    wildcard_name = b"*" + (b"\0" * 15)
    encoded_name = bytes(
        character
        for value in wildcard_name
        for character in (ord("A") + (value >> 4), ord("A") + (value & 0x0F))
    )
    packet = (
        transaction_id
        + b"\0\0\0\1\0\0\0\0\0\0"
        + b"\x20"
        + encoded_name
        + b"\0"
        + b"\0\x21\0\x01"
    )
    return transaction_id, packet


def parse_netbios_status(packet: bytes, transaction_id: bytes) -> str | None:
    if len(packet) < 12 or packet[:2] != transaction_id:
        return None
    try:
        _, flags, questions, answers, _, _ = struct.unpack_from(
            "!HHHHHH", packet
        )
        if flags & 0x8000 == 0:
            return None
        offset = 12
        for _ in range(questions):
            _, offset = read_dns_name(packet, offset)
            offset += 4
        for _ in range(answers):
            _, offset = read_dns_name(packet, offset)
            if offset + 10 > len(packet):
                return None
            record_type, _, _, rdlength = struct.unpack_from(
                "!HHIH", packet, offset
            )
            offset += 10
            if offset + rdlength > len(packet):
                return None
            if record_type == 0x21 and rdlength > 1:
                count = packet[offset]
                names_offset = offset + 1
                for index in range(count):
                    start = names_offset + index * 18
                    if start + 18 > offset + rdlength:
                        break
                    name = packet[start : start + 15].decode(
                        "ascii", errors="ignore"
                    ).strip()
                    suffix = packet[start + 15]
                    name_flags = int.from_bytes(packet[start + 16 : start + 18], "big")
                    if name and suffix == 0 and not name_flags & 0x8000:
                        return name
            offset += rdlength
    except (ValueError, IndexError, struct.error):
        return None
    return None


def netbios_name_lookup(address: str) -> str | None:
    transaction_id, packet = netbios_status_query()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(DETAIL_TIMEOUT)
            sock.sendto(packet, (address, 137))
            response, _ = sock.recvfrom(4096)
        return parse_netbios_status(response, transaction_id)
    except OSError:
        return None


def parse_ssdp_response(response: bytes) -> dict[str, str]:
    lines = response.decode("iso-8859-1", errors="replace").splitlines()
    if not lines or not lines[0].startswith("HTTP/1.") or " 200 " not in lines[0]:
        return {}
    headers = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()[:2048]
    return headers


def parse_http_fingerprint(response: bytes, port: int) -> dict[str, str] | None:
    text = response.decode("iso-8859-1", errors="replace")
    parts = re.split(r"\r?\n\r?\n", text, maxsplit=1)
    header_text = parts[0]
    body = parts[1] if len(parts) == 2 else ""
    lines = header_text.splitlines()
    if not lines:
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()

    title_match = re.search(r"<title[^>]*>(.*?)</title", body, re.I | re.S)
    title = (
        re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", html.unescape(title_match[1]))).strip()
        if title_match
        else ""
    )
    status_match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})\b", lines[0], re.I)
    if not status_match:
        return None
    generic_titles = {
        "400 bad request",
        "401 unauthorized",
        "403 forbidden",
        "404 not found",
        "bad request",
        "not found",
        "success",
    }
    if not headers.get("server") and (
        not title or title.casefold() in generic_titles
    ):
        return None
    service = "HTTPS" if port in (443, 8443) else "HTTP"
    details = [lines[0][:160]]
    if headers.get("server"):
        details.append(f"Server: {headers['server'][:160]}")
    if title:
        details.append(f"Title: {title[:160]}")
    return {"protocol": service, "details": " · ".join(details)}


def parse_upnp_description(document: bytes) -> dict[str, str]:
    if len(document) > MAX_DEVICE_DESCRIPTION_SIZE or re.search(
        br"<!\s*(?:DOCTYPE|ENTITY)", document, re.IGNORECASE
    ):
        return {}
    try:
        root = ET.fromstring(document)
    except ET.ParseError:
        return {}

    wanted = {"manufacturer", "modelname", "modelnumber", "friendlyname"}
    fields = {}
    for element in root.iter():
        name = element.tag.rsplit("}", 1)[-1].lower()
        if name in wanted and element.text and name not in fields:
            value = re.sub(r"[\x00-\x1f\x7f]+", " ", element.text).strip()
            if value:
                fields[name] = value[:240]
    return fields


def upnp_device_fingerprint(
    address: str,
    headers: dict[str, str],
    network: ipaddress.IPv4Network,
) -> dict[str, str] | None:
    details = []
    server = headers.get("server")
    if server:
        details.append(f"Server: {server[:200]}")

    manufacturer = ""
    model = ""
    friendly_name = ""
    location = headers.get("location")
    if location and len(location) <= 2048:
        try:
            parsed = urlsplit(location)
            target = ipaddress.ip_address(parsed.hostname or "")
            if (
                parsed.scheme.lower() == "http"
                and target in network
                and str(target) == address
                and parsed.username is None
                and parsed.password is None
            ):
                connection = http.client.HTTPConnection(
                    address, parsed.port or 80, timeout=HTTP_FINGERPRINT_TIMEOUT
                )
                try:
                    request_target = parsed.path or "/"
                    if parsed.query:
                        request_target += f"?{parsed.query}"
                    connection.request(
                        "GET",
                        request_target,
                        headers={"Host": address, "Connection": "close"},
                    )
                    response = connection.getresponse()
                    if response.status == 200:
                        document = response.read(MAX_DEVICE_DESCRIPTION_SIZE + 1)
                        fields = parse_upnp_description(document)
                        manufacturer = fields.get("manufacturer", "")
                        model = fields.get("modelname", "") or fields.get(
                            "modelnumber", ""
                        )
                        friendly_name = fields.get("friendlyname", "")
                finally:
                    connection.close()
        except (OSError, ValueError, http.client.HTTPException):
            pass

    if manufacturer:
        details.append(f"Manufacturer: {manufacturer}")
    if model:
        details.append(f"Model: {model}")
    if friendly_name:
        details.append(f"Device: {friendly_name}")
    if not details:
        return None
    return {
        "protocol": "UPnP",
        "details": " · ".join(details),
        "manufacturer": manufacturer,
    }


def discover_ssdp_devices(
    network: ipaddress.IPv4Network,
) -> dict[str, dict[str, str]]:
    request = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    devices = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            sock.bind(("", 0))
            sock.settimeout(0.2)
            sock.sendto(request, ("239.255.255.250", 1900))
            deadline = time.monotonic() + SSDP_SCAN_TIMEOUT
            while len(devices) < MAX_HOSTS and time.monotonic() < deadline:
                try:
                    response, peer = sock.recvfrom(8192)
                except socket.timeout:
                    continue
                try:
                    address = str(ipaddress.IPv4Address(peer[0]))
                except ipaddress.AddressValueError:
                    continue
                if ipaddress.ip_address(address) not in network:
                    continue
                headers = parse_ssdp_response(response)
                if headers:
                    current = devices.get(address)
                    if current is None or (
                        not current.get("location") and headers.get("location")
                    ):
                        devices[address] = headers
    except OSError:
        return {}
    return devices


async def probe_http_service(
    address: str, port: int, semaphore: asyncio.Semaphore
) -> dict[str, str] | None:
    context = None
    if port in (443, 8443):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    writer = None
    async with semaphore:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    address,
                    port,
                    ssl=context,
                    server_hostname=address if context else None,
                ),
                timeout=HTTP_FINGERPRINT_TIMEOUT,
            )
            writer.write(
                f"GET / HTTP/1.0\r\nHost: {address}\r\n"
                "User-Agent: LAN-Scan/1.0\r\nConnection: close\r\n\r\n".encode()
            )
            await asyncio.wait_for(writer.drain(), timeout=HTTP_FINGERPRINT_TIMEOUT)
            response = await asyncio.wait_for(
                reader.read(16384), timeout=HTTP_FINGERPRINT_TIMEOUT
            )
            return parse_http_fingerprint(response, port)
        except (OSError, ssl.SSLError, asyncio.TimeoutError):
            return None
        finally:
            if writer:
                writer.close()
                try:
                    await asyncio.wait_for(
                        writer.wait_closed(), timeout=HTTP_FINGERPRINT_TIMEOUT
                    )
                except (OSError, ssl.SSLError, asyncio.TimeoutError):
                    pass


async def enrich_device(device: dict, semaphore: asyncio.Semaphore) -> None:
    ipv4 = device["ipv4"]
    if not ipv4:
        return
    http_ports = [
        item["port"]
        for item in device["ports"]
        if item["port"] in (80, 443, 8080, 8443)
    ]

    async def local_lookup(
        function: Callable[[str], str | None], address: str
    ) -> str | None:
        async with semaphore:
            return await asyncio.to_thread(function, address)

    results = await asyncio.gather(
        local_lookup(mdns_reverse_lookup, ipv4),
        local_lookup(netbios_name_lookup, ipv4),
        *(probe_http_service(ipv4, port, semaphore) for port in http_ports),
    )
    dns_name, smb_name = results[:2]
    if dns_name:
        device["dns_name"] = dns_name
        device["hostname"] = dns_name.split(".", 1)[0]
    if smb_name:
        device["smb_name"] = smb_name
        if not device["hostname"]:
            device["hostname"] = smb_name
    for fingerprint in results[2:]:
        if fingerprint:
            record_fingerprint(device, fingerprint)
    set_vendor_fallback(device)


async def enrich_upnp_device(
    address: str,
    device: dict,
    headers: dict[str, str],
    network: ipaddress.IPv4Network,
    semaphore: asyncio.Semaphore,
) -> None:
    async with semaphore:
        fingerprint = await asyncio.to_thread(
            upnp_device_fingerprint, address, headers, network
        )
    if not fingerprint:
        return
    record_fingerprint(device, fingerprint)


async def scan_network(
    job: ScanJob, network: ipaddress.IPv4Network, ports: list[int]
) -> None:
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_PROBES)
    ping_semaphore = asyncio.Semaphore(MAX_CONCURRENT_PINGS)

    async def scan_host(address: ipaddress.IPv4Address) -> None:
        open_ports = await asyncio.gather(
            *(probe_port(str(address), port, semaphore) for port in ports)
        )
        responds_to_ping = await ping_host(str(address), ping_semaphore)
        found = [
            {"port": port, "service": SERVICE_NAMES.get(port, "Unknown")}
            for port, is_open in zip(ports, open_ports)
            if is_open
        ]
        if found or responds_to_ping:
            sources = (["TCP"] if found else []) + (
                ["ICMP"] if responds_to_ping else []
            )
            add_device(job, ipv4=str(address), ports=found, source=" + ".join(sources))
        with job.lock:
            job.scanned += 1

    try:
        await asyncio.gather(*(scan_host(address) for address in network.hosts()))
        with job.lock:
            job.phase = "enriching"
        ipv4_neighbors, ipv6_neighbors, ssdp_devices = await asyncio.gather(
            asyncio.to_thread(get_ipv4_neighbors, network),
            asyncio.to_thread(get_ipv6_neighbors),
            asyncio.to_thread(discover_ssdp_devices, network),
        )
        for address in ssdp_devices:
            add_device(job, ipv4=address, source="UPnP/SSDP")
        for address, mac in ipv4_neighbors.items():
            add_device(job, ipv4=address, mac=mac, source="ARP")
        for neighbor in ipv6_neighbors:
            add_device(
                job,
                ipv6=neighbor["ipv6"],
                mac=neighbor["mac"],
                source="IPv6 neighbor",
            )
        with job.lock:
            devices = list(job.devices.values())
        for device in devices:
            if device["mac"]:
                oui_vendor = vendor_for_mac(device["mac"])
                if oui_vendor:
                    device["vendor"] = oui_vendor
                    device["vendor_source"] = "MAC OUI"
        detail_semaphore = asyncio.Semaphore(MAX_CONCURRENT_PINGS)
        await asyncio.gather(
            *(enrich_device(device, detail_semaphore) for device in devices)
        )
        devices_by_ipv4 = {
            device["ipv4"]: device for device in devices if device["ipv4"]
        }
        await asyncio.gather(
            *(
                enrich_upnp_device(
                    address,
                    devices_by_ipv4[address],
                    headers,
                    network,
                    detail_semaphore,
                )
                for address, headers in ssdp_devices.items()
                if address in devices_by_ipv4
            )
        )
        apply_device_names(job)
        with job.lock:
            job.phase = "complete"
            job.status = "complete"
    except Exception as exc:
        with job.lock:
            job.status = "error"
            job.error = str(exc)
    finally:
        global active_job_id
        with jobs_lock:
            if active_job_id == job.id:
                active_job_id = None


def run_scan(job: ScanJob, network: ipaddress.IPv4Network, ports: list[int]) -> None:
    asyncio.run(scan_network(job, network, ports))


class Handler(BaseHTTPRequestHandler):
    server_version = "LanScan/1.0"

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/network":
            self.send_json(
                {
                    "cidr": detected_network(),
                    "default_ports": DEFAULT_PORTS,
                    "vendor_lookup_available": bool(load_vendor_database()),
                }
            )
        elif path.startswith("/api/scan/"):
            job_id = path.removeprefix("/api/scan/")
            with jobs_lock:
                job = jobs.get(job_id)
            if job is None:
                self.send_json({"error": "Scan not found."}, status=404)
            else:
                self.send_json(job.snapshot())
        elif path == "/":
            self.send_file("index.html", "text/html; charset=utf-8")
        elif path in (
            "/styles.css",
            "/app.js",
            "/manifest.webmanifest",
            "/service-worker.js",
            "/icon.svg",
            "/icon-192.png",
            "/icon-512.png",
        ):
            content_types = {
                "/styles.css": "text/css; charset=utf-8",
                "/app.js": "text/javascript; charset=utf-8",
                "/manifest.webmanifest": "application/manifest+json; charset=utf-8",
                "/service-worker.js": "text/javascript; charset=utf-8",
                "/icon.svg": "image/svg+xml",
                "/icon-192.png": "image/png",
                "/icon-512.png": "image/png",
            }
            content_type = content_types[path]
            self.send_file(path.lstrip("/"), content_type)
        else:
            self.send_json({"error": "Not found."}, status=404)

    def do_POST(self) -> None:
        global active_job_id
        path = urlparse(self.path).path
        if path == "/api/device-name":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 8192:
                    raise ValueError("Request body must be between 1 and 8192 bytes.")
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError("Expected a JSON object.")
                mac, name = save_device_name(data.get("mac"), data.get("name"))
            except (ValueError, json.JSONDecodeError) as exc:
                self.send_json({"error": str(exc)}, status=400)
                return
            except (DeviceNamesFileError, OSError) as exc:
                self.send_json({"error": str(exc)}, status=500)
                return

            with jobs_lock:
                current_jobs = list(jobs.values())
            for job in current_jobs:
                with job.lock:
                    for device in job.devices.values():
                        if device["mac"] == mac:
                            device["user_name"] = name
            self.send_json({"mac": mac, "name": name})
            return
        if path != "/api/scan":
            self.send_json({"error": "Not found."}, status=404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 8192:
                raise ValueError("Request body must be between 1 and 8192 bytes.")
            data = json.loads(self.rfile.read(length))
            network, ports = validate_scan_request(data)
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json({"error": str(exc)}, status=400)
            return

        with jobs_lock:
            if active_job_id is not None:
                self.send_json({"error": "A scan is already running."}, status=409)
                return
            job_id = uuid.uuid4().hex
            job = ScanJob(id=job_id, total=sum(1 for _ in network.hosts()))
            jobs[job_id] = job
            active_job_id = job_id
            for finished_id, finished_job in list(jobs.items()):
                if finished_job.status != "running" and finished_id != job_id:
                    del jobs[finished_id]

        threading.Thread(
            target=run_scan, args=(job, network, ports), daemon=True
        ).start()
        self.send_json({"id": job_id}, status=202)

    def send_json(self, data: dict, status: int = 200) -> None:
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, name: str, content_type: str) -> None:
        try:
            body = (ROOT / name).read_bytes()
        except OSError:
            self.send_json({"error": "Application file not found."}, status=404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{self.address_string()} - {fmt % args}")


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
    print("LAN Scan is ready at http://127.0.0.1:8765")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down LAN Scan.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
