import io
import ipaddress
import json
import struct
import threading
import tempfile
import unittest
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from unittest import mock

from app import (
    Handler,
    ScanJob,
    add_device,
    apply_device_names,
    encode_dns_name,
    load_device_names,
    netbios_status_query,
    normalize_mac,
    parse_arp_output,
    parse_http_fingerprint,
    parse_ip_neigh_output,
    parse_mdns_ptr_response,
    parse_ndp_output,
    parse_netbios_status,
    parse_ssdp_response,
    parse_upnp_description,
    parse_vendor_database,
    record_fingerprint,
    save_device_name,
    set_vendor_fallback,
    upnp_device_fingerprint,
    validate_scan_request,
    vendor_for_mac,
)
import download_oui
import run


class ValidateScanRequestTests(unittest.TestCase):
    def test_accepts_private_ipv4_network_and_deduplicates_ports(self):
        network, ports = validate_scan_request(
            {"cidr": "192.168.1.42/24", "ports": [80, 443, 80]}
        )
        self.assertEqual(network, ipaddress.ip_network("192.168.1.0/24"))
        self.assertEqual(ports, [80, 443])

    def test_rejects_public_networks(self):
        with self.assertRaisesRegex(ValueError, "private"):
            validate_scan_request({"cidr": "8.8.8.0/24", "ports": [80]})

    def test_rejects_non_rfc1918_private_ranges(self):
        with self.assertRaisesRegex(ValueError, "private"):
            validate_scan_request({"cidr": "192.0.0.0/24", "ports": [80]})

    def test_rejects_networks_larger_than_scan_limit(self):
        with self.assertRaisesRegex(ValueError, "no more than 256"):
            validate_scan_request({"cidr": "10.0.0.0/16", "ports": [80]})

    def test_rejects_invalid_ports(self):
        with self.assertRaisesRegex(ValueError, "whole numbers"):
            validate_scan_request({"cidr": "192.168.1.0/24", "ports": [0]})

    def test_parses_complete_arp_entries_and_skips_incomplete_and_out_of_range(self):
        output = (
            "? (192.168.1.2) at dc:6a:e7:4:46:16 on en0\n"
            "? (192.168.1.3) at (incomplete) on en0\n"
            "? (192.168.2.4) at 00:11:22:33:44:55 on en0\n"
        )
        self.assertEqual(
            parse_arp_output(output, ipaddress.ip_network("192.168.1.0/24")),
            {"192.168.1.2": "dc:6a:e7:04:46:16"},
        )

    def test_parses_linux_neighbor_entries(self):
        output = "192.168.1.9 dev en0 lladdr 00:11:22:33:44:55 REACHABLE\n"
        self.assertEqual(
            parse_ip_neigh_output(
                output, ipaddress.ip_network("192.168.1.0/24")
            ),
            {"192.168.1.9": "00:11:22:33:44:55"},
        )

    def test_parses_ipv6_neighbor_cache_and_ignores_incomplete_rows(self):
        output = (
            "fe80::1%en0 68:d9:3c:86:1c:cd en0 23h57m S\n"
            "fe80::2%en0 (incomplete) en0 permanent R\n"
            "fe80::3%awdl0 00:11:22:33:44:55 awdl0 permanent R\n"
            "fe80::4%nan0 00:11:22:33:44:66 nan0 permanent R\n"
        )
        self.assertEqual(
            parse_ndp_output(output),
            [
                {
                    "ipv6": "fe80::1%en0",
                    "mac": "68:d9:3c:86:1c:cd",
                }
            ],
        )

    def test_parses_local_vendor_database_formats(self):
        wireshark = parse_vendor_database(
            "00:11:22\tExample Devices Inc.\n", "manuf"
        )
        ieee_text = parse_vendor_database(
            "00-11-22 (hex) Example Text Inc.\n"
            "001122 (base 16) Example Text Inc.\n",
            "oui.txt",
        )
        ieee_csv = parse_vendor_database(
            "Registry,Assignment,Organization Name\nMA-L,001122,Example Inc.\n",
            "oui.csv",
        )
        self.assertEqual(wireshark["001122"], "Example Devices Inc.")
        self.assertEqual(ieee_csv["001122"], "Example Inc.")
        self.assertEqual(ieee_text["001122"], "Example Text Inc.")
        self.assertEqual(normalize_mac("0:c:11:23:e6:a6"), "00:0c:11:23:e6:a6")

    def test_looks_up_assignments_from_all_bundled_ieee_registries(self):
        self.assertEqual(
            vendor_for_mac("28:6f:b9:00:00:01"), "Nokia Shanghai Bell Co., Ltd."
        )
        self.assertEqual(
            vendor_for_mac("c8:5c:e2:70:00:00"),
            "SYNERGY SYSTEMS AND SOLUTIONS",
        )
        self.assertEqual(
            vendor_for_mac("8c:1f:64:af:a0:00"),
            "DATA ELECTRONIC DEVICES, INC",
        )
        self.assertIsNone(vendor_for_mac("9a:4d:f9:07:6b:fa"))

    def test_parses_multicast_dns_ptr_response(self):
        name = encode_dns_name("printer.local")
        answer = (
            b"\0"
            + struct.pack("!HHIH", 12, 1, 120, len(name))
            + name
        )
        packet = struct.pack("!HHHHHH", 1, 0x8400, 0, 1, 0, 0) + answer
        self.assertEqual(parse_mdns_ptr_response(packet), "printer.local")

    def test_parses_netbios_node_status_name(self):
        transaction_id, _ = netbios_status_query()
        record_data = (
            b"\x01"
            + b"WORKSTATION".ljust(15, b" ")
            + b"\0"
            + b"\0\0"
            + b"\0" * 6
        )
        answer = b"\0" + struct.pack(
            "!HHIH", 0x21, 1, 0, len(record_data)
        ) + record_data
        packet = (
            transaction_id
            + struct.pack("!HHHHH", 0x8000, 0, 1, 0, 0)
            + answer
        )
        self.assertEqual(
            parse_netbios_status(packet, transaction_id), "WORKSTATION"
        )

    def test_parses_local_http_service_fingerprint(self):
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Server: ExampleRouter/2.0\r\n"
            b"Content-Type: text/html\r\n\r\n"
            b"<html><title>Apple TV Setup</title></html>"
        )
        fingerprint = parse_http_fingerprint(response, 80)
        self.assertEqual(fingerprint["protocol"], "HTTP")
        self.assertIn("Server: ExampleRouter/2.0", fingerprint["details"])
        self.assertIn("Title: Apple TV Setup", fingerprint["details"])

    def test_ignores_non_http_and_generic_responses_as_fingerprints(self):
        self.assertIsNone(
            parse_http_fingerprint(
                b"UNKNOWN 400 Bad Request\r\n\r\n"
                b"<html><title>400 Bad Request</title></html>",
                80,
            )
        )
        self.assertIsNone(
            parse_http_fingerprint(
                b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n"
                b"<html><title>Success</title></html>",
                443,
            )
        )

    def test_parses_upnp_manufacturer_and_model_description(self):
        description = b"""\
            <root xmlns="urn:schemas-upnp-org:device-1-0">
              <device>
                <manufacturer>Example Audio Inc.</manufacturer>
                <modelName>Living Room Speaker</modelName>
                <friendlyName>Kitchen</friendlyName>
              </device>
            </root>
        """
        self.assertEqual(
            parse_upnp_description(description),
            {
                "manufacturer": "Example Audio Inc.",
                "modelname": "Living Room Speaker",
                "friendlyname": "Kitchen",
            },
        )

    def test_falls_back_to_explicit_local_service_fingerprint(self):
        device = {
            "vendor": None,
            "vendor_source": None,
            "dns_name": "apple-tv.local",
            "smb_name": None,
            "fingerprints": [],
        }
        set_vendor_fallback(device)
        self.assertEqual(device["vendor"], "Apple")
        self.assertEqual(device["vendor_source"], "Service fingerprint")

    def test_uses_upnp_manufacturer_but_preserves_oui_vendor(self):
        device = {
            "vendor": None,
            "vendor_source": None,
            "dns_name": None,
            "smb_name": None,
            "fingerprints": [],
        }
        record_fingerprint(
            device,
            {
                "protocol": "UPnP",
                "details": "Manufacturer: Example Devices",
                "manufacturer": "Example Devices",
            },
        )
        self.assertEqual(device["vendor"], "Example Devices")
        self.assertEqual(device["vendor_source"], "UPnP manufacturer")

        device["vendor"] = "OUI Company"
        device["vendor_source"] = "MAC OUI"
        record_fingerprint(
            device,
            {
                "protocol": "UPnP",
                "details": "Manufacturer: Example Devices",
                "manufacturer": "Example Devices",
            },
        )
        self.assertEqual(device["vendor"], "OUI Company")

    def test_parses_ssdp_headers_case_insensitively(self):
        headers = parse_ssdp_response(
            b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1/root.xml\r\n"
            b"SERVER: ExampleOS/1.0 UPnP/1.1\r\n\r\n"
        )
        self.assertEqual(headers["location"], "http://192.168.1.1/root.xml")
        self.assertEqual(headers["server"], "ExampleOS/1.0 UPnP/1.1")

    def test_upnp_location_must_be_the_same_scanned_device(self):
        network = ipaddress.ip_network("192.168.1.0/24")
        with mock.patch("app.http.client.HTTPConnection") as connection:
            fingerprint = upnp_device_fingerprint(
                "192.168.1.9",
                {
                    "location": "http://192.168.1.8/description.xml",
                    "server": "UPnP/1.1",
                },
                network,
            )
        connection.assert_not_called()
        self.assertEqual(fingerprint["manufacturer"], "")

    def test_merges_ipv4_and_ipv6_neighbor_details_into_one_device(self):
        job = ScanJob(id="test", total=1)
        add_device(
            job,
            ipv4="192.168.1.9",
            ports=[{"port": 80, "service": "HTTP"}],
            source="TCP",
        )
        add_device(
            job,
            ipv4="192.168.1.9",
            mac="00:11:22:33:44:55",
            source="ARP",
        )
        add_device(
            job,
            ipv6="fe80::1%en0",
            mac="00:11:22:33:44:55",
            source="IPv6 neighbor",
        )

        devices = job.snapshot()["devices"]
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["ipv4"], "192.168.1.9")
        self.assertEqual(devices[0]["ipv6"], ["fe80::1%en0"])
        self.assertEqual(devices[0]["mac"], "00:11:22:33:44:55")
        self.assertEqual(devices[0]["ports"], [{"port": 80, "service": "HTTP"}])


class DeviceNameTests(unittest.TestCase):
    def test_saves_names_by_normalized_mac_and_restores_them_for_scans(self):
        with tempfile.TemporaryDirectory() as directory:
            names_file = Path(directory) / "device_names.json"
            with mock.patch("app.DEVICE_NAMES_FILE", names_file):
                mac, name = save_device_name(
                    "00-11-22-33-44-55", "  Living room TV  "
                )
                self.assertEqual((mac, name), ("00:11:22:33:44:55", "Living room TV"))
                self.assertEqual(
                    load_device_names(), {"00:11:22:33:44:55": "Living room TV"}
                )

                job = ScanJob(id="test", total=1)
                add_device(job, mac=mac)
                apply_device_names(job)
                self.assertEqual(job.snapshot()["devices"][0]["user_name"], name)

                save_device_name(mac, "")
                apply_device_names(job)
                self.assertIsNone(job.snapshot()["devices"][0]["user_name"])

    def test_rejects_invalid_macs_and_names_over_the_limit(self):
        with self.assertRaisesRegex(ValueError, "MAC"):
            save_device_name("not-a-mac", "Router")
        with self.assertRaisesRegex(ValueError, "80 characters"):
            save_device_name("00:11:22:33:44:55", "x" * 81)

    def test_api_saves_device_names_to_the_local_store(self):
        with tempfile.TemporaryDirectory() as directory:
            names_file = Path(directory) / "device_names.json"
            with mock.patch("app.DEVICE_NAMES_FILE", names_file), mock.patch.object(
                Handler, "log_message"
            ):
                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    request = Request(
                        f"http://127.0.0.1:{server.server_port}/api/device-name",
                        data=json.dumps(
                            {"mac": "00:11:22:33:44:55", "name": "Office printer"}
                        ).encode(),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urlopen(request) as response:
                        self.assertEqual(response.status, 200)
                        self.assertEqual(
                            json.loads(response.read()),
                            {
                                "mac": "00:11:22:33:44:55",
                                "name": "Office printer",
                            },
                        )
                    self.assertEqual(
                        load_device_names(),
                        {"00:11:22:33:44:55": "Office printer"},
                    )
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join()


class FirstRunBootstrapTests(unittest.TestCase):
    def test_downloads_database_when_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "oui.csv"
            with mock.patch.object(run, "DATA_FILE", missing), mock.patch.object(
                run, "download_oui"
            ) as download:
                run.ensure_database()
            download.assert_called_once_with()

    def test_skips_download_when_database_is_present(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "oui.csv"
            database.write_text("Assignment,Organization Name\n")
            with mock.patch.object(run, "DATA_FILE", database), mock.patch.object(
                run, "download_oui"
            ) as download:
                run.ensure_database()
            download.assert_not_called()

    def test_launcher_checks_database_before_starting_app(self):
        calls = []
        with mock.patch.object(
            run, "ensure_database", side_effect=lambda: calls.append("database")
        ), mock.patch.object(
            run, "run_app", side_effect=lambda: calls.append("app")
        ):
            run.main()
        self.assertEqual(calls, ["database", "app"])


class DownloadOUIDatabaseTests(unittest.TestCase):
    def test_registry_download_reports_progress_and_validates_rows(self):
        rows = "".join(
            f"MA-L,{assignment:06X},Vendor {assignment}\n"
            for assignment in range(100)
        )
        payload = (
            "Registry,Assignment,Organization Name\n" + rows
        ).encode("utf-8")
        output = io.StringIO()
        with mock.patch.object(
            download_oui, "urlopen", return_value=io.BytesIO(payload)
        ), redirect_stdout(output):
            assignments = download_oui.download_registry(
                "MA-L", "https://example.test/oui.csv", 6
            )

        self.assertEqual(len(assignments), 100)
        self.assertIn("[MA-L] Fetching https://example.test/oui.csv", output.getvalue())
        self.assertIn("[MA-L] Received", output.getvalue())
        self.assertIn("[MA-L] Validated 100 assignments.", output.getvalue())

    def test_main_reports_combined_database_output(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "data" / "oui.csv"
            output = io.StringIO()
            with mock.patch.object(download_oui, "DATA_FILE", database), mock.patch.object(
                download_oui,
                "download_registry",
                side_effect=[
                    [("001122", "Example MA-L")],
                    [("0011223", "Example MA-M")],
                    [("001122334", "Example MA-S")],
                ],
            ), redirect_stdout(output):
                download_oui.main()

            self.assertTrue(database.is_file())
            self.assertIn("Writing 3 combined assignments", output.getvalue())
            self.assertIn("Done. Saved 3 assignments", output.getvalue())


class ProgressiveWebAppTests(unittest.TestCase):
    def test_serves_installable_app_assets(self):
        with mock.patch.object(Handler, "log_message"):
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                base_url = f"http://127.0.0.1:{server.server_port}"
                for path, content_type in (
                    ("/manifest.webmanifest", "application/manifest+json"),
                    ("/service-worker.js", "text/javascript"),
                    ("/icon.svg", "image/svg+xml"),
                    ("/icon-192.png", "image/png"),
                    ("/icon-512.png", "image/png"),
                ):
                    with urlopen(f"{base_url}{path}") as response:
                        self.assertEqual(response.status, 200)
                        self.assertTrue(
                            response.headers["Content-Type"].startswith(content_type)
                        )
                        self.assertTrue(response.read())

                with urlopen(base_url) as response:
                    self.assertIn(b'rel="manifest"', response.read())
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == "__main__":
    unittest.main()
