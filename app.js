const form = document.querySelector("#scan-form");
const cidrInput = document.querySelector("#cidr");
const scanButton = document.querySelector("#scan-button");
const buttonLabel = document.querySelector(".button-label");
const note = document.querySelector("#network-note");
const chips = document.querySelector("#port-chips");
const deviceList = document.querySelector("#device-list");
const subtitle = document.querySelector("#results-subtitle");
const statusPill = document.querySelector("#scan-status");
const statusText = document.querySelector("#status-text");
const progressWrap = document.querySelector("#progress-wrap");
const progressLabel = document.querySelector("#progress-label");
const progressCount = document.querySelector("#progress-count");
const progressBar = document.querySelector("#progress-bar");
const deviceTotal = document.querySelector("#device-total");

let defaultPorts = [];

function setStatus(status, label) {
  statusPill.className = `status-pill ${status}`;
  statusText.textContent = label;
}

function showEmpty(title, message, isError = false) {
  deviceList.innerHTML = "";
  const row = document.createElement("tr");
  row.className = "empty-row";
  const cell = document.createElement("td");
  cell.colSpan = 5;
  const empty = document.createElement("div");
  empty.className = "empty-state";
  if (isError) empty.classList.add("error-message");
  const strong = document.createElement("strong");
  strong.textContent = title;
  const detail = document.createElement("span");
  detail.textContent = message;
  empty.append(strong, detail);
  cell.append(empty);
  row.append(cell);
  deviceList.append(row);
}

function renderDevices(devices, canEditNames = true) {
  deviceList.innerHTML = "";
  if (!devices.length) {
    showEmpty("No devices discovered", "Try another private network range or check that your devices are online.");
    return;
  }
  for (const device of devices) {
    const row = document.createElement("tr");

    const identity = document.createElement("td");
    const name = document.createElement("span");
    name.className = "device-ip device-user-name";
    name.textContent = device.user_name || device.hostname || "Unknown device";
    const address = document.createElement("span");
    address.className = "device-host";
    address.textContent = device.ipv4 || "IPv4 unavailable";
    const discoveredBy = document.createElement("span");
    discoveredBy.className = "device-host";
    discoveredBy.textContent = device.discovery.join(" · ");
    identity.append(name, address, discoveredBy);

    const ipv6Cell = document.createElement("td");
    if (device.ipv6.length) {
      for (const ipv6 of device.ipv6) {
        const address6 = document.createElement("span");
        address6.className = "device-ipv6";
        address6.textContent = ipv6;
        ipv6Cell.append(address6);
      }
    } else {
      ipv6Cell.textContent = "—";
    }

    const hardware = document.createElement("td");
    const mac = document.createElement("span");
    mac.className = "device-ip";
    mac.textContent = device.mac || "MAC unavailable";
    const vendor = document.createElement("span");
    vendor.className = "device-host";
    vendor.textContent = device.vendor
      ? `${device.vendor} · ${device.vendor_source}`
      : "Vendor unknown";
    hardware.append(mac, vendor);
    for (const fingerprint of device.fingerprints) {
      const detail = document.createElement("span");
      detail.className = "device-fingerprint";
      detail.textContent = `${fingerprint.protocol} · ${fingerprint.details}`;
      hardware.append(detail);
    }

    const names = document.createElement("td");
    const dnsName = document.createElement("span");
    dnsName.className = "device-name-detail";
    dnsName.textContent = `DNS · ${device.dns_name || "—"}`;
    const smbName = document.createElement("span");
    smbName.className = "device-name-detail";
    smbName.textContent = `SMB · ${device.smb_name || "—"}`;
    const nameForm = document.createElement("form");
    nameForm.className = "device-name-form";
    nameForm.dataset.mac = device.mac || "";
    nameForm.dataset.hostname = device.hostname || "";
    const nameLabel = document.createElement("label");
    nameLabel.textContent = "Local name";
    const nameInput = document.createElement("input");
    nameInput.type = "text";
    nameInput.name = "name";
    nameInput.maxLength = 80;
    nameInput.value = device.user_name || "";
    nameInput.placeholder = "Name this device";
    nameInput.setAttribute("aria-label", `Local name for ${device.mac || "device"}`);
    nameInput.disabled = !device.mac || !canEditNames;
    const saveNameButton = document.createElement("button");
    saveNameButton.type = "submit";
    saveNameButton.textContent = "Save";
    saveNameButton.disabled = !device.mac || !canEditNames;
    const nameStatus = document.createElement("span");
    nameStatus.className = "device-name-status";
    nameStatus.setAttribute("role", "status");
    nameForm.append(nameLabel, nameInput, saveNameButton, nameStatus);
    names.append(dnsName, smbName, nameForm);

    const services = document.createElement("td");
    const portList = document.createElement("div");
    portList.className = "device-ports";
    for (const port of device.ports) {
      const chip = document.createElement("span");
      chip.className = "service-chip";
      chip.textContent = `${port.service} · ${port.port}`;
      portList.append(chip);
    }
    if (!device.ports.length) {
      const none = document.createElement("span");
      none.className = "device-host";
      none.textContent = "No selected ports open";
      portList.append(none);
    }
    services.append(portList);

    row.append(identity, ipv6Cell, hardware, names, services);
    deviceList.append(row);
  }
}

deviceList.addEventListener("submit", async (event) => {
  const nameForm = event.target;
  if (!(nameForm instanceof HTMLFormElement) || !nameForm.matches(".device-name-form")) {
    return;
  }
  event.preventDefault();
  const input = nameForm.elements.namedItem("name");
  const button = nameForm.querySelector("button");
  const status = nameForm.querySelector(".device-name-status");
  button.disabled = true;
  status.textContent = "";
  status.classList.remove("error-message");
  try {
    const data = await readJson(await fetch("/api/device-name", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mac: nameForm.dataset.mac, name: input.value }),
    }));
    input.value = data.name || "";
    nameForm.closest("tr").querySelector(".device-user-name").textContent =
      data.name || nameForm.dataset.hostname || "Unknown device";
    status.textContent = data.name ? "Saved locally" : "Name cleared";
  } catch (error) {
    status.textContent = error.message;
    status.classList.add("error-message");
  } finally {
    button.disabled = false;
  }
});

async function readJson(response) {
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "The request could not be completed.");
  return data;
}

async function loadNetwork() {
  try {
    const data = await readJson(await fetch("/api/network"));
    defaultPorts = data.default_ports;
    if (data.cidr) {
      cidrInput.value = data.cidr;
      note.textContent = `Detected local network · ${data.cidr}`;
    } else {
      note.textContent = "Enter a private IPv4 network range to scan.";
    }
    if (!data.vendor_lookup_available) {
      note.textContent += " · Local OUI database not found; vendor names unavailable.";
    }
    chips.innerHTML = "";
    for (const port of defaultPorts) {
      const chip = document.createElement("span");
      chip.className = "port-chip";
      chip.textContent = String(port);
      chips.append(chip);
    }
  } catch (error) {
    note.textContent = error.message;
    note.classList.add("error-message");
  }
}

async function watchScan(id) {
  while (true) {
    const data = await readJson(await fetch(`/api/scan/${encodeURIComponent(id)}`));
    const percentage = data.total ? Math.round((data.scanned / data.total) * 100) : 100;
    progressCount.textContent = `${data.scanned} / ${data.total}`;
    progressBar.style.width = `${percentage}%`;
    renderDevices(data.devices, data.status !== "running");
    deviceTotal.textContent = `${data.devices.length} ${data.devices.length === 1 ? "DEVICE" : "DEVICES"}`;
    subtitle.textContent = `${data.devices.length} ${data.devices.length === 1 ? "device" : "devices"} discovered on the scanned network.`;
    progressLabel.textContent = data.phase === "enriching"
      ? "Looking up local device details"
      : "Discovering hosts and checking ports";
    if (data.status === "complete") {
      setStatus("complete", "COMPLETE");
      progressLabel.textContent = "Scan complete";
      return;
    }
    if (data.status === "error") throw new Error(data.error || "The scan could not be completed.");
    await new Promise((resolve) => window.setTimeout(resolve, 400));
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  scanButton.disabled = true;
  buttonLabel.textContent = "Starting…";
  progressWrap.hidden = false;
  progressLabel.textContent = "Scanning your network";
  progressCount.textContent = "0 / 0";
  progressBar.style.width = "0%";
  deviceTotal.textContent = "0 DEVICES";
  subtitle.textContent = "Discovering hosts and checking selected TCP ports.";
  showEmpty("Looking for devices…", "This can take a few moments.");
  setStatus("running", "SCANNING");
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cidr: cidrInput.value.trim(), ports: defaultPorts }),
    });
    const { id } = await readJson(response);
    buttonLabel.textContent = "Scanning…";
    await watchScan(id);
  } catch (error) {
    setStatus("error", "ERROR");
    subtitle.textContent = "The scan did not complete.";
    showEmpty("Unable to scan network", error.message, true);
    progressLabel.textContent = "Scan stopped";
  } finally {
    scanButton.disabled = false;
    buttonLabel.textContent = "Start scan";
  }
});

loadNetwork();

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/service-worker.js").catch((error) => {
    console.error("LAN Scan could not register its offline app shell.", error);
  });
}
