#!/usr/bin/env python3
"""
Campus Radar — Descoberta profunda de dispositivos (Computadores & Celulares),
análise passiva de PCAP e coleta de telemetria em tempo real usando o
Wireshark/tshark portátil instalado nesta pasta.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
TSHARK_BIN = BASE_DIR / "bin" / "tshark"
RESULTS_PATH = BASE_DIR / "scan_results.json"

_OUI_DB: dict[int, dict[str, tuple[str, str]]] | None = None

MOBILE_VENDORS = (
    "samsung electro",
    "samsung",
    "xiaomi",
    "motorola mobility",
    "motorola",
    "oppo",
    "guangdong oppo",
    "vivo mobile",
    "realme",
    "oneplus",
    "huawei device",
    "honor device",
    "tcl communication",
    "alcatel",
    "lg electronics (mobile",
    "sony mobile",
    "nothing technology",
    "tecno",
    "infinix",
    "transsion",
    "google, inc",
    "hmd global",
    "zte corporation",
    "multilaser",
    "murata manufacturing",
    "skyworks",
    "shenzhen tinno",
    "wingtech",
    "longcheer",
    "huaqin",
)

COMPUTER_VENDORS = (
    "dell",
    "lenovo",
    "hewlett packard",
    "hp inc",
    "intel corporate",
    "realtek semiconductor",
    "asustek",
    "acer",
    "micro-star",
    "msi",
    "gigabyte",
    "asrock",
    "microsoft",
    "vmware",
    "pcs systemtechnik",
    "qemu",
    "proxmox",
    "super micro",
    "toshiba",
    "vaio",
    "fujitsu",
    "compal",
    "quanta computer",
    "wistron",
    "pegatron",
    "hon hai",
    "liteon",
    "azurewave",
    "broadcom",
    "qualcomm atheros",
    "rivet networks",
    "killer",
    "amd",
    "nvidia",
    "raspberry pi",
    "digibras",
    "positivo informatica",
    "avell",
    "semp toshiba",
    "ecs ",
    "elitegroup",
    "biostar",
    "foxconn",
)

INFRA_VENDORS = (
    "cisco",
    "ubiquiti",
    "mikrotik",
    "routerboard",
    "aruba",
    "hewlett packard enterprise",
    "tp-link",
    "d-link",
    "intelbras",
    "fortinet",
    "juniper",
    "palo alto",
    "ruckus",
    "meraki",
    "netgear",
    "linksys",
    "huawei technologies",
    "zyxel",
    "extreme networks",
    "cambium",
    "grandstream",
    "yealink",
    "polycom",
    "hikvision",
    "dahua",
    "axis communications",
    "epson",
    "brother industries",
    "canon",
    "xerox",
    "ricoh",
    "kyocera",
    "lexmark",
    "tenda",
    "mercusys",
    "multilaser industrial",
    "zte",
    "fiberhome",
    "datacom",
    "parks",
)

MOBILE_HOST_PATTERNS = re.compile(
    r"(iphone|ipad|ipod|android|galaxy|samsung|sm-[a-z]\d+|redmi|poco|xiaomi|mi-?\d+|"
    r"moto[-_ ]?[gezx]|motorola|pixel[-_ ]?\d*|oneplus|realme|oppo|vivo|huawei|honor|"
    r"celular|phone|mobile|tablet|tab-?s\d+|a\d{2}s|note-?\d+)",
    re.IGNORECASE,
)

COMPUTER_HOST_PATTERNS = re.compile(
    r"(desktop-|laptop-|win-|pc[-_ ]|lab[-_ ]|prof[-_ ]|sala[-_ ]|workstation|"
    r"macbook|imac|mac-mini|macpro|mac-studio|thinkpad|inspiron|latitude|optiplex|"
    r"vostro|probook|elitebook|pavilion|ideapad|vivobook|zenbook|ubuntu|debian|"
    r"fedora|archlinux|kali|mint|manjaro|pop-os|server|srv-|vm-|notebook)",
    re.IGNORECASE,
)

INFRA_HOST_PATTERNS = re.compile(
    r"(router|gateway|gw[-_ ]|switch|sw[-_ ]|ap[-_ ]|wifi[-_ ]|unifi|mikrotik|"
    r"cisco|firewall|fw[-_ ]|printer|impressora|epson|brother|hp-?laser|nvr|dvr|cam[-_ ])",
    re.IGNORECASE,
)

IDENT_PORTS: dict[int, str] = {
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    5353: "mDNS",
    62078: "iOS-Sync",
    5555: "Android-ADB",
    8008: "Chromecast/HTTP",
    9100: "Printer-RAW",
}


def normalize_mac(mac: str | None) -> str:
    if not mac:
        return ""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    if len(cleaned) != 12:
        return mac.strip().lower()
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def is_randomized_mac(mac: str) -> bool:
    """Verifica o bit U/L (Locally Administered Address) no 1º octeto do MAC."""
    norm = normalize_mac(mac)
    if len(norm) != 17:
        return False
    try:
        first_byte = int(norm[:2], 16)
    except ValueError:
        return False
    is_unicast = (first_byte & 0x01) == 0
    is_local = (first_byte & 0x02) != 0
    return is_unicast and is_local


def load_oui_database() -> dict[int, dict[str, tuple[str, str]]]:
    """Carrega a base OUI oficial embutida no Wireshark (`tshark -G manuf`)."""
    global _OUI_DB
    if _OUI_DB is not None:
        return _OUI_DB

    db: dict[int, dict[str, tuple[str, str]]] = {24: {}, 28: {}, 36: {}}
    tshark = str(TSHARK_BIN) if TSHARK_BIN.exists() else "tshark"

    try:
        proc = subprocess.run(
            [tshark, "-G", "manuf"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) < 2:
                    continue
                prefix_raw = parts[0].strip()
                short_name = parts[1].strip()
                long_name = parts[2].strip() if len(parts) >= 3 and parts[2].strip() else short_name

                if "/" in prefix_raw:
                    addr_part, mask_str = prefix_raw.split("/", 1)
                    try:
                        mask = int(mask_str)
                    except ValueError:
                        continue
                    hex_str = re.sub(r"[^0-9a-fA-F]", "", addr_part).lower()
                    if mask == 28 and len(hex_str) >= 7:
                        db[28][hex_str[:7]] = (short_name, long_name)
                    elif mask == 36 and len(hex_str) >= 9:
                        db[36][hex_str[:9]] = (short_name, long_name)
                else:
                    hex_str = re.sub(r"[^0-9a-fA-F]", "", prefix_raw).lower()
                    if len(hex_str) >= 6:
                        db[24][hex_str[:6]] = (short_name, long_name)
    except Exception:
        pass

    _OUI_DB = db
    return db


def lookup_vendor(mac: str) -> tuple[str, str]:
    norm = normalize_mac(mac)
    hex_str = norm.replace(":", "")
    if len(hex_str) != 12:
        return ("Desconhecido", "Desconhecido")

    if is_randomized_mac(norm):
        return ("MAC Aleatório", "Endereço MAC Aleatório (Privacidade Wi-Fi)")

    db = load_oui_database()
    if hex_str[:9] in db[36]:
        return db[36][hex_str[:9]]
    if hex_str[:7] in db[28]:
        return db[28][hex_str[:7]]
    if hex_str[:6] in db[24]:
        return db[24][hex_str[:6]]
    return ("Desconhecido", "Fabricante não listado no OUI")


def classify_device(device: dict[str, Any]) -> dict[str, Any]:
    """Classifica um dispositivo em computador, celular, infra ou outro com evidências."""
    scores = {"computador": 0, "celular": 0, "infra": 0}
    reasons: list[str] = []

    mac = normalize_mac(device.get("mac", ""))
    vendor_short = device.get("vendor_short", "")
    vendor_full = device.get("vendor_full", "")
    vendor_lc = f"{vendor_short} {vendor_full}".lower()

    hostnames = [h for h in device.get("hostnames", []) if h]
    hostname_joined = " ".join(hostnames)
    user_agents = [ua for ua in device.get("user_agents", []) if ua]
    ua_joined = " ".join(user_agents)
    open_ports = set(device.get("open_ports", []))
    services = " ".join(device.get("services", [])).lower()
    dhcp_vendor = " ".join(device.get("dhcp_vendor_classes", [])).lower()
    is_gateway = bool(device.get("is_gateway", False))
    is_local = bool(device.get("is_local", False))
    randomized = is_randomized_mac(mac) if mac else False

    if is_gateway:
        scores["infra"] += 70
        reasons.append("Gateway padrão da sub-rede")

    if is_local:
        scores["computador"] += 50
        reasons.append("Computador local executando o Campus Radar")

    # 1) HTTP User-Agent / SSDP Server
    if ua_joined:
        if re.search(r"(iPhone|iPad|Android|Mobile|Dalvik|CFNetwork.*Darwin)", ua_joined, re.I):
            scores["celular"] += 65
            reasons.append("User-Agent/SSDP indica sistema móvel (Android/iOS)")
        elif re.search(r"(Windows NT|Macintosh|X11; Linux|CrOS|Ubuntu|Debian)", ua_joined, re.I):
            scores["computador"] += 65
            reasons.append("User-Agent/SSDP indica sistema desktop/notebook")
        elif re.search(r"(UPnP|Router|MikroTik|TP-Link|Intelbras|MiniUPnPd|Printer)", ua_joined, re.I):
            scores["infra"] += 45
            reasons.append("Cabeçalho SSDP/UPnP indica equipamento de rede")

    # 2) DHCP Vendor Class (Option 60)
    if dhcp_vendor:
        if "android-dhcp" in dhcp_vendor or "dhcpcd" in dhcp_vendor:
            scores["celular"] += 60
            reasons.append(f"DHCP Vendor Class móvel ({dhcp_vendor[:40]})")
        elif "msft 5.0" in dhcp_vendor or "msft" in dhcp_vendor:
            scores["computador"] += 60
            reasons.append("DHCP Vendor Class Microsoft Windows (MSFT)")
        elif "ubnt" in dhcp_vendor or "cisco" in dhcp_vendor or "aruba" in dhcp_vendor:
            scores["infra"] += 60
            reasons.append("DHCP Vendor Class de equipamento de rede")

    # 3) Hostnames (DNS reverso / mDNS / DHCP / NetBIOS)
    if hostname_joined:
        if MOBILE_HOST_PATTERNS.search(hostname_joined):
            scores["celular"] += 55
            reasons.append(f"Hostname sugere celular/tablet ({hostnames[0]})")
        if COMPUTER_HOST_PATTERNS.search(hostname_joined):
            scores["computador"] += 55
            reasons.append(f"Hostname sugere computador/notebook ({hostnames[0]})")
        if INFRA_HOST_PATTERNS.search(hostname_joined):
            scores["infra"] += 55
            reasons.append(f"Hostname sugere equipamento de rede/impressora ({hostnames[0]})")

    # 4) Portas / Serviços descobertos
    if 62078 in open_ports:
        scores["celular"] += 65
        reasons.append("Porta 62078 aberta (Apple iPhone/iPad lockdownd)")
    if 5555 in open_ports:
        scores["celular"] += 55
        reasons.append("Porta 5555 aberta (Android ADB)")
    if 9100 in open_ports:
        scores["infra"] += 60
        reasons.append("Porta 9100 aberta (impressora de rede)")
    if 3389 in open_ports:
        scores["computador"] += 55
        reasons.append("Porta 3389 aberta (Windows RDP)")
    if 445 in open_ports:
        scores["computador"] += 40
        reasons.append("Porta 445 aberta (SMB/Compartilhamento Windows)")
    if 22 in open_ports and not is_gateway:
        scores["computador"] += 25
        reasons.append("Porta 22 aberta (SSH)")

    if "_smb._tcp" in services or "_rfb._tcp" in services or "_workstation._tcp" in services:
        scores["computador"] += 45
        reasons.append("Serviço mDNS típico de estação de trabalho")
    if "_ipp._tcp" in services or "_printer._tcp" in services:
        scores["infra"] += 55
        reasons.append("Serviço mDNS de impressora de rede")
    if "_apple-mobdev" in services or "_companion-link" in services:
        scores["celular"] += 55
        reasons.append("Serviço mDNS de dispositivo móvel Apple")

    # 5) MAC Randomization (muito frequente em Android 10+ e iOS 14+ em Wi-Fi)
    if randomized:
        scores["celular"] += 38
        reasons.append("MAC aleatório (Locally Administered — comum em celulares no Wi-Fi)")

    # 6) OUI (Fabricante do endereço MAC)
    if vendor_lc and not randomized and "desconhecido" not in vendor_lc:
        if any(v in vendor_lc for v in INFRA_VENDORS):
            scores["infra"] += 45
            reasons.append(f"Fabricante OUI típico de infraestrutura ({vendor_short})")
        elif any(v in vendor_lc for v in MOBILE_VENDORS):
            scores["celular"] += 42
            reasons.append(f"Fabricante OUI típico de smartphones ({vendor_short})")
        elif any(v in vendor_lc for v in COMPUTER_VENDORS):
            scores["computador"] += 40
            reasons.append(f"Fabricante OUI típico de computadores/placas de rede ({vendor_short})")
        elif "apple" in vendor_lc:
            if scores["computador"] == 0 and scores["celular"] == 0:
                scores["celular"] += 24
                reasons.append("Fabricante Apple (ambíguo entre iPhone/iPad e MacBook — checar porta 62078/mDNS)")
            else:
                reasons.append("Fabricante OUI Apple")

    # 7) TTL (em capturas PCAP)
    ttl = device.get("ttl")
    if isinstance(ttl, int) and ttl > 0:
        if 110 <= ttl <= 128:
            scores["computador"] += 20
            reasons.append(f"TTL={ttl} (padrão típico de Windows)")
        elif ttl > 240:
            scores["infra"] += 20
            reasons.append(f"TTL={ttl} (padrão típico de roteador/switch)")

    best_cat = max(scores, key=lambda k: scores[k])
    best_score = scores[best_cat]
    sorted_scores = sorted(scores.values(), reverse=True)
    margin = sorted_scores[0] - sorted_scores[1]

    if best_score < 20:
        category = "outro"
        confidence = 30
        if not reasons:
            reasons.append("Sem sinais conclusivos (OUI desconhecido e sem hostname/serviços)")
    else:
        category = best_cat
        confidence = min(98, max(40, int(40 + best_score * 0.5 + margin * 0.25)))

    device["mac"] = mac
    device["mac_randomized"] = randomized
    device["category"] = category
    device["confidence"] = confidence
    device["reasons"] = reasons
    device["scores"] = scores

    filters = []
    if device.get("ip"):
        filters.append(f"ip.addr == {device['ip']}")
    if mac:
        filters.append(f"eth.addr == {mac}")
    device["wireshark_filter"] = " || ".join(filters) if filters else ""
    return device


def list_local_interfaces(include_down: bool = False) -> list[dict[str, Any]]:
    """Lista interfaces IPv4 locais ativas (ignorando docker/bridges desligadas por padrão)."""
    interfaces: list[dict[str, Any]] = []
    gateways: dict[str, str] = {}
    iface_state: dict[str, str] = {}

    try:
        l_proc = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True, timeout=5)
        for line in l_proc.stdout.splitlines():
            m_l = re.search(r"^\d+:\s+([^:@]+).*state\s+(\S+)", line)
            if m_l:
                iface_state[m_l.group(1).strip()] = m_l.group(2).strip()
    except Exception:
        pass

    try:
        r_proc = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=5)
        for line in r_proc.stdout.splitlines():
            m_gw = re.search(r"default via (\S+) dev (\S+)", line)
            if m_gw:
                gateways[m_gw.group(2)] = m_gw.group(1)
    except Exception:
        pass

    try:
        proc = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=5)
        for line in proc.stdout.splitlines():
            m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
            if not m:
                continue
            iface = m.group(1)
            ip_cidr = m.group(2)
            if iface == "lo":
                continue
            state = iface_state.get(iface, "UNKNOWN")
            if not include_down and state == "DOWN":
                continue
            if not include_down and (iface.startswith("docker") or iface.startswith("br-") or iface.startswith("veth")):
                continue
            net = ipaddress.ip_interface(ip_cidr)
            interfaces.append(
                {
                    "interface": iface,
                    "ip": str(net.ip),
                    "cidr": str(net.network),
                    "prefixlen": net.network.prefixlen,
                    "host_count": max(0, net.network.num_addresses - 2),
                    "gateway": gateways.get(iface, ""),
                    "state": state,
                }
            )
    except Exception:
        pass

    # Priorizar interface que possui gateway padrão
    interfaces.sort(key=lambda x: (0 if x.get("gateway") else 1, x["interface"]))
    return interfaces


def _ping_and_arp_wake(ip_str: str, deep_mobile: bool = True, timeout_sec: float = 0.6) -> bool:
    """
    Combina:
      1) Pacotes UDP leves (5353 mDNS, 62078 iOS, 137 NBNS) para forçar o kernel Linux
         a disparar ARP Who-Has mesmo quando celulares Android/iOS em standby bloqueiam ICMP ping.
      2) ICMP ping padrão.
    """
    if deep_mobile:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.setblocking(False)
                for port in (5353, 62078, 137):
                    try:
                        s.sendto(b"\x00", (ip_str, port))
                    except Exception:
                        pass
        except Exception:
            pass

        # Tentativa TCP non-blocking ultra-curta na 62078 (iOS lockdownd) — gera ARP + acorda iPhones!
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.15)
                s.connect_ex((ip_str, 62078))
        except Exception:
            pass

    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", str(max(1, int(round(timeout_sec)))), ip_str],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_sec + 1.0,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _probe_ports(ip_str: str, ports: list[int], timeout_sec: float = 0.28) -> list[int]:
    open_list: list[int] = []
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout_sec)
                if s.connect_ex((ip_str, port)) == 0:
                    open_list.append(port)
        except Exception:
            pass
    return open_list


def _nbns_query(ip_str: str, timeout_sec: float = 0.35) -> str:
    """Envia consulta NetBIOS Node Status (UDP 137) para obter nome de máquinas Windows/Samba."""
    # Pacote padrão NBSTAT wildcard '*'
    query = (
        b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_sec)
            s.sendto(query, (ip_str, 137))
            data, _ = s.recvfrom(1024)
            if len(data) > 57:
                num_names = data[56]
                offset = 57
                for _ in range(min(num_names, 10)):
                    if offset + 18 > len(data):
                        break
                    raw_name = data[offset : offset + 15]
                    suffix = data[offset + 15]
                    flags = struct.unpack("!H", data[offset + 16 : offset + 18])[0]
                    is_group = bool(flags & 0x8000)
                    name = raw_name.decode("ascii", errors="ignore").strip()
                    if not is_group and suffix in (0x00, 0x20) and name:
                        return name
                    offset += 18
    except Exception:
        pass
    return ""


def _discover_ssdp(timeout_sec: float = 1.5) -> dict[str, dict[str, list[str]]]:
    """Descoberta multicast SSDP/UPnP (UDP 1900) — encontra TVs, roteadores e celulares com cast/UPnP."""
    results: dict[str, dict[str, list[str]]] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.settimeout(timeout_sec)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.sendto(msg, ("239.255.255.250", 1900))
            deadline = time.monotonic() + timeout_sec
            while time.monotonic() < deadline:
                try:
                    data, addr = s.recvfrom(2048)
                except socket.timeout:
                    break
                ip = addr[0]
                text = data.decode("utf-8", errors="ignore")
                entry = results.setdefault(ip, {"user_agents": [], "services": []})
                for line in text.splitlines():
                    low = line.lower()
                    if low.startswith("server:") or low.startswith("user-agent:"):
                        val = line.split(":", 1)[1].strip()
                        if val and val not in entry["user_agents"]:
                            entry["user_agents"].append(val)
                    elif low.startswith("st:"):
                        val = line.split(":", 1)[1].strip()
                        if val and "ssdp" not in val and val[:32] not in entry["services"]:
                            entry["services"].append(val[:32])
    except Exception:
        pass
    return results


def _reverse_dns(ip_str: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
        return host
    except Exception:
        return ""


def _collect_mdns_hosts() -> dict[str, dict[str, list[str]]]:
    result: dict[str, dict[str, list[str]]] = {}
    try:
        proc = subprocess.run(
            ["avahi-browse", "-a", "-r", "-p", "-t"],
            capture_output=True,
            text=True,
            timeout=4,
        )
        for line in proc.stdout.splitlines():
            if not line.startswith("="):
                continue
            parts = line.split(";")
            if len(parts) < 9:
                continue
            svc_type = parts[4].strip()
            hostname = parts[6].strip().rstrip(".")
            ip_addr = parts[7].strip()
            if not ip_addr or ":" in ip_addr:
                continue
            entry = result.setdefault(ip_addr, {"hostnames": [], "services": []})
            if hostname and hostname not in entry["hostnames"]:
                entry["hostnames"].append(hostname)
            if svc_type and svc_type not in entry["services"]:
                entry["services"].append(svc_type)
    except Exception:
        pass
    return result


def read_arp_table() -> dict[str, dict[str, str]]:
    """Lê a tabela ARP/Neighbor do kernel (`ip -4 neigh show`)."""
    table: dict[str, dict[str, str]] = {}
    try:
        proc = subprocess.run(["ip", "-4", "neigh", "show"], capture_output=True, text=True, timeout=5)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            ip_str = parts[0]
            mac = ""
            iface = ""
            state = parts[-1] if parts else ""
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    mac = normalize_mac(parts[idx + 1])
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    iface = parts[idx + 1]
            if state in ("FAILED", "INCOMPLETE") and not mac:
                continue
            table[ip_str] = {"mac": mac, "interface": iface, "state": state}
    except Exception:
        pass
    return table


def _read_local_mac(iface: str) -> str:
    try:
        p = Path(f"/sys/class/net/{iface}/address")
        if p.exists():
            return normalize_mac(p.read_text().strip())
    except Exception:
        pass
    return ""


def read_net_dev_stats(iface: str | None = None) -> dict[str, dict[str, int]]:
    """Lê contadores reais de tráfego RX/TX do kernel (`/proc/net/dev`)."""
    stats: dict[str, dict[str, int]] = {}
    try:
        lines = Path("/proc/net/dev").read_text(encoding="utf-8").splitlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            if iface and name != iface:
                continue
            cols = rest.split()
            if len(cols) >= 10:
                stats[name] = {
                    "rx_bytes": int(cols[0]),
                    "rx_packets": int(cols[1]),
                    "tx_bytes": int(cols[8]),
                    "tx_packets": int(cols[9]),
                }
    except Exception:
        pass
    return stats


def read_active_connections(limit: int = 40) -> list[dict[str, Any]]:
    """Lê conexões TCP/UDP ativas na máquina (`ss -tunH`)."""
    conns: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(["ss", "-tunH"], capture_output=True, text=True, timeout=3)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 6:
                continue
            proto = parts[0].upper()
            state = parts[1]
            local = parts[4]
            peer = parts[5]
            if peer.startswith("127.") or peer.startswith("[::1]") or peer == "*:*":
                continue
            conns.append({"proto": proto, "state": state, "local": local, "peer": peer})
            if len(conns) >= limit:
                break
    except Exception:
        pass
    return conns


def build_summary(devices: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    counts = {"computador": 0, "celular": 0, "infra": 0, "outro": 0}
    randomized_count = 0
    vendor_counts: dict[str, int] = {}
    mac_to_ips: dict[str, list[str]] = {}

    for dev in devices:
        mac = dev.get("mac", "")
        ip = dev.get("ip", "")
        if mac and ip:
            mac_to_ips.setdefault(mac, []).append(ip)

    unique_macs: set[str] = set()
    unique_cat_counts = {"computador": 0, "celular": 0, "infra": 0, "outro": 0}

    for dev in devices:
        mac = dev.get("mac", "")
        ip = dev.get("ip", "")
        cat = dev.get("category", "outro")
        counts[cat] = counts.get(cat, 0) + 1
        if dev.get("mac_randomized"):
            randomized_count += 1
        v = dev.get("vendor_short") or "Desconhecido"
        vendor_counts[v] = vendor_counts.get(v, 0) + 1

        peers = [p for p in mac_to_ips.get(mac, []) if p != ip] if mac else []
        dev["duplicate_mac_ips"] = peers

        uid = mac if mac else ip
        if uid and uid not in unique_macs:
            unique_macs.add(uid)
            unique_cat_counts[cat] = unique_cat_counts.get(cat, 0) + 1

    top_vendors = sorted(
        [{"vendor": k, "count": v} for k, v in vendor_counts.items()],
        key=lambda x: (-x["count"], x["vendor"]),
    )[:12]

    devices_sorted = sorted(
        devices,
        key=lambda d: (
            {"celular": 0, "computador": 1, "infra": 2, "outro": 3}.get(d.get("category", "outro"), 9),
            tuple(int(x) for x in d["ip"].split(".")) if re.match(r"^\d+\.\d+\.\d+\.\d+$", d.get("ip", "")) else (999, 999, 999, 999),
        ),
    )

    return {
        "meta": meta,
        "summary": {
            "total": len(devices_sorted),
            "unique_devices": len(unique_macs),
            "computadores": counts["computador"],
            "computadores_unicos": unique_cat_counts["computador"],
            "celulares": counts["celular"],
            "celulares_unicos": unique_cat_counts["celular"],
            "infraestrutura": counts["infra"],
            "outros": counts["outro"],
            "mac_aleatorios": randomized_count,
            "top_vendors": top_vendors,
        },
        "devices": devices_sorted,
    }


def scan_subnet(
    cidr: str = "auto",
    probe_ports: bool = True,
    deep_mobile: bool = True,
    max_hosts: int = 1024,
) -> dict[str, Any]:
    """
    Executa varredura na sub-rede local autorizada:
      - ARP-wake (UDP 5353/62078/137 + TCP 62078 + ICMP ping) para despertar celulares em standby
      - Leitura da tabela ARP do kernel (`ip neigh`)
      - Descoberta mDNS (Avahi), SSDP/UPnP multicast e NetBIOS (UDP 137)
      - Classificação com base OUI oficial do Wireshark (58k+ fabricantes)
    """
    started = dt.datetime.now(dt.timezone.utc).astimezone()
    interfaces = list_local_interfaces()
    gateway_ips = {i["gateway"] for i in interfaces if i.get("gateway")}

    selected_iface: dict[str, Any] | None = None
    if cidr == "auto":
        if not interfaces:
            return build_summary(
                [],
                {
                    "mode": "active_scan",
                    "cidr": "nenhuma",
                    "timestamp": started.isoformat(),
                    "warning": "Nenhuma interface IPv4 ativa encontrada neste ambiente.",
                },
            )
        selected_iface = interfaces[0]
        cidr = selected_iface["cidr"]
    else:
        for iface in interfaces:
            if iface["cidr"] == cidr:
                selected_iface = iface
                break

    net = ipaddress.ip_network(cidr, strict=False)
    all_hosts = [str(ip) for ip in net.hosts()]
    truncated = False
    if len(all_hosts) > max_hosts:
        all_hosts = all_hosts[:max_hosts]
        truncated = True

    # 1) Varredura paralela com ARP-wake + ping + SSDP em paralelo
    alive_ips: set[str] = set()
    ssdp_map: dict[str, dict[str, list[str]]] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=72) as pool:
        ssdp_fut = pool.submit(_discover_ssdp, 1.8) if deep_mobile else None
        future_map = {pool.submit(_ping_and_arp_wake, ip, deep_mobile): ip for ip in all_hosts}
        for fut in concurrent.futures.as_completed(future_map):
            ip = future_map[fut]
            if fut.result():
                alive_ips.add(ip)
        if ssdp_fut is not None:
            ssdp_map = ssdp_fut.result()

    # Pequena espera para respostas ARP tardias de celulares acordando do sleep
    if deep_mobile:
        time.sleep(0.35)

    # 2) Ler tabela ARP e mDNS
    arp_table = read_arp_table()
    mdns_map = _collect_mdns_hosts()

    local_ips: dict[str, dict[str, str]] = {}
    for iface in interfaces:
        try:
            if ipaddress.ip_address(iface["ip"]) in net:
                local_ips[iface["ip"]] = {
                    "interface": iface["interface"],
                    "mac": _read_local_mac(iface["interface"]),
                    "hostname": socket.gethostname(),
                }
        except Exception:
            pass

    discovered_ips = set(alive_ips) | set(local_ips.keys())
    for source_map in (arp_table, mdns_map, ssdp_map):
        for ip_str in source_map:
            try:
                if ipaddress.ip_address(ip_str) in net:
                    discovered_ips.add(ip_str)
            except Exception:
                pass

    # 3) Enriquecer cada host (NetBIOS + DNS reverso + portas de identificação)
    ports_to_check = [22, 80, 443, 445, 3389, 62078, 5555, 8008, 9100]

    def enrich(ip_str: str) -> dict[str, Any]:
        arp_info = arp_table.get(ip_str, {})
        local_info = local_ips.get(ip_str, {})
        mac = arp_info.get("mac") or local_info.get("mac", "")
        vendor_short, vendor_full = lookup_vendor(mac) if mac else ("Desconhecido", "MAC indisponível (sub-rede roteada ou sem resposta ARP)")

        hostnames: list[str] = []
        if local_info.get("hostname"):
            hostnames.append(local_info["hostname"])
        for h in mdns_map.get(ip_str, {}).get("hostnames", []):
            if h not in hostnames:
                hostnames.append(h)

        nb_name = _nbns_query(ip_str) if deep_mobile else ""
        if nb_name and nb_name not in hostnames:
            hostnames.append(nb_name)

        rdns = _reverse_dns(ip_str)
        if rdns and rdns != ip_str and rdns not in hostnames:
            hostnames.append(rdns)

        open_ports = _probe_ports(ip_str, ports_to_check) if probe_ports else []
        services = list(mdns_map.get(ip_str, {}).get("services", []))
        for svc in ssdp_map.get(ip_str, {}).get("services", []):
            if svc not in services:
                services.append(svc)
        for p in open_ports:
            label = IDENT_PORTS.get(p)
            if label and label not in services:
                services.append(label)

        user_agents = list(ssdp_map.get(ip_str, {}).get("user_agents", []))

        dev: dict[str, Any] = {
            "ip": ip_str,
            "mac": mac,
            "vendor_short": vendor_short,
            "vendor_full": vendor_full,
            "hostnames": hostnames,
            "services": services,
            "open_ports": open_ports,
            "user_agents": user_agents,
            "dhcp_vendor_classes": [],
            "is_gateway": ip_str in gateway_ips,
            "is_local": ip_str in local_ips,
            "arp_state": arp_info.get("state", "LOCAL" if ip_str in local_ips else ""),
            "source": "deep_scan" if deep_mobile else "active_scan",
            "packets": None,
            "bytes": None,
            "ttl": None,
        }
        return classify_device(dev)

    devices: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        for dev in pool.map(enrich, sorted(discovered_ips)):
            devices.append(dev)

    warning = ""
    if truncated:
        warning = f"A sub-rede {cidr} tem mais de {max_hosts} endereços; a varredura foi limitada aos primeiros {max_hosts} hosts."

    return build_summary(
        devices,
        {
            "mode": "deep_scan" if deep_mobile else "active_scan",
            "cidr": str(net),
            "interface": selected_iface["interface"] if selected_iface else "",
            "timestamp": started.isoformat(),
            "hosts_scanned": len(all_hosts),
            "warning": warning,
        },
    )


def analyze_pcap(pcap_path: str | Path) -> dict[str, Any]:
    """Analisa passivamente um arquivo .pcap/.pcapng usando o ./bin/tshark local."""
    started = dt.datetime.now(dt.timezone.utc).astimezone()
    path = Path(pcap_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Arquivo PCAP não encontrado: {path}")

    tshark = str(TSHARK_BIN) if TSHARK_BIN.exists() else "tshark"
    fields = [
        "eth.src",
        "ip.src",
        "ip.ttl",
        "frame.len",
        "arp.src.hw_mac",
        "arp.src.proto_ipv4",
        "dhcp.option.hostname",
        "dhcp.option.vendor_class_id",
        "http.user_agent",
        "nbns.name",
        "dns.qry.name",
        "dns.ptr.domain_name",
    ]
    cmd = [tshark, "-n", "-r", str(path), "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for f in fields:
        cmd.extend(["-e", f])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"Erro ao executar tshark: {proc.stderr.strip()}")

    by_key: dict[str, dict[str, Any]] = {}
    total_packets = 0

    for line in proc.stdout.splitlines():
        total_packets += 1
        cols = line.split("\t")
        while len(cols) < len(fields):
            cols.append("")

        (
            eth_src,
            ip_src,
            ip_ttl,
            frame_len,
            arp_mac,
            arp_ip,
            dhcp_host,
            dhcp_vendor,
            http_ua,
            nbns_name,
            dns_qry,
            dns_ptr,
        ) = [c.strip() for c in cols[: len(fields)]]

        mac = normalize_mac(arp_mac or eth_src)
        ip = arp_ip or ip_src

        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            mac = ""
        if mac:
            try:
                if int(mac[:2], 16) & 0x01:
                    mac = ""
            except ValueError:
                pass

        is_private_ip = False
        if ip:
            try:
                ip_obj = ipaddress.ip_address(ip)
                is_private_ip = ip_obj.is_private or ip_obj.is_link_local
            except ValueError:
                ip = ""

        if ip and not is_private_ip:
            continue
        if not mac and not ip:
            continue

        key = mac if mac else ip
        rec = by_key.setdefault(
            key,
            {
                "ip": ip,
                "mac": mac,
                "hostnames": [],
                "services": [],
                "open_ports": [],
                "user_agents": [],
                "dhcp_vendor_classes": [],
                "is_gateway": False,
                "is_local": False,
                "source": "pcap",
                "packets": 0,
                "bytes": 0,
                "ttl": None,
            },
        )

        if ip and not rec["ip"]:
            rec["ip"] = ip
        if mac and not rec["mac"]:
            rec["mac"] = mac

        rec["packets"] += 1
        try:
            rec["bytes"] += int(frame_len) if frame_len else 0
        except ValueError:
            pass

        if ip_ttl and rec["ttl"] is None:
            try:
                rec["ttl"] = int(ip_ttl)
            except ValueError:
                pass

        for candidate_host in (dhcp_host, nbns_name):
            clean_h = candidate_host.split("<")[0].strip() if candidate_host else ""
            if clean_h and clean_h not in rec["hostnames"]:
                rec["hostnames"].append(clean_h)

        if dns_ptr and ".local" in dns_ptr and dns_ptr not in rec["services"]:
            rec["services"].append(dns_ptr)

        if dhcp_vendor and dhcp_vendor not in rec["dhcp_vendor_classes"]:
            rec["dhcp_vendor_classes"].append(dhcp_vendor)

        if http_ua and http_ua not in rec["user_agents"]:
            rec["user_agents"].append(http_ua)

    devices: list[dict[str, Any]] = []
    for rec in by_key.values():
        mac = rec.get("mac", "")
        vendor_short, vendor_full = lookup_vendor(mac) if mac else ("Desconhecido", "MAC não presente na captura")
        rec["vendor_short"] = vendor_short
        rec["vendor_full"] = vendor_full
        if rec["ip"].endswith(".1") or rec["ip"].endswith(".254"):
            rec["is_gateway"] = True
        devices.append(classify_device(rec))

    return build_summary(
        devices,
        {
            "mode": "pcap_passive",
            "pcap_file": path.name,
            "total_packets": total_packets,
            "timestamp": started.isoformat(),
            "warning": "Apenas endereços internos (RFC1918/link-local) foram contabilizados; IPs públicos externos foram filtrados.",
        },
    )


def generate_demo_dataset() -> dict[str, Any]:
    now = dt.datetime.now(dt.timezone.utc).astimezone().isoformat()
    samples = [
        {"ip": "10.20.0.1", "mac": "00:1b:54:12:aa:01", "hostnames": ["gw-campus-core.faculdade.local"], "open_ports": [22, 80, 443], "services": ["SSH", "HTTPS"], "is_gateway": True, "ttl": 255},
        {"ip": "10.20.0.2", "mac": "74:83:c2:44:10:02", "hostnames": ["ap-bloco-a-01.local"], "open_ports": [22, 443], "services": ["SSH", "HTTPS"], "ttl": 64},
        {"ip": "10.20.0.10", "mac": "00:26:ab:88:11:09", "hostnames": ["impressora-secretaria.local"], "open_ports": [80, 9100], "services": ["_ipp._tcp", "Printer-RAW"], "ttl": 64},
        {"ip": "10.20.1.11", "mac": "d4:be:d9:21:33:11", "hostnames": ["LAB01-PC01"], "open_ports": [445, 3389], "services": ["SMB", "RDP"], "dhcp_vendor_classes": ["MSFT 5.0"], "ttl": 128},
        {"ip": "10.20.1.12", "mac": "d4:be:d9:21:33:12", "hostnames": ["LAB01-PC02"], "open_ports": [445, 3389], "services": ["SMB", "RDP"], "dhcp_vendor_classes": ["MSFT 5.0"], "ttl": 128},
        {"ip": "10.20.1.14", "mac": "54:ee:75:a1:20:14", "hostnames": ["DESKTOP-PROF-REDES"], "open_ports": [22, 445], "services": ["SSH", "SMB", "_workstation._tcp"], "ttl": 64},
        {"ip": "10.20.1.16", "mac": "3c:22:fb:90:44:16", "hostnames": ["MacBook-Pro-Ana.local"], "open_ports": [22], "services": ["SSH", "_smb._tcp"], "ttl": 64},
        {"ip": "10.20.2.21", "mac": "3c:22:fb:33:11:21", "hostnames": ["iPhone-de-Maria.local"], "open_ports": [62078], "services": ["iOS-Sync"], "ttl": 64},
        {"ip": "10.20.2.22", "mac": "f0:25:b7:88:12:22", "hostnames": ["Galaxy-S23-Lucas"], "dhcp_vendor_classes": ["android-dhcp-14"], "ttl": 64},
        {"ip": "10.20.2.23", "mac": "64:cc:2e:19:84:23", "hostnames": ["Redmi-Note-13"], "dhcp_vendor_classes": ["android-dhcp-13"], "ttl": 64},
        {"ip": "10.20.2.24", "mac": "e4:90:7e:42:05:24", "hostnames": ["moto-g84-5G"], "dhcp_vendor_classes": ["android-dhcp-14"], "ttl": 64},
        {"ip": "10.20.2.25", "mac": "da:a1:19:44:7b:25", "hostnames": ["iPhone-Pedro.local"], "open_ports": [62078], "services": ["iOS-Sync"], "ttl": 64},
        {"ip": "10.20.2.26", "mac": "76:3f:c1:98:20:26", "user_agents": ["Dalvik/2.1.0 (Linux; U; Android 14; SM-A546E)"], "ttl": 64},
    ]
    devices: list[dict[str, Any]] = []
    for item in samples:
        v_short, v_full = lookup_vendor(item["mac"])
        dev = {
            "ip": item["ip"],
            "mac": item["mac"],
            "vendor_short": v_short,
            "vendor_full": v_full,
            "hostnames": item.get("hostnames", []),
            "services": item.get("services", []),
            "open_ports": item.get("open_ports", []),
            "user_agents": item.get("user_agents", []),
            "dhcp_vendor_classes": item.get("dhcp_vendor_classes", []),
            "is_gateway": item.get("is_gateway", False),
            "is_local": False,
            "source": "demo",
            "packets": 120,
            "bytes": 48200,
            "ttl": item.get("ttl"),
        }
        devices.append(classify_device(dev))

    return build_summary(
        devices,
        {
            "mode": "demo",
            "cidr": "10.20.0.0/22 (Simulação Campus)",
            "timestamp": now,
            "warning": "Dados demonstrativos gerados com a base OUI real do Wireshark.",
        },
    )


def save_results(data: dict[str, Any], out_path: Path = RESULTS_PATH) -> None:
    out_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def export_csv_text(data: dict[str, Any]) -> str:
    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Categoria",
            "Confianca(%)",
            "IP",
            "MAC",
            "MAC_Aleatorio",
            "Fabricante_OUI",
            "Hostnames",
            "Servicos_Portas",
            "Evidencias",
            "Filtro_Wireshark",
        ]
    )
    for d in data.get("devices", []):
        writer.writerow(
            [
                d.get("category", ""),
                d.get("confidence", ""),
                d.get("ip", ""),
                d.get("mac", ""),
                "Sim" if d.get("mac_randomized") else "Nao",
                d.get("vendor_full", d.get("vendor_short", "")),
                "; ".join(d.get("hostnames", [])),
                "; ".join(d.get("services", [])),
                " | ".join(d.get("reasons", [])),
                d.get("wireshark_filter", ""),
            ]
        )
    return buf.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Campus Radar — Inventário de Computadores e Celulares na Rede"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("interfaces", help="Listar interfaces de rede locais ativas")

    p_scan = sub.add_parser("scan", help="Vasculhar sub-rede local autorizada (ARP-wake + ping + mDNS + SSDP + NetBIOS + OUI)")
    p_scan.add_argument("--cidr", default="auto", help="Sub-rede CIDR ou 'auto'")
    p_scan.add_argument("--no-ports", action="store_true", help="Desativar checagem leve de portas")
    p_scan.add_argument("--fast", action="store_true", help="Desativar ARP-wake/SSDP/NetBIOS profundos")
    p_scan.add_argument("--max-hosts", type=int, default=1024, help="Limite máximo de hosts")
    p_scan.add_argument("-o", "--output", default=str(RESULTS_PATH), help="Arquivo JSON de saída")

    p_pcap = sub.add_parser("pcap", help="Analisar captura .pcap/.pcapng passivamente via tshark")
    p_pcap.add_argument("file", help="Caminho para arquivo .pcap ou .pcapng")
    p_pcap.add_argument("-o", "--output", default=str(RESULTS_PATH), help="Arquivo JSON de saída")

    p_demo = sub.add_parser("demo", help="Gerar relatório demonstrativo")
    p_demo.add_argument("-o", "--output", default=str(RESULTS_PATH), help="Arquivo JSON de saída")

    args = parser.parse_args()

    if args.cmd == "interfaces":
        print(json.dumps(list_local_interfaces(), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "scan":
        res = scan_subnet(
            cidr=args.cidr,
            probe_ports=not args.no_ports,
            deep_mobile=not args.fast,
            max_hosts=args.max_hosts,
        )
        save_results(res, Path(args.output))
    elif args.cmd == "pcap":
        res = analyze_pcap(args.file)
        save_results(res, Path(args.output))
    elif args.cmd == "demo":
        res = generate_demo_dataset()
        save_results(res, Path(args.output))
    else:
        return 1

    s = res["summary"]
    print(
        f"Concluído! Total IPs: {s['total']} ({s['unique_devices']} únicos) | "
        f"Computadores: {s['computadores_unicos']} | "
        f"Celulares: {s['celulares_unicos']} (MAC aleatório: {s['mac_aleatorios']}) | "
        f"Infra: {s['infraestrutura']} | Outros: {s['outros']}"
    )
    print(f"Relatório salvo em: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
