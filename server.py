#!/usr/bin/env python3
"""
Servidor Web + Monitor de Tráfego em Tempo Real do Campus Radar.
Recursos em tempo real (SSE /api/stream):
  - Taxa de tráfego RX/TX (KB/s e pacotes/s) via /proc/net/dev a cada 1s
  - Captura de pacotes ao vivo via ./bin/tshark (quando dumpcap tem permissão),
    com contagem de protocolos, feed de pacotes e detecção passiva de celulares
    (DHCP hostname, mDNS, HTTP User-Agent, TLS SNI, ARP)
  - Monitoramento contínuo da tabela ARP (`ip neigh`) detectando entradas/saídas
    de dispositivos na rede em tempo real
  - Conexões ativas (`ss -tun`) e modo "Caçar Celulares" (ARP-wake + porta 62078 + SSDP + mDNS)
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import contextlib
import datetime as dt
import ipaddress
import json
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.routing import Route

import scanner

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"
TI_FILE = BASE_DIR / "ti.html"


class LiveTrafficMonitor:
    def __init__(self) -> None:
        self.running: bool = False
        self.interface: str = ""
        self.tshark_active: bool = False
        self.tshark_status: str = "Aguardando início"
        self.tshark_proc: asyncio.subprocess.Process | None = None
        self._sampler_task: asyncio.Task[None] | None = None
        self._tshark_task: asyncio.Task[None] | None = None

        self.history: collections.deque[dict[str, Any]] = collections.deque(maxlen=60)
        self.recent_packets: collections.deque[dict[str, Any]] = collections.deque(maxlen=80)
        self.events: collections.deque[dict[str, Any]] = collections.deque(maxlen=60)
        self.proto_counts: collections.Counter[str] = collections.Counter()
        self.known_arp: dict[str, str] = {}
        self.live_devices: dict[str, dict[str, Any]] = {}
        self.connections: list[dict[str, Any]] = []
        self.subscribers: set[asyncio.Queue[str]] = set()
        self._last_net_stats: dict[str, int] | None = None
        self._last_ts: float = 0.0
        self.total_captured_packets: int = 0

    def _add_event(self, level: str, text: str) -> None:
        ts = dt.datetime.now().strftime("%H:%M:%S")
        self.events.appendleft({"time": ts, "level": level, "text": text})

    def _broadcast(self, payload: dict[str, Any]) -> None:
        msg = f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
        dead: list[asyncio.Queue[str]] = []
        for q in self.subscribers:
            try:
                if q.full():
                    q.get_nowait()
                q.put_nowait(msg)
            except Exception:
                dead.append(q)
        for q in dead:
            self.subscribers.discard(q)

    def _sync_from_saved_results(self) -> None:
        if not scanner.RESULTS_PATH.exists():
            return
        try:
            data = json.loads(scanner.RESULTS_PATH.read_text(encoding="utf-8"))
            for dev in data.get("devices", []):
                ip = dev.get("ip", "")
                if ip:
                    self.live_devices[ip] = dev
                    if dev.get("mac"):
                        self.known_arp[ip] = dev["mac"]
        except Exception:
            pass

    async def start(self, interface: str = "") -> dict[str, Any]:
        if self.running and (not interface or interface == self.interface):
            return self.snapshot()

        await self.stop()
        ifaces = scanner.list_local_interfaces()
        if not interface:
            interface = ifaces[0]["interface"] if ifaces else "lo"
        self.interface = interface
        self.running = True
        self._last_net_stats = None
        self._last_ts = 0.0
        self.proto_counts.clear()
        self.total_captured_packets = 0
        self._sync_from_saved_results()
        self._add_event("info", f"Monitoramento em tempo real iniciado na interface {self.interface}")

        self._sampler_task = asyncio.create_task(self._sampler_loop())
        self._tshark_task = asyncio.create_task(self._tshark_loop())
        await asyncio.sleep(0.25)
        return self.snapshot()

    async def stop(self) -> dict[str, Any]:
        self.running = False
        self.tshark_active = False
        if self.tshark_proc and self.tshark_proc.returncode is None:
            try:
                self.tshark_proc.terminate()
                await asyncio.wait_for(self.tshark_proc.wait(), timeout=2.0)
            except Exception:
                try:
                    self.tshark_proc.kill()
                except Exception:
                    pass
        self.tshark_proc = None
        for task in (self._sampler_task, self._tshark_task):
            if task and not task.done():
                task.cancel()
        self._sampler_task = None
        self._tshark_task = None
        self.tshark_status = "Parado"
        self._add_event("info", "Monitoramento em tempo real pausado")
        self._broadcast(self.snapshot())
        return self.snapshot()

    async def _tshark_loop(self) -> None:
        tshark = str(scanner.TSHARK_BIN) if scanner.TSHARK_BIN.exists() else "tshark"
        fields = [
            "frame.time_relative",
            "_ws.col.Protocol",
            "eth.src",
            "ip.src",
            "ip.dst",
            "frame.len",
            "dhcp.option.hostname",
            "http.user_agent",
            "tls.handshake.extensions_server_name",
            "dns.qry.name",
            "_ws.col.Info",
        ]
        cmd = [
            tshark,
            "-l",
            "-n",
            "-i",
            self.interface,
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-E",
            "occurrence=f",
        ]
        for f in fields:
            cmd.extend(["-e", f])

        try:
            self.tshark_proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self.tshark_active = True
            self.tshark_status = f"Capturando pacotes ao vivo em {self.interface} (tshark)"
            self._add_event("ok", f"Captura de pacotes tshark ativa em {self.interface}")

            assert self.tshark_proc.stdout is not None
            while self.running:
                raw = await self.tshark_proc.stdout.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="ignore").rstrip("\r\n")
                if not line:
                    continue
                cols = line.split("\t")
                while len(cols) < len(fields):
                    cols.append("")
                (
                    _rel_t,
                    proto,
                    eth_src,
                    ip_src,
                    ip_dst,
                    frame_len,
                    dhcp_host,
                    http_ua,
                    tls_sni,
                    dns_qry,
                    info,
                ) = [c.strip() for c in cols[: len(fields)]]

                proto_name = proto or "OTHER"
                self.proto_counts[proto_name] += 1
                self.total_captured_packets += 1
                now_str = dt.datetime.now().strftime("%H:%M:%S")
                self.recent_packets.appendleft(
                    {
                        "time": now_str,
                        "proto": proto_name,
                        "src": ip_src or eth_src,
                        "dst": ip_dst or "broadcast",
                        "len": int(frame_len) if frame_len.isdigit() else 0,
                        "info": (tls_sni or dns_qry or dhcp_host or info)[:110],
                    }
                )
                self._ingest_passive_hint(eth_src, ip_src, dhcp_host, http_ua, dns_qry)

            stderr_text = ""
            if self.tshark_proc and self.tshark_proc.stderr:
                err_bytes = await self.tshark_proc.stderr.read()
                stderr_text = err_bytes.decode("utf-8", errors="ignore").strip()
            self.tshark_active = False
            if self.running:
                if "permission" in stderr_text.lower() or "permissão" in stderr_text.lower() or "couldn't run" in stderr_text.lower() or "not permitted" in stderr_text.lower():
                    self.tshark_status = "Sem permissão de captura raw (modo telemetria kernel + ARP/mDNS/SSDP ativo)"
                    self._add_event(
                        "warn",
                        "tshark sem cap_net_raw: operando em tempo real via kernel (/proc/net/dev + ARP + ss + ARP-wake). Para pacotes L2 completos, habilite setcap no dumpcap.",
                    )
                else:
                    self.tshark_status = f"tshark encerrado ({stderr_text[:90] or 'sem pacotes'})"
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            self.tshark_active = False
            self.tshark_status = f"Modo telemetria kernel ({exc})"

    def _ingest_passive_hint(self, mac_raw: str, ip_src: str, dhcp_host: str, http_ua: str, dns_qry: str) -> None:
        if not ip_src:
            return
        try:
            ip_obj = ipaddress.ip_address(ip_src)
            if not (ip_obj.is_private or ip_obj.is_link_local):
                return
        except ValueError:
            return

        mac = scanner.normalize_mac(mac_raw)
        existing = self.live_devices.get(ip_src)
        is_new = existing is None
        if existing is None:
            v_short, v_full = scanner.lookup_vendor(mac) if mac else ("Desconhecido", "Desconhecido")
            existing = {
                "ip": ip_src,
                "mac": mac,
                "vendor_short": v_short,
                "vendor_full": v_full,
                "hostnames": [],
                "services": [],
                "open_ports": [],
                "user_agents": [],
                "dhcp_vendor_classes": [],
                "is_gateway": ip_src.endswith(".1"),
                "is_local": False,
                "source": "live_tshark",
                "packets": 0,
                "bytes": 0,
                "ttl": None,
            }

        existing["packets"] = (existing.get("packets") or 0) + 1
        changed = is_new
        if dhcp_host and dhcp_host not in existing["hostnames"]:
            existing["hostnames"].append(dhcp_host)
            changed = True
        if http_ua and http_ua not in existing["user_agents"]:
            existing["user_agents"].append(http_ua)
            changed = True
        if dns_qry and ".local" in dns_qry and dns_qry not in existing["services"]:
            existing["services"].append(dns_qry)
            changed = True

        if changed:
            scanner.classify_device(existing)
            self.live_devices[ip_src] = existing
            if is_new:
                cat = existing.get("category", "outro")
                icon = "📱" if cat == "celular" else "💻" if cat == "computador" else "🌐"
                self._add_event(
                    "mobile" if cat == "celular" else "ok",
                    f"{icon} Novo dispositivo detectado (passivo): {ip_src} ({existing.get('vendor_short')})",
                )

    async def _sampler_loop(self) -> None:
        tick = 0
        try:
            while self.running:
                tick += 1
                now = time.monotonic()
                stats_map = await asyncio.to_thread(scanner.read_net_dev_stats, self.interface)
                cur = stats_map.get(self.interface)
                rx_kbps = 0.0
                tx_kbps = 0.0
                rx_pps = 0.0
                tx_pps = 0.0

                if cur and self._last_net_stats and self._last_ts > 0:
                    dt_s = max(0.2, now - self._last_ts)
                    rx_kbps = max(0.0, (cur["rx_bytes"] - self._last_net_stats["rx_bytes"]) / 1024.0 / dt_s)
                    tx_kbps = max(0.0, (cur["tx_bytes"] - self._last_net_stats["tx_bytes"]) / 1024.0 / dt_s)
                    rx_pps = max(0.0, (cur["rx_packets"] - self._last_net_stats["rx_packets"]) / dt_s)
                    tx_pps = max(0.0, (cur["tx_packets"] - self._last_net_stats["tx_packets"]) / dt_s)

                if cur:
                    self._last_net_stats = cur
                    self._last_ts = now

                self.history.append(
                    {
                        "time": dt.datetime.now().strftime("%H:%M:%S"),
                        "rx_kbps": round(rx_kbps, 2),
                        "tx_kbps": round(tx_kbps, 2),
                        "rx_pps": round(rx_pps, 1),
                        "tx_pps": round(tx_pps, 1),
                    }
                )

                # A cada 2s verificar tabela ARP e conexões ativas
                if tick % 2 == 1:
                    arp_now = await asyncio.to_thread(scanner.read_arp_table)
                    for ip_str, info in arp_now.items():
                        mac = info.get("mac", "")
                        if not mac:
                            continue
                        prev_mac = self.known_arp.get(ip_str)
                        if prev_mac != mac:
                            self.known_arp[ip_str] = mac
                            v_short, v_full = scanner.lookup_vendor(mac)
                            dev = self.live_devices.get(ip_str) or {
                                "ip": ip_str,
                                "mac": mac,
                                "vendor_short": v_short,
                                "vendor_full": v_full,
                                "hostnames": [],
                                "services": [],
                                "open_ports": [],
                                "user_agents": [],
                                "dhcp_vendor_classes": [],
                                "is_gateway": ip_str.endswith(".1"),
                                "is_local": False,
                                "source": "live_arp",
                                "packets": None,
                                "bytes": None,
                                "ttl": None,
                            }
                            dev["mac"] = mac
                            dev["vendor_short"] = v_short
                            dev["vendor_full"] = v_full
                            scanner.classify_device(dev)
                            self.live_devices[ip_str] = dev
                            cat = dev.get("category", "outro")
                            icon = "📱" if cat == "celular" else "💻" if cat == "computador" else "🌐"
                            self._add_event(
                                "mobile" if cat == "celular" else "ok",
                                f"{icon} ARP detectado: {ip_str} ({mac} • {v_short}) → {cat}",
                            )

                    self.connections = await asyncio.to_thread(scanner.read_active_connections, 35)

                    # Quando tshark não tem permissão raw, alimentamos distribuição de protocolos via ss + ARP
                    if not self.tshark_active and self.connections:
                        c = collections.Counter()
                        for conn in self.connections:
                            proto = conn["proto"]
                            peer = conn["peer"]
                            if peer.endswith(":443"):
                                c["HTTPS/TLS"] += 1
                            elif peer.endswith(":80"):
                                c["HTTP"] += 1
                            elif peer.endswith(":53"):
                                c["DNS"] += 1
                            elif peer.endswith(":5353"):
                                c["mDNS"] += 1
                            elif peer.endswith(":22"):
                                c["SSH"] += 1
                            else:
                                c[proto] += 1
                        c["ARP/Neighbors"] = len(arp_now)
                        self.proto_counts = c

                self._broadcast(self.snapshot())
                await asyncio.sleep(1.0)
        except asyncio.CancelledError:
            pass

    def merge_scan_result(self, data: dict[str, Any]) -> None:
        for dev in data.get("devices", []):
            ip = dev.get("ip", "")
            if ip:
                self.live_devices[ip] = dev
                if dev.get("mac"):
                    self.known_arp[ip] = dev["mac"]
        s = data.get("summary", {})
        self._add_event(
            "ok",
            f"Varredura atualizada: {s.get('computadores_unicos', s.get('computadores', 0))} PCs, "
            f"{s.get('celulares_unicos', s.get('celulares', 0))} celulares ({s.get('total', 0)} IPs)",
        )
        self._broadcast(self.snapshot())

    def snapshot(self) -> dict[str, Any]:
        latest = self.history[-1] if self.history else {"time": "--:--:--", "rx_kbps": 0, "tx_kbps": 0, "rx_pps": 0, "tx_pps": 0}
        top_protos = [{"proto": k, "count": v} for k, v in self.proto_counts.most_common(8)]
        live_summary = scanner.build_summary(
            list(self.live_devices.values()),
            {"mode": "live", "interface": self.interface, "timestamp": dt.datetime.now().isoformat()},
        )["summary"] if self.live_devices else None

        return {
            "running": self.running,
            "interface": self.interface,
            "tshark_active": self.tshark_active,
            "tshark_status": self.tshark_status,
            "total_captured_packets": self.total_captured_packets,
            "latest": latest,
            "history": list(self.history),
            "protocols": top_protos,
            "recent_packets": list(self.recent_packets)[:30],
            "connections": self.connections[:25],
            "events": list(self.events)[:30],
            "live_summary": live_summary,
        }


monitor = LiveTrafficMonitor()


async def homepage(request: Request) -> Response:
    return FileResponse(INDEX_FILE, media_type="text/html; charset=utf-8")


async def ti_page(request: Request) -> Response:
    return FileResponse(TI_FILE, media_type="text/html; charset=utf-8")


async def api_interfaces(request: Request) -> JSONResponse:
    return JSONResponse({"interfaces": scanner.list_local_interfaces()})


async def api_results(request: Request) -> JSONResponse:
    if scanner.RESULTS_PATH.exists():
        try:
            data = json.loads(scanner.RESULTS_PATH.read_text(encoding="utf-8"))
            return JSONResponse(data)
        except Exception:
            pass
    return JSONResponse({"empty": True})


async def api_demo(request: Request) -> JSONResponse:
    data = scanner.generate_demo_dataset()
    scanner.save_results(data)
    monitor.merge_scan_result(data)
    return JSONResponse(data)


async def api_scan(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        body = {}
    cidr = str(body.get("cidr", "auto")).strip() or "auto"
    probe_ports = bool(body.get("probe_ports", True))
    deep_mobile = bool(body.get("deep_mobile", True))
    max_hosts = max(16, min(int(body.get("max_hosts", 1024)), 4096))

    try:
        data = await asyncio.to_thread(
            scanner.scan_subnet,
            cidr=cidr,
            probe_ports=probe_ports,
            deep_mobile=deep_mobile,
            max_hosts=max_hosts,
        )
        scanner.save_results(data)
        monitor.merge_scan_result(data)
        return JSONResponse(data)
    except ValueError as exc:
        return JSONResponse({"error": f"CIDR inválido: {exc}"}, status_code=400)
    except Exception as exc:
        return JSONResponse({"error": f"Falha na varredura: {exc}"}, status_code=500)


async def api_live_start(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        body = {}
    iface = str(body.get("interface", "")).strip()
    snap = await monitor.start(iface)
    return JSONResponse(snap)


async def api_live_stop(request: Request) -> JSONResponse:
    snap = await monitor.stop()
    return JSONResponse(snap)


async def api_live_status(request: Request) -> JSONResponse:
    return JSONResponse(monitor.snapshot())


async def api_stream(request: Request) -> StreamingResponse:
    queue: asyncio.Queue[str] = asyncio.Queue(maxsize=10)
    monitor.subscribers.add(queue)

    async def event_gen():
        try:
            yield f"data: {json.dumps(monitor.snapshot(), ensure_ascii=False)}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield msg
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            monitor.subscribers.discard(queue)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


async def api_analyze_pcap(request: Request) -> JSONResponse:
    content_type = request.headers.get("content-type", "")
    tmp_path: Path | None = None
    try:
        if "multipart/form-data" in content_type:
            form = await request.form()
            upload = form.get("file")
            if upload is None or not hasattr(upload, "read"):
                return JSONResponse({"error": "Envie um arquivo .pcap ou .pcapng no campo 'file'."}, status_code=400)
            filename = getattr(upload, "filename", "capture.pcapng") or "capture.pcapng"
            suffix = Path(filename).suffix or ".pcapng"
            raw = await upload.read()
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tf:
                tf.write(raw)
                tmp_path = Path(tf.name)
            data = await asyncio.to_thread(scanner.analyze_pcap, tmp_path)
            data["meta"]["pcap_file"] = filename
            scanner.save_results(data)
            monitor.merge_scan_result(data)
            return JSONResponse(data)
        else:
            body = await request.json()
            pcap_path = str(body.get("path", "")).strip()
            if not pcap_path:
                return JSONResponse({"error": "Informe o caminho do arquivo .pcap/.pcapng."}, status_code=400)
            data = await asyncio.to_thread(scanner.analyze_pcap, pcap_path)
            scanner.save_results(data)
            monitor.merge_scan_result(data)
            return JSONResponse(data)
    except FileNotFoundError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    except Exception as exc:
        return JSONResponse({"error": f"Erro ao analisar PCAP: {exc}"}, status_code=500)
    finally:
        if tmp_path and tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass


async def api_export_csv(request: Request) -> Response:
    if not scanner.RESULTS_PATH.exists():
        return PlainTextResponse("Nenhum relatório disponível para exportar.", status_code=404)
    data = json.loads(scanner.RESULTS_PATH.read_text(encoding="utf-8"))
    csv_text = scanner.export_csv_text(data)
    return Response(
        content=csv_text.encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="inventario_rede.csv"'},
    )


@contextlib.asynccontextmanager
async def lifespan(app: Starlette):
    await monitor.start()
    try:
        yield
    finally:
        await monitor.stop()


app = Starlette(
    routes=[
        Route("/", homepage, methods=["GET"]),
        Route("/index.html", homepage, methods=["GET"]),
        Route("/ti", ti_page, methods=["GET"]),
        Route("/ti.html", ti_page, methods=["GET"]),
        Route("/api/interfaces", api_interfaces, methods=["GET"]),
        Route("/api/results", api_results, methods=["GET"]),
        Route("/api/demo", api_demo, methods=["GET"]),
        Route("/api/scan", api_scan, methods=["POST"]),
        Route("/api/live/start", api_live_start, methods=["POST"]),
        Route("/api/live/stop", api_live_stop, methods=["POST"]),
        Route("/api/live/status", api_live_status, methods=["GET"]),
        Route("/api/stream", api_stream, methods=["GET"]),
        Route("/api/analyze-pcap", api_analyze_pcap, methods=["POST"]),
        Route("/api/export/csv", api_export_csv, methods=["GET"]),
    ],
    lifespan=lifespan,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Servidor web + monitor em tempo real do Campus Radar")
    parser.add_argument("--host", default="127.0.0.1", help="Endereço de bind (padrão: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Porta HTTP (padrão: 8765)")
    args = parser.parse_args()
    print(f"\n  Campus Radar (Modo Leigo): http://{args.host}:{args.port}", flush=True)
    print(f"  Campus Radar (Modo TI)   : http://{args.host}:{args.port}/ti\n", flush=True)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
