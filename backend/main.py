"""Backend for the O-RAN / 5G lab configuration UI."""
from __future__ import annotations

import asyncio
import fcntl
import json
import os
import pty
import re
import signal
import struct
import subprocess
import termios
import time
import uuid
from pathlib import Path

import yaml
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = ROOT / "configs"
STATE = ROOT / "state"
PCAPS = ROOT / "pcaps"
PCAP_SIDECAR = ROOT / "pcap-sidecar"
COMPOSE_FILE = ROOT / "docker-compose.yml"
PCAP_IMAGE = "oran-lab-tcpdump:latest"
PCAPS.mkdir(exist_ok=True)

TOPOLOGY_4G = {
    # LTE / EPC architecture for TS 33.401 testing: 2 eNBs + 1 UE + EPC.
    "nodes": [
        {"id": "epc", "label": "EPC (MME/HSS/SGW/PCRF)", "domain": "core",
         "x": 320, "y": 40, "w": 340, "h": 70,
         "services": ["mme", "hss", "pcrf", "sgwc", "sgwu", "mongo"]},
        {"id": "enb1", "label": "eNB #1 (srsRAN)", "domain": "ran",
         "x": 120, "y": 230, "w": 220, "h": 90, "services": ["srsenb"]},
        {"id": "enb2", "label": "eNB #2 (srsRAN)", "domain": "ran",
         "x": 640, "y": 230, "w": 220, "h": 90, "services": ["srsenb2"]},
        {"id": "ue", "label": "UE (srsUE)", "domain": "ue",
         "x": 380, "y": 420, "w": 220, "h": 80, "services": ["srsue"]},
    ],
    "edges": [
        {"from": "enb1", "to": "epc", "label": "S1-MME / S1-U"},
        {"from": "enb2", "to": "epc", "label": "S1-MME / S1-U"},
        {"from": "enb1", "to": "enb2", "label": "X2"},
        {"from": "ue", "to": "enb1", "label": "LTE-Uu"},
    ],
}

TOPOLOGY_5G = {
    # Two-gNB 5G SA architecture for TAICS TS-0035 6.1.x testing.
    # UERANSIM is a monolithic gNB (no CU/DU/RU split), so the O-RAN abstract
    # layers are collapsed into a single gNB box each. Xn link between gNB1/gNB2
    # enables §6.1.4 (Xn handover) and §6.1.5.3/6 (Xn confidentiality/integrity).
    "nodes": [
        {"id": "near-rt-ric", "label": "Near-RT RIC", "domain": "nrtric",
         "x": 40, "y": 40, "w": 220, "h": 70,
         "services": ["dbaas", "e2mgr", "e2term", "submgr", "rtmgr", "a1mediator", "a1policy", "e2dtls"]},
        {"id": "5g-core", "label": "5G Core (SA / SBA)", "domain": "core",
         "x": 360, "y": 40, "w": 240, "h": 70,
         "services": ["nrf", "amf", "smf", "upf", "ausf", "udm", "udr", "pcf", "bsf", "nssf", "webui", "mongo"]},
        {"id": "non-rt-ric", "label": "Non-RT RIC / SMO", "domain": "smo",
         "x": 700, "y": 40, "w": 220, "h": 70,
         "services": ["policymgmt", "ics", "rappcat", "smo", "smo-netconf", "r1"]},
        {"id": "gnb1", "label": "gNB #1 (UERANSIM)", "domain": "ran",
         "x": 120, "y": 230, "w": 220, "h": 90, "services": ["gnb"]},
        {"id": "gnb2", "label": "gNB #2 (UERANSIM)", "domain": "ran",
         "x": 620, "y": 230, "w": 220, "h": 90, "services": ["gnb2"]},
        {"id": "ue1", "label": "UE #1", "domain": "ue",
         "x": 120, "y": 420, "w": 220, "h": 80, "services": ["ue"]},
        {"id": "ue2", "label": "UE #2", "domain": "ue",
         "x": 620, "y": 420, "w": 220, "h": 80, "services": ["ue2"]},
    ],
    "edges": [
        {"from": "near-rt-ric", "to": "5g-core", "label": "A1"},
        {"from": "non-rt-ric", "to": "near-rt-ric", "label": "O1"},
        {"from": "non-rt-ric", "to": "5g-core", "label": "O1"},
        {"from": "near-rt-ric", "to": "gnb1", "label": "E2"},
        {"from": "near-rt-ric", "to": "gnb2", "label": "E2"},
        {"from": "5g-core", "to": "gnb1", "label": "N2/N3"},
        {"from": "5g-core", "to": "gnb2", "label": "N2/N3"},
        {"from": "gnb1", "to": "gnb2", "label": "Xn"},
        {"from": "ue1", "to": "gnb1", "label": "NR-Uu"},
        {"from": "ue2", "to": "gnb2", "label": "NR-Uu"},
    ],
}

COMPONENT_FILES = {
    "amf": CONFIGS / "open5gs" / "amf.yaml",
    "smf": CONFIGS / "open5gs" / "smf.yaml",
    "upf": CONFIGS / "open5gs" / "upf.yaml",
    "nrf": CONFIGS / "open5gs" / "nrf.yaml",
    "ausf": CONFIGS / "open5gs" / "ausf.yaml",
    "udm": CONFIGS / "open5gs" / "udm.yaml",
    "udr": CONFIGS / "open5gs" / "udr.yaml",
    "pcf": CONFIGS / "open5gs" / "pcf.yaml",
    "bsf": CONFIGS / "open5gs" / "bsf.yaml",
    "nssf": CONFIGS / "open5gs" / "nssf.yaml",
    "gnb": CONFIGS / "ueransim" / "gnb.yaml",
    "ue": CONFIGS / "ueransim" / "ue.yaml",
    "gnb2": CONFIGS / "ueransim" / "gnb2.yaml",
    "ue2": CONFIGS / "ueransim" / "ue2.yaml",
    "e2mgr": CONFIGS / "near-rt-ric" / "e2mgr.json",
    "e2term": CONFIGS / "near-rt-ric" / "e2term.json",
    "submgr": CONFIGS / "near-rt-ric" / "submgr.json",
    "rtmgr": CONFIGS / "near-rt-ric" / "rtmgr.json",
    "a1mediator": CONFIGS / "near-rt-ric" / "a1mediator.json",
    "policymgmt": CONFIGS / "non-rt-ric" / "policymgmt.json",
    "ics": CONFIGS / "non-rt-ric" / "ics.json",
    "rappcat": CONFIGS / "non-rt-ric" / "ranpm.json",
    "smo": CONFIGS / "smo" / "smo.json",
    # EPC
    "mme": CONFIGS / "epc" / "mme.yaml",
    "sgwc": CONFIGS / "epc" / "sgwc.yaml",
    "sgwu": CONFIGS / "epc" / "sgwu.yaml",
    "hss": CONFIGS / "epc" / "hss.yaml",
    "pcrf": CONFIGS / "epc" / "pcrf.yaml",
    # srsRAN
    "srsenb": CONFIGS / "srsran" / "enb.conf",
    "srsue-nsa": CONFIGS / "srsran" / "ue.conf",
}

COMPOSE_SERVICES = {
    "core": ["mongo", "nrf", "ausf", "udm", "udr", "pcf", "bsf", "nssf", "amf", "smf", "upf", "webui"],
    "ran": ["gnb", "ue", "gnb2", "ue2"],
    "nrtric": ["dbaas", "e2mgr", "e2term", "submgr", "rtmgr", "a1mediator", "a1policy", "e2dtls"],
    "smo": ["policymgmt", "ics", "rappcat", "smo", "smo-netconf", "r1"],
}

SERVICE_TO_CONTAINER = {
    "mongo": "o5gs-mongo", "nrf": "o5gs-nrf", "amf": "o5gs-amf", "smf": "o5gs-smf",
    "upf": "o5gs-upf", "ausf": "o5gs-ausf", "udm": "o5gs-udm", "udr": "o5gs-udr",
    "pcf": "o5gs-pcf", "bsf": "o5gs-bsf", "nssf": "o5gs-nssf", "webui": "o5gs-webui",
    "gnb": "ueransim-gnb", "ue": "ueransim-ue",
    "gnb2": "ueransim-gnb2", "ue2": "ueransim-ue2",
    "srsenb": "srsran-enb", "srsenb2": "srsran-enb2", "srsue": "srsran-ue",
    "mme": "epc-mme", "hss": "epc-hss", "pcrf": "epc-pcrf",
    "sgwc": "epc-sgwc", "sgwu": "epc-sgwu",
    "dbaas": "ric-dbaas", "e2mgr": "ric-e2mgr", "e2term": "ric-e2term",
    "submgr": "ric-submgr", "rtmgr": "ric-rtmgr", "a1mediator": "ric-a1mediator",
    "a1policy": "ric-a1policy", "e2dtls": "ric-e2dtls",
    "policymgmt": "nonrt-policymgmt", "ics": "nonrt-ics", "rappcat": "nonrt-rappcat",
    "smo": "smo", "smo-netconf": "smo-netconf", "r1": "nonrt-r1",
}

# Curated BPF presets for common 5G/O-RAN interfaces.
BPF_PRESETS = {
    "all": "",
    "NGAP (N2, SCTP 38412)": "sctp port 38412 or port 38412",
    "GTP-U (N3, UDP 2152)": "udp port 2152",
    "SBI HTTP/2 (7777)": "tcp port 7777",
    "E2AP (SCTP 36421/36422)": "sctp port 36421 or sctp port 36422 or port 36421 or port 36422",
    "F1-C (SCTP 38472)": "sctp port 38472 or port 38472",
    "E1 (SCTP 38462)": "sctp port 38462 or port 38462",
    "PFCP (N4, UDP 8805)": "udp port 8805",
    "A1 (HTTP 10000)": "tcp port 10000",
    "UERANSIM RLS (UDP 4997)": "udp port 4997 or udp port 4996 or udp port 4998",
    "Diameter / Mongo / other": "not port 22",
}

# Per-service hint: which protocols naturally traverse this container,
# plus a human-friendly note to explain capture expectations.
SERVICE_PROTOCOL_HINTS: dict[str, dict] = {
    "ue": {
        "protocols": ["UERANSIM RLS (UDP 4997)", "all"],
        "note": "UE↔gNB 走 UERANSIM RLS (UDP 4997) — 這是「模擬」空口，NAS/RRC 被包在 RLS payload 裡，Wireshark 沒有 RLS dissector 所以只會顯示為 UDP。要看解碼後的 NAS/NGAP 請改抓 amf 或 gnb。",
    },
    "gnb": {
        "protocols": ["NGAP (N2, SCTP 38412)", "GTP-U (N3, UDP 2152)", "UERANSIM RLS (UDP 4997)", "all"],
        "note": "gNB 同時有 N2 (NGAP→AMF) 與 N3 (GTP-U→UPF)；RLS 為對 UE 的模擬介面。",
    },
    "amf": {
        "protocols": ["NGAP (N2, SCTP 38412)", "SBI HTTP/2 (7777)", "all"],
        "note": "AMF 的 N2 信令 (NGAP) 可完整解碼 NAS-5GS；SBI 為 HTTP/2 需要 Wireshark 5G profile 才會把 port 7777 認成 HTTP/2。",
    },
    "smf": {
        "protocols": ["PFCP (N4, UDP 8805)", "SBI HTTP/2 (7777)", "all"],
        "note": "SMF↔UPF 走 PFCP (N4)；其餘為 SBI。",
    },
    "upf": {
        "protocols": ["GTP-U (N3, UDP 2152)", "PFCP (N4, UDP 8805)", "all"],
        "note": "UPF 有 N3 (GTP-U) 與 N4 (PFCP)；tunel 內的 UE 資料為 IPv4 payload。",
    },
    "nrf": {"protocols": ["SBI HTTP/2 (7777)", "all"], "note": "NRF 僅走 SBI。"},
    "ausf": {"protocols": ["SBI HTTP/2 (7777)", "all"], "note": "AUSF 僅走 SBI。"},
    "udm": {"protocols": ["SBI HTTP/2 (7777)", "all"], "note": "UDM 僅走 SBI。"},
    "udr": {"protocols": ["SBI HTTP/2 (7777)", "all"], "note": "UDR 僅走 SBI。"},
    "pcf": {"protocols": ["SBI HTTP/2 (7777)", "all"], "note": "PCF 僅走 SBI。"},
    "bsf": {"protocols": ["SBI HTTP/2 (7777)", "all"], "note": "BSF 僅走 SBI。"},
    "nssf": {"protocols": ["SBI HTTP/2 (7777)", "all"], "note": "NSSF 僅走 SBI。"},
    "webui": {"protocols": ["all"], "note": "WebUI 為管理平面 HTTP。"},
    "mongo": {"protocols": ["all"], "note": "MongoDB wire protocol，非 5G 協定。"},
    "e2mgr": {"protocols": ["E2AP (SCTP 36421/36422)", "all"], "note": "Placeholder。真實 E2Mgr 會走 E2AP+RMR。"},
    "e2term": {"protocols": ["E2AP (SCTP 36421/36422)", "all"], "note": "Placeholder。真實 E2Term 會接 gNB 的 E2 介面。"},
    "submgr": {"protocols": ["all"], "note": "Placeholder。真實 SubMgr 走 RMR。"},
    "rtmgr": {"protocols": ["all"], "note": "Placeholder。"},
    "a1mediator": {"protocols": ["A1 (HTTP 10000)", "all"], "note": "Placeholder。真實 A1 Mediator 收 Non-RT RIC 的 A1 政策。"},
    "dbaas": {"protocols": ["all"], "note": "Redis 標準協定。"},
    "policymgmt": {"protocols": ["A1 (HTTP 10000)", "all"], "note": "Placeholder Non-RT RIC policymgmt。"},
    "ics": {"protocols": ["all"], "note": "Placeholder ICS。"},
    "rappcat": {"protocols": ["all"], "note": "Placeholder rApp catalogue。"},
    "smo": {"protocols": ["all"], "note": "Placeholder SMO。"},
    # EPC (NSA)
    "mme": {"protocols": ["NGAP (N2, SCTP 38412)", "all"],
             "note": "MME: S1-MME 走 SCTP 36412（EPS NAS），S11 走 UDP 2123。注意 NGAP preset 是 38412 這裡用不到。"},
    "sgwc": {"protocols": ["PFCP (N4, UDP 8805)", "all"], "note": "SGW-C: S11 GTP-C + PFCP 8805。"},
    "sgwu": {"protocols": ["GTP-U (N3, UDP 2152)", "PFCP (N4, UDP 8805)", "all"], "note": "SGW-U: S1-U GTP-U + PFCP。"},
    "hss": {"protocols": ["all"], "note": "HSS: S6a Diameter port 3868。"},
    "pcrf": {"protocols": ["all"], "note": "PCRF: Gx Diameter 3868。"},
    # srsRAN (NSA)
    "srsenb": {"protocols": ["all"],
               "note": "srsenb: S1-MME (SCTP 36412) → MME, S1-U (GTP-U 2152) → SGW-U, 與 UE 之間的 RF 走 ZMQ (TCP 2000/2001)，不是真 LTE 空口。"},
    "srsue-nsa": {"protocols": ["all"],
                  "note": "srsue: ZMQ RF 連 srsenb。EPS NAS attach 後會建 tun_srsue；若啟用 NSA 才加 NR leg。"},
}

active_captures: dict[str, dict] = {}

app = FastAPI(title="O-RAN Lab Control API", version="0.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _load(path: Path):
    text = path.read_text()
    if path.suffix in (".yaml", ".yml"):
        return {"format": "yaml", "content": text, "parsed": yaml.safe_load(text)}
    if path.suffix == ".json":
        return {"format": "json", "content": text, "parsed": json.loads(text)}
    return {"format": "text", "content": text, "parsed": None}


def _compose(*args: str) -> subprocess.CompletedProcess:
    cmd = ["docker", "compose", "-f", str(COMPOSE_FILE), *args]
    return subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT))


def _docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True)


def _ensure_pcap_image():
    r = _docker("image", "inspect", PCAP_IMAGE)
    if r.returncode == 0:
        return
    build = _docker("build", "-t", PCAP_IMAGE, str(PCAP_SIDECAR))
    if build.returncode != 0:
        raise HTTPException(500, f"build tcpdump image failed: {build.stderr}")


@app.get("/api/topology")
def get_topology(env: str = "5g"):
    return TOPOLOGY_4G if env == "4g" else TOPOLOGY_5G


@app.get("/api/components")
def list_components():
    return sorted(COMPONENT_FILES.keys())


@app.get("/api/components/{name}/config")
def get_config(name: str):
    if name not in COMPONENT_FILES:
        raise HTTPException(404, f"unknown component {name}")
    path = COMPONENT_FILES[name]
    if not path.exists():
        raise HTTPException(404, f"config file missing: {path}")
    return {"component": name, "path": str(path.relative_to(ROOT)), **_load(path)}


class ConfigBody(BaseModel):
    parsed: dict | list | None = None
    content: str | None = None
    format: str | None = None


@app.put("/api/components/{name}/config")
def put_config(name: str, body: ConfigBody):
    if name not in COMPONENT_FILES:
        raise HTTPException(404, f"unknown component {name}")
    path = COMPONENT_FILES[name]
    data = body.model_dump()
    fmt = data.get("format") or ("yaml" if path.suffix in (".yaml", ".yml") else "json")
    if data.get("content") is not None:
        text = data["content"]
    elif data.get("parsed") is not None:
        if fmt == "yaml":
            text = yaml.safe_dump(data["parsed"], sort_keys=False, allow_unicode=True)
        else:
            text = json.dumps(data["parsed"], indent=2)
    else:
        raise HTTPException(400, "body must contain 'parsed' or 'content'")
    path.write_text(text)
    return {"status": "ok", "component": name}


def _resolve_container(name: str) -> str:
    """Accept either a service alias (e.g. 'amf') or a container name
    (e.g. 'o5gs-amf') and return the actual container name. Restrict to
    containers known to this lab to avoid exec on unrelated host containers."""
    valid = set(SERVICE_TO_CONTAINER.values())
    if name in SERVICE_TO_CONTAINER:
        return SERVICE_TO_CONTAINER[name]
    if name in valid:
        return name
    raise HTTPException(404, f"unknown container or service: {name}")


@app.get("/api/container/{name}/logs")
def container_logs(name: str, tail: int = 500, since: str = "10m"):
    container = _resolve_container(name)
    if not _container_running(container) and not _container_exists(container):
        raise HTTPException(409, f"container {container} does not exist")
    r = _docker("logs", "--tail", str(tail), "--since", since, container)
    if r.returncode != 0 and not (r.stdout or r.stderr):
        raise HTTPException(500, f"docker logs failed: {r.stderr.strip()}")
    return {
        "container": container,
        "tail": tail,
        "since": since,
        "logs": (r.stdout or "") + (r.stderr or ""),
    }


class ExecBody(BaseModel):
    cmd: str
    shell: str = "sh"
    timeout: int = 20


@app.websocket("/api/container/{name}/shell")
async def container_shell_ws(websocket: WebSocket, name: str, shell: str = "bash"):
    """Interactive TTY via WebSocket.

    Protocol:
      - server -> client: raw terminal bytes (text frames)
      - client -> server: JSON {"type":"input","data":"..."} or
                          JSON {"type":"resize","cols":N,"rows":N}
    """
    await websocket.accept()
    try:
        container = _resolve_container(name)
    except HTTPException as e:
        await websocket.send_text(f"\r\n[error] {e.detail}\r\n")
        await websocket.close()
        return
    if not _container_running(container):
        await websocket.send_text(f"\r\n[error] container {container} is not running\r\n")
        await websocket.close()
        return
    shell_bin = shell if shell in ("bash", "sh", "ash", "zsh") else "bash"

    pid, fd = pty.fork()
    if pid == 0:
        # Child: try requested shell, fall back to sh if image lacks it.
        os.execvp("docker", [
            "docker", "exec", "-it",
            "-e", "TERM=xterm-256color",
            container, shell_bin,
        ])
        os._exit(127)

    # Parent: make master fd non-blocking
    fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)
    loop = asyncio.get_event_loop()
    closed = asyncio.Event()

    def _on_readable():
        try:
            data = os.read(fd, 4096)
        except BlockingIOError:
            return
        except OSError:
            closed.set()
            return
        if not data:
            closed.set()
            return
        asyncio.create_task(_safe_send(data))

    async def _safe_send(data: bytes):
        try:
            await websocket.send_text(data.decode("utf-8", errors="replace"))
        except Exception:
            closed.set()

    loop.add_reader(fd, _on_readable)

    async def _ws_to_pty():
        try:
            while not closed.is_set():
                raw = await websocket.receive_text()
                try:
                    msg = json.loads(raw)
                except Exception:
                    msg = {"type": "input", "data": raw}
                t = msg.get("type")
                if t == "input":
                    os.write(fd, msg.get("data", "").encode("utf-8"))
                elif t == "resize":
                    cols = int(msg.get("cols", 80))
                    rows = int(msg.get("rows", 24))
                    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            closed.set()

    writer = asyncio.create_task(_ws_to_pty())
    try:
        await closed.wait()
    finally:
        loop.remove_reader(fd)
        writer.cancel()
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            await websocket.close()
        except Exception:
            pass


@app.post("/api/container/{name}/exec")
def container_exec(name: str, body: ExecBody):
    container = _resolve_container(name)
    cmd = (body.cmd or "").strip()
    if not cmd:
        raise HTTPException(400, "empty cmd")
    if not _container_running(container):
        raise HTTPException(409, f"container {container} is not running")
    shell = body.shell if body.shell in ("sh", "bash", "ash") else "sh"
    timeout = max(1, min(int(body.timeout), 120))
    try:
        r = subprocess.run(
            ["docker", "exec", container, shell, "-c", cmd],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(504, f"exec timed out after {timeout}s")
    except FileNotFoundError as e:
        raise HTTPException(500, f"docker not available: {e}")
    return {
        "container": container,
        "cmd": cmd,
        "shell": shell,
        "returncode": r.returncode,
        "stdout": r.stdout or "",
        "stderr": r.stderr or "",
    }


@app.get("/api/status")
def docker_status():
    proc = _compose("ps", "--format", "json")
    if proc.returncode != 0:
        return {"error": proc.stderr.strip(), "services": []}
    services = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            services.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return {"services": services}


class LifecycleBody(BaseModel):
    domain: str | None = None
    services: list[str] | None = None


@app.post("/api/lifecycle/{action}")
def lifecycle(action: str, body: LifecycleBody):
    if action not in {"up", "down", "restart", "pull"}:
        raise HTTPException(400, "action must be up|down|restart|pull")
    targets: list[str] = []
    if body.services:
        targets = body.services
    elif body.domain:
        targets = COMPOSE_SERVICES.get(body.domain, [])
        if not targets:
            raise HTTPException(400, f"unknown domain {body.domain}")
    if action == "up":
        args = ["up", "-d", *targets]
    elif action == "down":
        args = ["down", *targets] if targets else ["down"]
    elif action == "restart":
        args = ["restart", *targets]
    else:
        args = ["pull", *targets]
    proc = _compose(*args)
    return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


@app.get("/api/mode")
def get_mode():
    return json.loads((STATE / "mode.json").read_text())


class ModeBody(BaseModel):
    gnb_mode: str
    physical_gnb: dict | None = None


def _patch_amf_ngap_advertise(advertise_ip: str | None):
    """Surgically rewrite only the `ngap.server` block in amf.yaml, preserving string types."""
    path = COMPONENT_FILES["amf"]
    text = path.read_text()
    if advertise_ip:
        new_block = (
            "  ngap:\n"
            "    server:\n"
            "      - address: 0.0.0.0\n"
            f"        advertise: {advertise_ip}\n"
        )
    else:
        new_block = (
            "  ngap:\n"
            "    server:\n"
            "      - address: 0.0.0.0\n"
        )
    # Replace from `  ngap:` up to (but not including) the next top-level key under amf:
    patched, n = re.subn(
        r"  ngap:\n(?:    [^\n]*\n|      [^\n]*\n)+",
        new_block,
        text,
        count=1,
    )
    if n == 0:
        raise HTTPException(500, "could not locate ngap block in amf.yaml")
    path.write_text(patched)


@app.put("/api/mode")
def put_mode(body: ModeBody):
    if body.gnb_mode not in {"simulated", "physical"}:
        raise HTTPException(400, "gnb_mode must be simulated|physical")
    mode_path = STATE / "mode.json"
    current = json.loads(mode_path.read_text())
    current["gnb_mode"] = body.gnb_mode
    if body.physical_gnb:
        current["physical_gnb"] = {**current.get("physical_gnb", {}), **body.physical_gnb}
    mode_path.write_text(json.dumps(current, indent=2))

    if body.gnb_mode == "physical" and current["physical_gnb"].get("n2_ip"):
        _patch_amf_ngap_advertise(current["physical_gnb"]["n2_ip"])
        _compose("stop", "gnb", "ue")
    else:
        _patch_amf_ngap_advertise(None)
    return {"status": "ok", "mode": current}


# ----------------------------- packet capture -----------------------------
@app.get("/api/capture/targets")
def capture_targets():
    return {
        "services": [
            {"service": svc, "container": c, **SERVICE_PROTOCOL_HINTS.get(svc, {})}
            for svc, c in sorted(SERVICE_TO_CONTAINER.items())
        ],
        "bpf_presets": BPF_PRESETS,
    }


class CaptureStartBody(BaseModel):
    service: str
    bpf_filter: str | None = ""
    snaplen: int | None = 0


@app.post("/api/capture/start")
def capture_start(body: CaptureStartBody):
    if body.service not in SERVICE_TO_CONTAINER:
        raise HTTPException(400, f"unknown service {body.service}")
    container = SERVICE_TO_CONTAINER[body.service]
    inspect = _docker("inspect", "-f", "{{.State.Running}}", container)
    if inspect.returncode != 0 or inspect.stdout.strip() != "true":
        raise HTTPException(400, f"target container {container} is not running")
    _ensure_pcap_image()

    cid = f"cap-{body.service}-{int(time.time())}-{uuid.uuid4().hex[:5]}"
    pcap_name = f"{cid}.pcap"
    cmd = [
        "run", "-d",
        f"--net=container:{container}",
        "--name", cid,
        "-v", f"{PCAPS}:/pcaps",
        PCAP_IMAGE,
        "-i", "any", "-U", "-w", f"/pcaps/{pcap_name}",
        "-s", str(body.snaplen or 0),
    ]
    if body.bpf_filter:
        cmd.extend(body.bpf_filter.split())
    r = _docker(*cmd)
    if r.returncode != 0:
        raise HTTPException(500, f"capture start failed: {r.stderr}")
    active_captures[cid] = {
        "id": cid, "service": body.service, "container_attached": container,
        "pcap": pcap_name, "started": time.time(), "bpf": body.bpf_filter or "",
    }
    return active_captures[cid]


@app.post("/api/capture/stop/{cid}")
def capture_stop(cid: str):
    r = _docker("stop", "-t", "2", cid)
    if r.returncode != 0:
        # fall back to kill
        _docker("kill", cid)
    _docker("rm", "-f", cid)
    meta = active_captures.pop(cid, {"id": cid})
    pcap = PCAPS / f"{cid}.pcap"
    meta["size"] = pcap.stat().st_size if pcap.exists() else 0
    meta["stopped"] = time.time()
    return meta


@app.get("/api/capture/list")
def capture_list():
    files = []
    for p in sorted(PCAPS.glob("*.pcap"), key=lambda x: x.stat().st_mtime, reverse=True):
        st = p.stat()
        files.append({"id": p.stem, "name": p.name, "size": st.st_size, "mtime": st.st_mtime})
    return {"active": list(active_captures.values()), "files": files}


@app.get("/api/capture/{cid}/download")
def capture_download(cid: str):
    path = PCAPS / f"{cid}.pcap"
    if not path.exists():
        raise HTTPException(404, "pcap not found")
    return FileResponse(str(path), media_type="application/vnd.tcpdump.pcap", filename=path.name)


@app.post("/api/capture/{cid}/open")
def capture_open(cid: str):
    path = PCAPS / f"{cid}.pcap"
    if not path.exists():
        raise HTTPException(404, "pcap not found")
    # Try Windows Wireshark (WSL2), then Linux wireshark on PATH.
    candidates = [
        "/mnt/c/Program Files/Wireshark/Wireshark.exe",
        "/mnt/c/Program Files (x86)/Wireshark/Wireshark.exe",
    ]
    for wp in candidates:
        if Path(wp).exists():
            try:
                subprocess.Popen([wp, str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return {"status": "launched", "via": wp}
            except Exception as e:
                return {"status": "error", "detail": str(e)}
    # fallback: linux wireshark
    which = subprocess.run(["which", "wireshark"], capture_output=True, text=True)
    if which.returncode == 0 and which.stdout.strip():
        subprocess.Popen([which.stdout.strip(), str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"status": "launched", "via": which.stdout.strip()}
    return {"status": "no-wireshark", "path_on_host": str(path),
            "hint": "Install Wireshark on Windows or Linux, or download the pcap and open manually."}


@app.delete("/api/capture/{cid}")
def capture_delete(cid: str):
    path = PCAPS / f"{cid}.pcap"
    if path.exists():
        path.unlink()
    return {"status": "deleted", "id": cid}


@app.get("/api/capture/{cid}/decode")
def capture_decode(cid: str, detail: str = "summary"):
    """Run tshark on the pcap and return text.

    detail=summary → one line per packet (-n)
    detail=full    → full decoded tree (-V), head-limited to avoid huge payloads
    detail=phs     → Protocol Hierarchy Statistics
    """
    path = PCAPS / f"{cid}.pcap"
    if not path.exists():
        raise HTTPException(404, "pcap not found")
    which = subprocess.run(["which", "tshark"], capture_output=True, text=True)
    if which.returncode != 0:
        raise HTTPException(500, "tshark not installed on host")
    tshark = which.stdout.strip()
    # Force 5G-aware Decode-As + try to dissect inner NAS even when security header says ciphered
    # (needed because UERANSIM marks SMC Complete as header type 4 even under NEA0).
    decode_flags = [
        "-d", "tcp.port==7777,http2",
        "-d", "sctp.port==38412,ngap",
        "-d", "sctp.port==38472,f1ap",
        "-d", "sctp.port==38462,e1ap",
        "-d", "sctp.port==36421,e2ap",
        "-d", "sctp.port==36422,e2ap",
        "-o", "nas-5gs.null_decipher:TRUE",
    ]
    if detail == "phs":
        args = [tshark, "-r", str(path), "-q", "-z", "io,phs", *decode_flags]
    elif detail == "full":
        args = [tshark, "-r", str(path), "-V", "-O", "ngap,nas-5gs,http2,gtp,gtpv2,pfcp,e2ap,f1ap,e1ap", *decode_flags]
    else:
        args = [tshark, "-r", str(path), "-n", *decode_flags]
    proc = subprocess.run(args, capture_output=True, text=True, timeout=20)
    # truncate if enormous
    out = proc.stdout
    if len(out) > 400_000:
        out = out[:400_000] + "\n... (truncated)"
    return {"id": cid, "detail": detail, "stdout": out, "stderr": proc.stderr}


# ----------------------------- environment / DUT selection -----------------------------
DEVICES_STATE = STATE / "devices.json"


def _load_devices() -> dict:
    if not DEVICES_STATE.exists():
        return {}
    return json.loads(DEVICES_STATE.read_text())


def _save_devices(d: dict) -> None:
    DEVICES_STATE.write_text(json.dumps(d, indent=2, ensure_ascii=False))


def _container_running(name: str) -> bool:
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                       capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == "true"


def _container_exists(name: str) -> bool:
    r = subprocess.run(["docker", "inspect", "-f", "{{.Name}}", name],
                       capture_output=True, text=True)
    return r.returncode == 0


@app.get("/api/environment")
def get_environment():
    """Return full device state plus live container status for each device."""
    d = _load_devices()
    for env_key in ("4g", "5g"):
        for dev_id, dev in (d.get(env_key) or {}).items():
            cname = dev.get("container", "")
            dev["_container_running"] = _container_running(cname) if cname else False
            dev["_container_exists"] = _container_exists(cname) if cname else False
    return d


class EnvSelect(BaseModel):
    selected_env: str | None = None
    selected_dut: str | None = None


@app.put("/api/environment/select")
def put_env_select(body: EnvSelect):
    d = _load_devices()
    if body.selected_env in ("4g", "5g"):
        d["selected_env"] = body.selected_env
    if body.selected_dut in ("smallcell", "ue"):
        d["selected_dut"] = body.selected_dut
    _save_devices(d)
    return {"selected_env": d.get("selected_env"), "selected_dut": d.get("selected_dut")}


class DeviceUpdate(BaseModel):
    mode: str | None = None          # "simulated" | "physical"
    physical: dict | None = None     # per-kind config fields


@app.put("/api/environment/{env}/device/{dev_id}")
def put_device(env: str, dev_id: str, body: DeviceUpdate):
    if env not in ("4g", "5g"):
        raise HTTPException(400, "env must be 4g|5g")
    d = _load_devices()
    envd = d.get(env) or {}
    if dev_id not in envd:
        raise HTTPException(404, f"unknown device {env}/{dev_id}")
    dev = envd[dev_id]

    actions: list[str] = []

    if body.mode:
        if body.mode not in ("simulated", "physical"):
            raise HTTPException(400, "mode must be simulated|physical")
        old = dev["mode"]
        dev["mode"] = body.mode
        cname = dev.get("container", "")
        if body.mode == "physical" and cname and _container_running(cname):
            subprocess.run(["docker", "stop", "-t", "3", cname], capture_output=True)
            actions.append(f"stopped {cname}")
        elif body.mode == "simulated" and cname and _container_exists(cname) and not _container_running(cname):
            subprocess.run(["docker", "start", cname], capture_output=True)
            actions.append(f"started {cname}")
        elif old != body.mode:
            actions.append(f"mode set to {body.mode} (container unchanged)")

    if body.physical is not None:
        dev["physical"] = {**(dev.get("physical") or {}), **body.physical}
        actions.append("physical config updated")

    _save_devices(d)
    dev["_container_running"] = _container_running(dev.get("container", "")) if dev.get("container") else False
    return {"device": dev, "actions": actions}


@app.post("/api/environment/{env}/up")
def env_up(env: str):
    """Bring up an environment stack. 5g uses the main docker-compose.yml.
    4g requires explicit compose files (EPC + srsRAN) since they are not in
    the default include list."""
    if env == "5g":
        targets = ["mongo", "nrf", "ausf", "udm", "udr", "pcf", "bsf", "nssf",
                   "amf", "smf", "upf", "webui", "gnb", "gnb2", "ue", "ue2"]
        proc = _compose("up", "-d", *targets)
    elif env == "4g":
        # 4G stack (EPC + srsRAN) uses its own compose files. Don't include
        # the main docker-compose.yml — if we did, Docker Compose would treat
        # /home/user/oran-lab as the project dir, breaking the `../configs/*`
        # relative paths inside compose/epc.yml. mongo is already running in
        # the default project so we don't need to start it here.
        cmd = ["docker", "compose",
               "-f", str(ROOT / "compose" / "epc.yml"),
               "-f", str(ROOT / "compose" / "srsran.yml"),
               "-p", "oran-lab",
               "up", "-d", "hss", "pcrf", "sgwc", "sgwu", "mme",
               "srsenb", "srsenb2", "srsue"]
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT))
    else:
        raise HTTPException(400, "env must be 4g|5g")
    return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


@app.post("/api/environment/{env}/down")
def env_down(env: str):
    if env == "5g":
        proc = _compose("stop", "gnb", "gnb2", "ue", "ue2")
    elif env == "4g":
        cmd = ["docker", "stop", "srsran-ue", "srsran-enb", "srsran-enb2",
               "epc-mme", "epc-hss", "epc-pcrf", "epc-sgwc", "epc-sgwu"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
    else:
        raise HTTPException(400, "env must be 4g|5g")
    return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


# ----------------------------- compliance tests -----------------------------
import importlib
import sys

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests import catalog as test_catalog  # noqa: E402

EVIDENCE_ROOT = ROOT / "evidence"
EVIDENCE_ROOT.mkdir(exist_ok=True)


@app.get("/api/tests")
def list_tests():
    import tests.catalog as _cat
    importlib.reload(_cat)
    impl = {t["id"] for t in _cat.implemented()}
    items = []
    for t in _cat.CATALOG:
        items.append({**t, "implemented": t["id"] in impl})
    return {"tests": items}


@app.post("/api/tests/{test_id}/run")
def run_test(test_id: str):
    import tests.framework as _fw
    import tests.catalog as _cat
    importlib.reload(_fw)
    importlib.reload(_cat)
    entry = _cat.get(test_id)
    if not entry:
        raise HTTPException(404, f"unknown test {test_id}")
    if not entry.get("module"):
        raise HTTPException(400, f"test {test_id} not implemented yet (phase={entry.get('phase')})")

    # NGAP/S1 health preflight — auto-recover broken RAN before the test runs.
    preflight = None
    if entry.get("env") == "5g":
        preflight = _fw.ensure_5g_ran_healthy()

    try:
        mod = importlib.import_module(f"tests.{entry['module']}")
        importlib.reload(mod)
    except Exception as e:
        raise HTTPException(500, f"module load failed: {e}")
    try:
        result = mod.run()
    except Exception as e:
        raise HTTPException(500, f"test execution error: {e}")

    if preflight:
        result["preflight"] = preflight
    return result


@app.get("/api/tests/{test_id}/history")
def test_history(test_id: str):
    d = EVIDENCE_ROOT / test_id.replace(".", "_")
    if not d.exists():
        return {"test_id": test_id, "runs": []}
    runs = []
    for run_dir in sorted(d.iterdir(), reverse=True):
        if not run_dir.is_dir():
            continue
        v_path = run_dir / "verdict.json"
        if v_path.exists():
            try:
                v = json.loads(v_path.read_text())
                runs.append({
                    "timestamp": run_dir.name,
                    "status": v.get("status"),
                    "summary": v.get("summary"),
                    "evidence_dir": str(run_dir.relative_to(ROOT)),
                })
            except Exception:
                continue
    return {"test_id": test_id, "runs": runs}


@app.get("/api/tests/{test_id}/evidence/{timestamp}")
def test_evidence(test_id: str, timestamp: str):
    d = EVIDENCE_ROOT / test_id.replace(".", "_") / timestamp
    if not d.exists():
        raise HTTPException(404, "evidence run not found")
    files = []
    for p in sorted(d.iterdir()):
        if p.is_file():
            files.append({"name": p.name, "size": p.stat().st_size,
                          "url": f"/api/tests/{test_id}/evidence/{timestamp}/{p.name}"})
    v = {}
    v_path = d / "verdict.json"
    if v_path.exists():
        try:
            v = json.loads(v_path.read_text())
        except Exception:
            pass
    return {"test_id": test_id, "timestamp": timestamp, "files": files, "verdict": v}


@app.get("/api/tests/{test_id}/evidence/{timestamp}/{filename}")
def test_evidence_file(test_id: str, timestamp: str, filename: str):
    # prevent path traversal
    if "/" in filename or ".." in filename:
        raise HTTPException(400, "invalid filename")
    p = EVIDENCE_ROOT / test_id.replace(".", "_") / timestamp / filename
    if not p.exists():
        raise HTTPException(404, "file not found")
    return FileResponse(str(p), filename=p.name)


FRONTEND = ROOT / "frontend"
if FRONTEND.exists():
    app.mount("/ui", StaticFiles(directory=str(FRONTEND)), name="ui")


@app.get("/")
def root():
    index = FRONTEND / "index.html"
    if index.exists():
        return FileResponse(str(index))
    return {"service": "oran-lab-control", "version": app.version}
