"""Common helpers for TAICS TS-0035 §6.1 compliance tests.

Each test module exposes:
    META : dict   metadata (id, title, threat, reference, phase, description)
    run()         runs the test, writes evidence, returns a dict (API payload)
"""
from __future__ import annotations

import dataclasses
import json
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Optional

import yaml

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_ROOT = ROOT / "evidence"
PCAPS_DIR = ROOT / "pcaps"
PCAP_SIDECAR = ROOT / "pcap-sidecar"
PCAP_IMAGE = "oran-lab-tcpdump:latest"


def _docker(*args: str, timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _tshark(args: list[str], timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["tshark", *args], capture_output=True, text=True, timeout=timeout)


def _ensure_pcap_image() -> None:
    r = _docker("image", "inspect", PCAP_IMAGE)
    if r.returncode != 0:
        build = _docker("build", "-t", PCAP_IMAGE, str(PCAP_SIDECAR), timeout=180)
        if build.returncode != 0:
            raise RuntimeError(f"build tcpdump image failed: {build.stderr}")


@dataclasses.dataclass
class Verdict:
    status: str            # "pass" | "fail" | "inconclusive"
    summary: str
    findings: list[str] = dataclasses.field(default_factory=list)


class Evidence:
    """Per-run evidence directory at evidence/<test_id>/<timestamp>/."""

    def __init__(self, test_id: str):
        ts = time.strftime("%Y%m%d-%H%M%S")
        self.test_id = test_id
        self.timestamp = ts
        self.dir = EVIDENCE_ROOT / test_id.replace(".", "_") / ts
        self.dir.mkdir(parents=True, exist_ok=True)

    def save_text(self, name: str, content: str) -> Path:
        p = self.dir / name
        p.write_text(content)
        return p

    def save_json(self, name: str, obj) -> Path:
        return self.save_text(name, json.dumps(obj, indent=2, ensure_ascii=False))

    def copy(self, src: Path, name: Optional[str] = None) -> Path:
        dst = self.dir / (name or src.name)
        shutil.copy2(src, dst)
        return dst

    def write_verdict(self, v: Verdict, meta: dict) -> Path:
        return self.save_json("verdict.json", {
            "test_id": self.test_id,
            "timestamp": self.timestamp,
            "status": v.status,
            "summary": v.summary,
            "findings": v.findings,
            "meta": meta,
        })

    def relative(self) -> str:
        return str(self.dir.relative_to(ROOT))


class Capture:
    """Launch a tcpdump sidecar sharing the target container's netns."""

    def __init__(self, container: str, bpf: str = ""):
        self.container = container
        self.bpf = bpf
        self.cid: Optional[str] = None
        self.pcap_path: Optional[Path] = None

    def start(self) -> "Capture":
        _ensure_pcap_image()
        inspect = _docker("inspect", "-f", "{{.State.Running}}", self.container)
        if inspect.returncode != 0 or inspect.stdout.strip() != "true":
            raise RuntimeError(f"target container {self.container} is not running")
        self.cid = f"cap-{self.container}-{int(time.time())}-{uuid.uuid4().hex[:5]}"
        pcap_name = f"{self.cid}.pcap"
        cmd = ["run", "-d",
               f"--net=container:{self.container}",
               "--name", self.cid,
               "-v", f"{PCAPS_DIR}:/pcaps",
               PCAP_IMAGE,
               "-i", "any", "-U", "-w", f"/pcaps/{pcap_name}",
               "-s", "0"]
        if self.bpf:
            cmd.extend(self.bpf.split())
        r = _docker(*cmd)
        if r.returncode != 0:
            raise RuntimeError(f"capture start: {r.stderr}")
        self.pcap_path = PCAPS_DIR / pcap_name
        # Readiness guard: wait for tcpdump to log "listening on any" so we
        # know the raw socket is bound and packets flowing in will be caught.
        deadline = time.time() + 8
        listening = False
        while time.time() < deadline:
            out = _docker("logs", self.cid).stdout + _docker("logs", self.cid).stderr
            if "listening on" in out:
                listening = True
                break
            time.sleep(0.2)
        if not listening:
            # Fallback: file header check + longer buffer
            while time.time() < deadline + 3:
                if self.pcap_path.exists() and self.pcap_path.stat().st_size >= 24:
                    break
                time.sleep(0.2)
        # Extra buffer so first packets after this point are definitely caught.
        time.sleep(1.5)
        return self

    def packet_count(self) -> int:
        """Rough count of packets in the pcap via tshark -r ... -q -z io,stat,0."""
        if not self.pcap_path or not self.pcap_path.exists():
            return 0
        r = _tshark(["-r", str(self.pcap_path), "-q", "-z", "io,stat,0"], timeout=15)
        m = re.search(r"\|\s*(\d+)\s*\|", r.stdout)
        return int(m.group(1)) if m else 0

    def wait(self, seconds: float) -> None:
        time.sleep(seconds)

    def stop(self) -> Optional[Path]:
        if self.cid:
            _docker("stop", "-t", "2", self.cid)
            _docker("rm", "-f", self.cid)
        return self.pcap_path


DECODE_FLAGS = [
    "-d", "tcp.port==7777,http2",
    "-d", "sctp.port==38412,ngap",
    "-d", "sctp.port==38472,f1ap",
    "-d", "sctp.port==38462,e1ap",
    "-d", "sctp.port==36421,e2ap",
    "-d", "sctp.port==36422,e2ap",
    "-o", "nas-5gs.null_decipher:TRUE",
]


def tshark_decode(pcap: Path, full: bool = False, protocols: list[str] | None = None) -> str:
    if not pcap or not pcap.exists():
        return ""
    if full:
        protos = ",".join(protocols or ["ngap", "nas-5gs", "http2", "gtp", "pfcp"])
        args = ["-r", str(pcap), "-V", "-O", protos, *DECODE_FLAGS]
    else:
        args = ["-r", str(pcap), "-n", *DECODE_FLAGS]
    r = _tshark(args, timeout=60)
    return r.stdout or r.stderr or ""


def tshark_phs(pcap: Path) -> str:
    if not pcap or not pcap.exists():
        return ""
    r = _tshark(["-r", str(pcap), "-q", "-z", "io,phs", *DECODE_FLAGS], timeout=30)
    return r.stdout or r.stderr or ""


def docker_logs(container: str, since: str = "2m", tail: int = 500) -> str:
    r = _docker("logs", "--since", since, "--tail", str(tail), container)
    return (r.stdout or "") + (r.stderr or "")


def docker_restart(container: str) -> None:
    _docker("restart", container, timeout=20)


def wait_for_log(container: str, pattern: str, timeout: float = 30, since: str = "10s") -> bool:
    compiled = re.compile(pattern)
    end = time.time() + timeout
    while time.time() < end:
        if compiled.search(docker_logs(container, since=since, tail=300)):
            return True
        time.sleep(1)
    return False


def read_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text()) if path.exists() else {}


def render_report(meta: dict, v: Verdict, evidence_dir: str) -> str:
    lines = [
        f"# {meta.get('id','')} {meta.get('title','')}",
        "",
        f"- **Status**: `{v.status}`",
        f"- **Summary**: {v.summary}",
        f"- **Threat**: {meta.get('threat','')}",
        f"- **3GPP reference**: {meta.get('reference','')}",
        f"- **Evidence dir**: `{evidence_dir}`",
        "",
        "## Findings",
    ]
    for f in v.findings:
        lines.append(f"- {f}")
    lines.append("")
    lines.append("## Method")
    lines.append(meta.get("method", meta.get("description", "")))
    return "\n".join(lines)


def _container_running(name: str) -> bool:
    r = _docker("inspect", "-f", "{{.State.Running}}", name)
    return r.returncode == 0 and r.stdout.strip() == "true"


def _gnb_n2_established(container: str, amf_port: int = 38412) -> bool:
    """True iff the gNB container holds an ESTABLISHED SCTP assoc to AMF:port.

    Probes live kernel socket state (not logs), so it doesn't drift stale
    after fuzz-induced teardowns that happen outside the log lookback window.
    """
    r = _docker("exec", container, "ss", "-an", "-S", "state", "established")
    if r.returncode != 0:
        return False
    needle = f":{amf_port}"
    for line in (r.stdout or "").splitlines():
        if line.startswith(("State", "Recv-Q")) or line.startswith("`-"):
            continue
        if needle in line.split("Process")[0]:
            return True
    return False


def ensure_5g_ran_healthy(timeout_per_gnb: float = 25) -> dict:
    """Detect + recover from broken NGAP associations on UERANSIM gNBs.

    Called as a preflight before 5G tests that depend on live RAN activity.
    A gNB is considered unhealthy when it has no ESTABLISHED SCTP assoc to
    AMF:38412 — probed via `ss -an -S state established` inside the container.
    UERANSIM does not auto-retry NG Setup after AMF restart or fuzz-induced
    teardown, so the gNB needs a container restart to reconnect.

    Returns: {actions: {gnb1: <state>, gnb2: <state>}, healthy: bool, summary}
    """
    actions: dict[str, str] = {}
    gnbs = [("ueransim-gnb", "gnb1"), ("ueransim-gnb2", "gnb2")]

    for container, label in gnbs:
        if not _container_running(container):
            actions[label] = "not_running"
            continue

        if _gnb_n2_established(container):
            actions[label] = "healthy"
            continue

        docker_restart(container)
        deadline = time.time() + timeout_per_gnb
        recovered = False
        while time.time() < deadline:
            if _gnb_n2_established(container):
                recovered = True
                break
            time.sleep(1)
        actions[label] = "restarted" if recovered else "failed"

    healthy = all(v in ("healthy", "restarted") for v in actions.values())
    if healthy:
        summary = "RAN 健康: " + ", ".join(f"{k}={v}" for k, v in actions.items())
    else:
        summary = "RAN 異常: " + ", ".join(f"{k}={v}" for k, v in actions.items())
    return {"actions": actions, "healthy": healthy, "summary": summary}


def wait_for_reregister(ue_container: str = "ueransim-ue", timeout: float = 45) -> bool:
    docker_restart(ue_container)
    return wait_for_log(ue_container, r"Initial Registration is successful",
                        timeout=timeout, since="60s")


def check_esp(phs_text: str, summary_text: str, label: str, cleartext_proto: str) -> tuple[str, list[str]]:
    """Decide pass/fail for NDS/IP (IPsec ESP) on an interface.

    Returns (status, findings). `label` is what we're testing (N2, N3, Xn).
    `cleartext_proto` is the protocol name we'd see if *unprotected*
    (e.g. 'ngap', 'gtp', 'xnap').
    """
    findings: list[str] = []
    has_esp = bool(re.search(r"\besp\b", phs_text, flags=re.IGNORECASE))
    has_clear = (cleartext_proto.lower() in phs_text.lower()) or \
                (cleartext_proto.lower() in summary_text.lower())
    if has_esp and not has_clear:
        findings.append(f"✅ 觀察到 ESP (IPsec),未見明文 {cleartext_proto.upper()}")
        return "pass", findings
    if has_esp and has_clear:
        findings.append(f"⚠️ 同時見 ESP 與明文 {cleartext_proto.upper()},僅部分流量受保護")
        return "inconclusive", findings
    if has_clear:
        findings.append(f"❌ {label} 為明文 {cleartext_proto.upper()},無 IPsec — 不符 TS 33.501 §9")
        findings.append("本 lab 單主機 Docker 網路預設無 IPsec;生產環境需啟用 NDS/IP。")
        return "fail", findings
    findings.append(f"❓ PHS 既無 ESP 也無 {cleartext_proto.upper()} — 可能未擷取到 {label} 流量")
    return "inconclusive", findings


def fuzz_target(target_ip: str, target_port: int, count: int = 200,
                prefer_sctp: bool = True) -> tuple[int, str]:
    """Send `count` random-payload packets to (target_ip, target_port).

    Tries SCTP (IPPROTO_SCTP=132) first when prefer_sctp=True, falls back to UDP
    when SCTP socket creation fails (e.g. kernel without lksctp). Runs inside
    a throw-away alpine container on oran-net.
    """
    py = f"""
import socket, os, random, sys
sent = 0; errors = 0; sctp_ok = True
try:
    test = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)
    test.close()
except OSError:
    sctp_ok = False
target = ('{target_ip}', {target_port})
for i in range({count}):
    payload = os.urandom(random.randint(8, 512))
    done = False
    if {int(prefer_sctp)} and sctp_ok:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)
            s.settimeout(0.3)
            s.connect(target)
            s.send(payload)
            s.close()
            done = True
        except Exception:
            pass
    if not done:
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.sendto(payload, target)
            done = True
        except Exception as e:
            errors += 1
    if done:
        sent += 1
print(f'sent={{sent}} errors={{errors}} sctp={{sctp_ok}}')
"""
    r = subprocess.run(
        ["docker", "run", "--rm", "--network", "oran-net",
         "--cap-add=NET_RAW", "python:3.11-alpine", "python", "-c", py],
        capture_output=True, text=True, timeout=120,
    )
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def check_container_healthy(container: str) -> tuple[bool, str]:
    """Return (running, crash_trace_found)."""
    r = _docker("inspect", "-f", "{{.State.Running}}", container)
    running = r.returncode == 0 and r.stdout.strip() == "true"
    log = docker_logs(container, since="2m", tail=500)
    crash_trace = any(s in log.lower() for s in
                      ["segfault", "aborted", "assertion failed", "backtrace",
                       "signal 11", "signal 6", "core dumped"])
    return running, crash_trace


def finalize(meta: dict, verdict: Verdict, ev: Evidence) -> dict:
    ev.write_verdict(verdict, meta)
    ev.save_text("report.md", render_report(meta, verdict, ev.relative()))
    return {
        "test_id": meta["id"],
        "timestamp": ev.timestamp,
        "status": verdict.status,
        "summary": verdict.summary,
        "findings": verdict.findings,
        "evidence_dir": ev.relative(),
    }


# ---------------- O1 / NETCONF helpers (TS 104 105) ----------------
O1_HOST = "172.28.3.11"
O1_PORT = 830
O1_ADMIN = ("netconf", "netconf")
O1_READER = ("ro", "ro")


def netconf_connect(username: str, password: str, host: str = O1_HOST,
                    port: int = O1_PORT, timeout: int = 8):
    """Open a NETCONF-over-SSH session. Returns ncclient.manager.Manager."""
    from ncclient import manager
    return manager.connect(
        host=host, port=port, username=username, password=password,
        hostkey_verify=False, allow_agent=False, look_for_keys=False,
        timeout=timeout, device_params={"name": "default"},
    )


def netconf_port_open(host: str = O1_HOST, port: int = O1_PORT,
                      timeout: float = 2.0) -> bool:
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ---------------- A1 / TLS+mTLS+OAuth helpers (TS 104 105) ----------------
A1_HOST = "172.28.1.16"
A1_PORT = 9443
A1_CERTS = ROOT / "configs" / "a1"
A1_CA = A1_CERTS / "ca.crt"
A1_CLIENT_CRT = A1_CERTS / "client-valid.crt"
A1_CLIENT_KEY = A1_CERTS / "client-valid.key"
A1_CLIENT_UNTRUSTED_CRT = A1_CERTS / "client-untrusted.crt"
A1_CLIENT_UNTRUSTED_KEY = A1_CERTS / "client-untrusted.key"
A1_TOKEN_SECRET_FILE = A1_CERTS / "token-secret"


def _a1_secret() -> bytes:
    return A1_TOKEN_SECRET_FILE.read_bytes().strip()


def a1_mint_jwt(sub: str = "nonrt-ric", exp_delta: int = 300,
                alg: str = "HS256", tamper_sig: bool = False,
                secret: bytes | None = None) -> str:
    """Produce an HS256 JWT for the A1 endpoint. tamper_sig flips last byte."""
    import base64, hmac, hashlib, json, time as _t
    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    header = {"alg": alg, "typ": "JWT"}
    payload = {"sub": sub, "iat": int(_t.time()), "exp": int(_t.time()) + exp_delta}
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    key = secret if secret is not None else _a1_secret()
    sig = hmac.new(key, signing_input.encode(), hashlib.sha256).digest()
    if tamper_sig:
        sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])
    return f"{signing_input}.{b64(sig)}"


def a1_tls_context(min_version, max_version=None, use_client_cert: bool = True,
                   untrusted_client: bool = False):
    """Build an SSL client context for the A1 endpoint."""
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = min_version
    if max_version is not None:
        ctx.maximum_version = max_version
    ctx.load_verify_locations(str(A1_CA))
    ctx.check_hostname = False
    if use_client_cert:
        if untrusted_client:
            ctx.load_cert_chain(str(A1_CLIENT_UNTRUSTED_CRT), str(A1_CLIENT_UNTRUSTED_KEY))
        else:
            ctx.load_cert_chain(str(A1_CLIENT_CRT), str(A1_CLIENT_KEY))
    return ctx


def a1_request(path: str = "/A1-P/v2/policytypes", method: str = "GET",
               token: str | None = None, ctx=None, timeout: float = 5.0,
               host: str = A1_HOST, port: int = A1_PORT) -> tuple[int | None, str, str]:
    """Make an HTTPS request. Returns (status, body, error). status None iff error."""
    import http.client, ssl as _ssl
    if ctx is None:
        ctx = a1_tls_context(_ssl.TLSVersion.TLSv1_2)
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    try:
        c = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
        c.request(method, path, headers=headers)
        r = c.getresponse()
        body = r.read().decode("utf-8", errors="replace")
        c.close()
        return r.status, body, ""
    except Exception as e:
        return None, "", f"{type(e).__name__}: {e}"


def a1_port_open(host: str = A1_HOST, port: int = A1_PORT,
                 timeout: float = 2.0) -> bool:
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ---------------- R1 (Non-RT RIC framework) helpers ----------------
R1_HOST = "172.28.2.13"
R1_PORT = 8443
R1_CERTS = ROOT / "configs" / "r1"
R1_CA = R1_CERTS / "ca.crt"
R1_TOKEN_SECRET_FILE = R1_CERTS / "token-secret"


def _r1_secret() -> bytes:
    return R1_TOKEN_SECRET_FILE.read_bytes().strip()


def r1_mint_jwt(sub: str = "qos-rapp", exp_delta: int = 300,
                tamper_sig: bool = False, secret: bytes | None = None) -> str:
    import base64, hmac, hashlib, json, time as _t
    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": sub, "iat": int(_t.time()), "exp": int(_t.time()) + exp_delta}
    si = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    key = secret if secret is not None else _r1_secret()
    sig = hmac.new(key, si.encode(), hashlib.sha256).digest()
    if tamper_sig:
        sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])
    return f"{si}.{b64(sig)}"


def r1_tls_context(min_version, max_version=None):
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = min_version
    if max_version is not None:
        ctx.maximum_version = max_version
    ctx.load_verify_locations(str(R1_CA))
    ctx.check_hostname = False
    return ctx


def r1_request(path: str = "/r1/v1/rapps", method: str = "GET",
               token: str | None = None, ctx=None, timeout: float = 5.0,
               host: str = R1_HOST, port: int = R1_PORT) -> tuple[int | None, str, str]:
    import http.client, ssl as _ssl
    if ctx is None:
        ctx = r1_tls_context(_ssl.TLSVersion.TLSv1_2)
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    try:
        c = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
        c.request(method, path, headers=headers)
        r = c.getresponse()
        body = r.read().decode("utf-8", errors="replace")
        c.close()
        return r.status, body, ""
    except Exception as e:
        return None, "", f"{type(e).__name__}: {e}"


def r1_port_open(host: str = R1_HOST, port: int = R1_PORT,
                 timeout: float = 2.0) -> bool:
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ---------------- E2 (Near-RT RIC ↔ E2 Node) helpers ----------------
# Lab uses DTLS over UDP as a stand-in for the 3GPP/O-RAN SCTP+DTLS transport,
# since Python's stdlib ssl (3.12) lacks a DTLS client. The security property
# exercised (DTLS handshake, server auth, cert validation) is the same.
E2_HOST = "172.28.1.17"
E2_DTLS_PORT = 36421
E2_CERTS = ROOT / "configs" / "e2"
E2_CA = E2_CERTS / "ca.crt"


def e2_dtls_handshake(ca: Path | None = None, timeout: int = 6) -> tuple[bool, str]:
    """Shell out to openssl s_client -dtls1_2 to probe the DTLS endpoint.

    Returns (handshake_ok, captured_output). handshake_ok iff 'Verify return
    code: 0 (ok)' appears in output.
    """
    ca_path = str(ca or E2_CA)
    cmd = ["openssl", "s_client", "-dtls1_2",
           "-connect", f"{E2_HOST}:{E2_DTLS_PORT}",
           "-CAfile", ca_path, "-verify_return_error"]
    try:
        r = subprocess.run(cmd, input="Q\n", capture_output=True,
                           text=True, timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired as e:
        out = f"timeout: {e}"
    ok = "Verify return code: 0 (ok)" in out
    return ok, out[:4000]


def e2_plain_udp_probe(timeout: float = 2.0) -> tuple[bool, str]:
    """Send a plain UDP packet to the DTLS port; expect no valid DTLS reply.

    Returns (plaintext_rejected, description). plaintext_rejected is True
    when server does not echo / respond with app data (expected for DTLS).
    """
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(b"PLAINTEXT-E2AP-PROBE", (E2_HOST, E2_DTLS_PORT))
        try:
            data, _ = s.recvfrom(4096)
            if data.startswith(b"\x16"):  # DTLS record type Handshake
                return True, f"server replied with DTLS handshake ({len(data)}B) — plain data ignored"
            return False, f"server replied with plaintext data ({len(data)}B): {data[:40]!r}"
        except socket.timeout:
            return True, "no plaintext reply (server silently dropped non-DTLS)"
    finally:
        s.close()


def e2_port_open(host: str = E2_HOST, port: int = E2_DTLS_PORT) -> bool:
    """UDP port probe is not definitive, but we can at least check the
    container is running + binding via a docker inspect."""
    r = _docker("inspect", "-f", "{{.State.Running}}", "ric-e2dtls")
    return r.returncode == 0 and r.stdout.strip() == "true"
