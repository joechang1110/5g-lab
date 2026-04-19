# O-RAN / 5G Lab

Reference architecture: `/home/user/o-ran-sc-diagram_092424a.png`

## Components

| Domain          | Technology            | Status in this scaffold                                      |
| --------------- | --------------------- | ------------------------------------------------------------ |
| 5G Core         | Open5GS 2.7.5         | Real images (`gradiant/open5gs:2.7.5`), full NF set          |
| gNB / UE        | UERANSIM 3.2.6        | Real image (`gradiant/ueransim:3.2.6`)                       |
| Near-RT RIC     | O-RAN SC (stable)     | **Placeholders** (python http.server serving mounted JSON). DBaaS is real `redis:7-alpine`. Swap `image:` in `compose/near-rt-ric.yml` for real `nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-*` tags once chosen. |
| Non-RT RIC      | O-RAN SC (stable)     | **Placeholders** (same pattern).                             |
| SMO / M&O       | O-RAN SC / ONAP       | **Placeholder**. Full ONAP is out of scope for a single host. |
| Control UI      | FastAPI + vanilla SPA | Real. Same-origin; FastAPI serves `/ui/*` static.            |

> **Why placeholders for RIC/SMO?** O-RAN SC RIC is distributed via Helm charts (`it/dep`), not an official docker compose. A compose port exists but breaks often across releases. The placeholders let the topology + config UI work today; swap in real images as you validate them.

## Bring everything up

```bash
cd /home/user/oran-lab
sudo docker compose pull
sudo docker compose up -d
```

Run the control UI (host-side, not dockerised yet):

```bash
cd /home/user/oran-lab/backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```

Then open <http://localhost:8000/>.

## Physical gNB replacement

`Mode` tab → set `gnb_mode = physical`, fill `N2 IP`. The backend will:

1. Update `state/mode.json`.
2. Rewrite `configs/open5gs/amf.yaml` so `amf.ngap.server[0].advertise` = your physical gNB's reachable IP.
3. `docker compose stop gnb ue` so the simulated pair does not interfere.

You must still restart the AMF container for the config reload (`RAN → restart` or per-service restart in the side panel).

## Packet capture / Wireshark

Each service in the side panel has a **📡** button that launches a `tcpdump` sidecar container sharing the target's network namespace (`--net=container:<name>`). Pcap files land in `oran-lab/pcaps/` and are listed in the **封包擷取** tab.

BPF presets provided: NGAP (SCTP 38412), GTP-U (UDP 2152), SBI HTTP/2 (TCP 7777), E2AP (SCTP 36421/22), F1-C (38472), E1 (38462), PFCP (8805), A1 (10000).

The **在 Wireshark 打開** button tries `C:\Program Files\Wireshark\Wireshark.exe` (WSL2 path) then Linux `wireshark` on `PATH`. If neither exists, the UI shows the pcap path so you can open it manually.

A Wireshark profile at `configs/wireshark/` configures HTTP/2 dissection on port 7777 and NGAP/E2AP/F1AP/E1AP decode-as entries — see `configs/wireshark/README.md` for install instructions. Without this profile, SBI traffic on 7777 will show as plain TCP and E2AP on non-default ports as plain SCTP.

## NSA (Non-Standalone) branch

A second independent path mirroring the Option-3x NSA topology:

```
   UE (srsue, EN-DC)  ── LTE-Uu ──  eNB (srsenb)  ── S1 ──  EPC (MME/SGW/HSS/PCRF, Open5GS)
                                       │
                                       X2 (optional, Phase-2: EN-DC to 5G gNB)
```

Compose domains: `epc` (5 containers) + `nsa-ran` (srsenb + srsue).

### Bring up

```bash
cd /home/user/oran-lab
docker compose up -d hss pcrf sgwc sgwu mme        # EPC first
docker compose up -d srsenb srsue-nsa              # then RAN
```

### Verify LTE attach

```bash
docker logs srsran-enb  | grep -iE 's1 setup|attach|rrc connection'
docker logs srsran-ue   | grep -iE 'nas connection|attach|tun_srsue'
docker exec srsran-ue ip addr show tun_srsue
```

Expected: `S1 Setup successful`, `Attach Accept`, `tun_srsue` allocated a 10.45.x.x from EPC.

### Subscriber

The same IMSI `001010000000001` works for both 5G SA and 4G EPC if the MongoDB `subscribers` document has both a `slice[]` (5G) and `pdn[]` (4G) entry. Use the Open5GS WebUI (<http://localhost:9999>) to verify APN `internet` exists.

### Phase-2: Activate EN-DC (NR SCell)

1. In `configs/srsran/rr.conf`, uncomment `nr_cell_list`.
2. In `configs/srsran/ue.conf`, set `[rat.nr] nof_carriers = 1`.
3. `docker compose restart srsenb srsue-nsa`.
4. Watch `srsran-enb` log for `SCG cell activation` / `NR SCG Addition`.

> **Real-world note**: srsRAN 4G's EN-DC over pure-ZMQ is notoriously finicky — band/ARFCN/PRB numerology must match exactly, and NR cell stacking over ZMQ shares the LTE base_srate which doesn't always suit NR SSB. Expect iteration if NR SCell addition fails.

### Current status (2026-04-18)

Verified working:
- EPC: MME ↔ HSS Diameter peered; SGW-C/SGW-U PFCP associated; MME S1-MME listening on 36412.
- srsenb: starts cleanly, opens ZMQ TX/RX, S1 Setup accepted by MME (`eNB-S1 accepted[172.28.0.40]` in `epc-mme` log).
- srsue: runs with ZMQ RF aligned to eNB's `base_srate=1.92e6` (6 PRB / 1.4 MHz bandwidth).

Not yet working, pending more PHY debug:
- srsue cell search — reaches `Attaching UE...` but does not acquire the LTE cell; `tun_srsue` never allocated; MME sees no InitialUEMessage.

Typical next debugging steps:
1. Raise srsue PHY log level: in `configs/srsran/ue.conf` set `[log] phy_level = debug` and watch `docker logs srsran-ue` for PSS/SSS correlation output.
2. Try 25 PRB (5 MHz) with `base_srate = 11.52e6` — community reports are mixed but some setups prefer 25 PRB over 6 PRB for ZMQ.
3. Verify ZMQ port connectivity from inside containers (`docker exec srsran-ue nc -vz 172.28.0.40 2000`).
4. Restart order sensitivity: some ZMQ PUB-SUB patterns require eNB started before UE connects; `--force-recreate` both and let them retry.

### Capture points

- `mme`: S1-MME SCTP 36412 — see NAS-EPS (Attach Request, Authentication, Security Mode) decoded by Wireshark.
- `sgwu`: S1-U GTP-U 2152 — user-plane.
- `srsenb`: all traffic; handy for watching LTE RRC messages on the S1 link.

## Layout

```
oran-lab/
├── docker-compose.yml          # includes compose/*.yml
├── compose/
│   ├── open5gs.yml             # 5G Core
│   ├── ueransim.yml            # gNB + UE
│   ├── near-rt-ric.yml         # placeholders
│   ├── non-rt-ric.yml          # placeholders
│   └── smo.yml                 # placeholder
├── configs/                    # editable via UI, mounted into containers
├── pcap-sidecar/Dockerfile     # alpine + tcpdump, built on first capture
├── pcaps/                      # capture output (gitignore candidate)
├── configs/wireshark/          # Wireshark profile (preferences + decode_as_entries)
├── backend/main.py             # FastAPI
├── frontend/{index.html,app.js,styles.css}
└── state/mode.json
```
