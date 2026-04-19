# Migrating to Another Machine

這份 lab 原本在 WSL2 + systemd user + Docker 的環境上開發,要搬到新機器請照以下順序。

## 前置需求

- Linux 或 WSL2 with systemd
- Docker + Docker Compose v2
- Python 3.12+ (for the FastAPI backend)
- (WSL2 only, 若要用「在 Wireshark 打開」按鈕) WSLg + 已安裝的 Windows Wireshark

## 一次性設定

```bash
# 1. clone
git clone https://github.com/joechang1110/5g-lab.git
cd 5g-lab

# 2. 建 Python venv 並裝相依
python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements.txt

# 3. 建 docker external network
docker network create --subnet=172.28.0.0/16 oran-net || true

# 4. 開一開所有核心網 / RIC / SMO / UERANSIM
docker compose up -d
```

## 啟動 backend (systemd user service)

建 `~/.config/systemd/user/oran-lab.service`,內容:

```ini
[Unit]
Description=ORAN Lab Backend (FastAPI)
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=exec
WorkingDirectory=/絕對路徑/5g-lab/backend
Environment=DISPLAY=:0
Environment=WAYLAND_DISPLAY=wayland-0
ExecStart=/絕對路徑/5g-lab/backend/.venv/bin/uvicorn main:app --host 0.0.0.0 --port 8000
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

然後:
```bash
systemctl --user daemon-reload
systemctl --user enable --now oran-lab
# 不用登入也拉起:
sudo loginctl enable-linger $USER
```

開瀏覽器到 <http://localhost:8000/>。

## Lab 憑證 / 金鑰警告 ⚠️

`configs/a1/`、`configs/e2/`、`configs/r1/` 下的所有 `.key`、`.crt`、`token-secret` **都是公開的 demo 憑證**(含:

- `configs/a1/ca.key`, `server.key`, `client-valid.key`, `client-untrusted.key`, `token-secret`
- `configs/e2/ca.key`, `server.key`
- `configs/r1/ca.key`, `server.key`, `token-secret`

它們只用來保護本 lab 內部的 fake A1/E2/R1 endpoint,**絕對不能用在生產或任何真實網路**。要重新產生請:

```bash
rm configs/{a1,e2,r1}/*.key configs/{a1,e2,r1}/*.crt configs/{a1,e2,r1}/*.pem configs/{a1,e2,r1}/token-secret 2>/dev/null
# 然後重跑 git log 裡最後一次「Generate lab CA + server + client certs」那段的 openssl 命令
```

## 不會被 clone 帶過來的東西 (gitignore)

- `backend/.venv/` — 目標機自己建
- `evidence/` — lab 跑過的 TAICS §6.1 / TS 104 105 測試輸出
- `pcaps/` — 擷取的封包
- `state/mode.json`, `state/devices.json` — runtime 狀態,第一次跑 backend 會重建

若要帶過去舊的測試證據,另外 `rsync -a evidence/ 目標機:/path/5g-lab/evidence/`。

## 驗證搬機成功

```bash
curl -sS http://localhost:8000/api/status | head
docker compose ps | head
# 在 UI「合規測試」分頁跑 104105.o1.1 / 104105.a1.1 — 都應該 pass
```
