# Wireshark 5G / O-RAN Profile

Files in this directory form a Wireshark **profile** named `oran-lab`.
They tell Wireshark to dissect SBI HTTP/2 (port 7777), E2AP (SCTP 36421/36422),
F1AP (SCTP 38472), E1AP (SCTP 38462), and NGAP (SCTP 38412).

## Install

### On Windows (the typical WSL2 setup)

```
# From Windows PowerShell:
$prof = "$env:APPDATA\Wireshark\profiles\oran-lab"
mkdir $prof -Force
Copy-Item \\wsl$\Ubuntu\home\user\oran-lab\configs\wireshark\* $prof
```

Then in Wireshark: **Edit → Configuration Profiles → oran-lab**.

### On Linux (WSLg / native)

```bash
mkdir -p ~/.config/wireshark/profiles/oran-lab
cp /home/user/oran-lab/configs/wireshark/* ~/.config/wireshark/profiles/oran-lab/
```

## NAS-5GS decryption (optional)

Wireshark preferences → *Protocols → NAS-5GS → Try to decode user data encapsulated in NAS-5GS messages*.
For ciphered traffic you need K_AMF derived from K; enter via
*Protocols → NAS-5GS → K_gNB table* (not automated here).
