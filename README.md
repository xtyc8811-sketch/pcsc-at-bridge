# pcsc-at-bridge

> Production-Grade PC/SC Smart Card to AT Virtual Modem Bridge

`pcsc-at-bridge` creates a virtual AT serial modem device (e.g. `/dev/ttyUSB9`) backed by a hardware PC/SC smart card reader (such as the AK9563 / Alcor smart card controller). It emulates a standard cellular modem's AT command interface for SIM / USIM / eUICC operations, allowing applications like **VoHive**, LPA tools, and SIM management utilities to communicate directly with physical smart cards over virtual serial ports.

---

## 🌟 Key Features

- **Standards Compliant**:
  - **ETSI TS 102 221**: Logical channel management (channels 0–19 with extended CLA encoding).
  - **3GPP TS 27.007 & TS 31.102**: SIM/USIM commands, GSM 03.38 SPN decoding with escape table, structured `EF_SMSP` parsing, and standard `+CME ERROR` semantics.
  - **PC/SC Lite C ABI**: ARM64 32-bit aligned type assertions with direct C dynamic library bindings.
- **Robust Transaction & Lease Management**:
  - Automatic `SCardBeginTransaction` & `SCardEndTransaction` lease enforcement (30s deadline) to prevent orphaned channel locks.
  - Exponential backoff auto-reconnection for card reset and reader hotplug events.
- **High-Performance PTY Broker**:
  - Non-blocking master/slave pseudo-terminal (PTY) I/O loop with write buffering.
  - Automatic symlink generation (`/dev/ttyUSB9`).

---

## 📡 Supported AT Commands

| Command | Description |
| :--- | :--- |
| `AT+CCHO` | Open logical channel to a specific Application ID (AID) |
| `AT+CGLA` | Transmit Generic APDU on a logical channel |
| `AT+CCHC` | Close logical channel |
| `AT+CSIM` | Transmit Generic APDU (USIM EAP-AKA authentication support) |
| `AT+CRSM` | Restricted SIM Access (`EF_IMSI`, `EF_AD`, `EF_SPN`, `EF_ICCID`) |
| `AT+CSCA` | Query / Set SMS Center Address (SMSC) |
| `AT+CIMI` / `AT+QINISTAT` | Query IMSI identity |
| `AT+QCCID` / `AT+CCID` | Query ICCID identity |
| `AT+CPIN?` | SIM card status PIN ready check |
| `AT+COPS?` | Dynamic operator name resolution (SPN & MCC/MNC matching) |
| `AT+CMEE` | Extended error reporting configuration |
| `AT+CSQ`, `AT+CREG`, `AT+CFUN` | Standard modem status and registration stubs |

---

## 📦 Requirements

- **Operating System**: Linux (OpenWrt, Debian, Ubuntu, etc. on ARM64 / x86_64)
- **Python**: Python 3.7+
- **System Dependencies**:
  - `pcscd` (PC/SC Daemon)
  - `libpcsclite.so.1` (PC/SC Lite library)
  - Supported USB smart card reader (e.g. AK9563, Alcor)

### Installing Dependencies

#### On Debian / Ubuntu:
```bash
sudo apt-get update
sudo apt-get install -y pcscd libpcsclite1 python3
```

#### On OpenWrt:
```bash
opkg update
opkg install pcscd libpcsclite python3
```

---

## 🚀 Usage

1. **Start the PC/SC daemon**:
   ```bash
   sudo systemctl start pcscd   # Debian/Ubuntu
   # or
   /etc/init.d/pcscd start       # OpenWrt
   ```

2. **Run the Bridge**:
   ```bash
   sudo python3 pcsc_at_bridge.py
   ```

3. **Output**:
   ```text
   AK9563 Production Bridge Active: /dev/pts/1 -> /dev/ttyUSB9
   ```

4. **Connect Application**:
   Point your application (e.g. VoHive, minicom, or LPA tools) to `/dev/ttyUSB9` at any baud rate.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
