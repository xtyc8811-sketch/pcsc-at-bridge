#!/usr/bin/env python3
"""
AK9563 Production-Grade PC/SC to AT Virtual Modem Bridge
Compliant with:
- PC/SC Lite C ABI (ARM64 32-bit aligned types & strict structure assertions)
- ETSI TS 102 221 (Logical channels 0..19 extended CLA encoding)
- 3GPP TS 27.007 & TS 31.102 (GSM 03.38 SPN with ESC table, structured EF_SMSP, precise CME error semantics)
- Non-idempotent mutation safety & CCHO-CCHC transaction lease management
- Non-blocking PTY master I/O with write queues and bounded framing
"""
import os
import pty
import tty
import fcntl
import select
import sys
import time
import re
import ctypes
from ctypes import (
    c_uint32, c_int32, c_ubyte, c_void_p, c_char_p,
    POINTER, byref, create_string_buffer, sizeof
)

# ----------------- 1. PC/SC Types & ABI Assertions -----------------
DWORD = c_uint32
LONG = c_int32
SCARDCONTEXT = c_int32
SCARDHANDLE = c_int32

SCARD_SCOPE_SYSTEM = 2
SCARD_SHARE_SHARED = 2
SCARD_PROTOCOL_T0 = 1
SCARD_PROTOCOL_T1 = 2
SCARD_PROTOCOL_TX = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1
SCARD_LEAVE_CARD = 0
SCARD_RESET_CARD = 1
SCARD_UNPOWER_CARD = 2

SCARD_S_SUCCESS = 0
SCARD_E_NO_SMARTCARD = 0x8010000C
SCARD_W_RESET_CARD = 0x80100068
SCARD_W_REMOVED_CARD = 0x80100069
SCARD_E_INVALID_HANDLE = 0x80100003
SCARD_E_SERVICE_STOPPED = 0x8010001E

RECOVERABLE_SESSION_ERRORS = {
    SCARD_E_NO_SMARTCARD,
    SCARD_W_RESET_CARD,
    SCARD_W_REMOVED_CARD,
    SCARD_E_INVALID_HANDLE,
    SCARD_E_SERVICE_STOPPED,
}

class SCARD_IO_REQUEST(ctypes.Structure):
    _fields_ = [
        ("dwProtocol", DWORD),
        ("cbPciLength", DWORD),
    ]

# ABI Alignment Verification
assert sizeof(SCARD_IO_REQUEST) == 8, f"SCARD_IO_REQUEST size is {sizeof(SCARD_IO_REQUEST)}, expected 8"
assert SCARD_IO_REQUEST.cbPciLength.offset == 4, f"cbPciLength offset is {SCARD_IO_REQUEST.cbPciLength.offset}, expected 4"

class SCARD_READERSTATE(ctypes.Structure):
    _fields_ = [
        ("szReader", c_char_p),
        ("pvUserData", c_void_p),
        ("dwCurrentState", DWORD),
        ("dwEventState", DWORD),
        ("cbAtr", DWORD),
        ("rgbAtr", c_ubyte * 36),
    ]

# ----------------- 2. GSM 03.38 & SPN Decoding Helpers -----------------
GSM_7BIT_BASIC = (
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ`¿abcdefghijklmnopqrstuvwxyzäöñüà"
)
GSM_7BIT_EXT = {
    0x0A: "\x0c", 0x14: "^", 0x28: "{", 0x29: "}", 0x2F: "\\",
    0x3C: "[", 0x3D: "~", 0x3E: "]", 0x40: "|", 0x65: "€"
}

def decode_gsm0338_bytes(raw_bytes: bytes) -> str:
    res = []
    i = 0
    while i < len(raw_bytes):
        b = raw_bytes[i]
        if b == 0xFF:
            break
        if b == 0x1B and (i + 1) < len(raw_bytes):
            i += 1
            ext_b = raw_bytes[i]
            res.append(GSM_7BIT_EXT.get(ext_b, " "))
        elif b < len(GSM_7BIT_BASIC):
            res.append(GSM_7BIT_BASIC[b])
        else:
            res.append(chr(b))
        i += 1
    return "".join(res).strip()

def decode_spn_bytes(raw_data: bytes) -> str:
    if not raw_data or len(raw_data) < 2:
        return ""
    payload = raw_data[1:].rstrip(b"\xFF")
    if not payload:
        return ""
    if payload[0] == 0x80:
        try:
            return payload[1:].decode("utf-16be", errors="ignore").strip()
        except:
            pass
    return decode_gsm0338_bytes(payload)

def encode_channel_cla(base_cla: int, ch: int) -> int:
    """ETSI TS 102 221 Logical Channel CLA encoder: ch 0-3 vs ch 4-19"""
    if ch < 4:
        return (base_cla & 0xFC) | ch
    elif ch < 20:
        return 0x40 | (ch - 4)
    return base_cla

def safe_at_encode(text: str) -> bytes:
    """Safely encodes string for AT serial responses avoiding UnicodeEncodeError"""
    try:
        return text.encode("latin1")
    except UnicodeEncodeError:
        return text.encode("ascii", errors="replace")

# ----------------- 3. Production PC/SC Hardware Controller -----------------
class ProductionPCSC:
    def __init__(self):
        self.lib = None
        self.hContext = SCARDCONTEXT(0)
        self.hCard = SCARDHANDLE(0)
        self.dwActiveProtocol = DWORD(0)
        self.target_reader_name = None
        self.card_generation = 1
        self.in_transaction = False
        self.open_channels = {} # ch -> generation
        self.lease_deadline = 0.0
        self._init_library()

    def _init_library(self):
        for path in ["/usr/lib/libpcsclite.so.1", "/usr/lib/libpcsclite.so", "/lib/libpcsclite.so.1"]:
            if os.path.exists(path):
                try:
                    self.lib = ctypes.CDLL(path)
                    self._bind_prototypes()
                    break
                except Exception as e:
                    print(f"[PCSC Init Error] {e}")

    def _bind_prototypes(self):
        if not self.lib:
            return
        self.lib.SCardEstablishContext.argtypes = [DWORD, c_void_p, c_void_p, POINTER(SCARDCONTEXT)]
        self.lib.SCardEstablishContext.restype = LONG

        self.lib.SCardReleaseContext.argtypes = [SCARDCONTEXT]
        self.lib.SCardReleaseContext.restype = LONG

        self.lib.SCardListReaders.argtypes = [SCARDCONTEXT, c_char_p, c_char_p, POINTER(DWORD)]
        self.lib.SCardListReaders.restype = LONG

        self.lib.SCardConnect.argtypes = [SCARDCONTEXT, c_char_p, DWORD, DWORD, POINTER(SCARDHANDLE), POINTER(DWORD)]
        self.lib.SCardConnect.restype = LONG

        self.lib.SCardReconnect.argtypes = [SCARDHANDLE, DWORD, DWORD, DWORD, POINTER(DWORD)]
        self.lib.SCardReconnect.restype = LONG

        self.lib.SCardDisconnect.argtypes = [SCARDHANDLE, DWORD]
        self.lib.SCardDisconnect.restype = LONG

        self.lib.SCardTransmit.argtypes = [
            SCARDHANDLE,
            POINTER(SCARD_IO_REQUEST),
            POINTER(c_ubyte),
            DWORD,
            POINTER(SCARD_IO_REQUEST),
            POINTER(c_ubyte),
            POINTER(DWORD)
        ]
        self.lib.SCardTransmit.restype = LONG

        self.lib.SCardBeginTransaction.argtypes = [SCARDHANDLE]
        self.lib.SCardBeginTransaction.restype = LONG

        self.lib.SCardEndTransaction.argtypes = [SCARDHANDLE, DWORD]
        self.lib.SCardEndTransaction.restype = LONG

        self.lib.SCardGetStatusChange.argtypes = [SCARDCONTEXT, DWORD, POINTER(SCARD_READERSTATE), DWORD] if hasattr(self.lib, 'SCardGetStatusChange') else []

    def is_connected(self) -> bool:
        return bool(self.hCard.value and self.hContext.value)

    def establish_context(self) -> bool:
        if not self.lib:
            return False
        if self.hContext.value:
            try:
                self.lib.SCardReleaseContext(self.hContext)
            except:
                pass
            self.hContext = SCARDCONTEXT(0)
        rv = self.lib.SCardEstablishContext(SCARD_SCOPE_SYSTEM, None, None, byref(self.hContext))
        return rv == SCARD_S_SUCCESS

    def connect(self) -> bool:
        if not self.lib:
            return False
        if not self.hContext.value:
            if not self.establish_context():
                return False

        cchReaders = DWORD(2048)
        mszReaders = create_string_buffer(2048)
        rv = self.lib.SCardListReaders(self.hContext, None, mszReaders, byref(cchReaders))
        if rv != SCARD_S_SUCCESS:
            return False

        readers = [r.decode('latin1') for r in mszReaders.raw[:cchReaders.value].split(b'\x00') if r]
        # Strict reader matching: Only AK9563 / Alcor / Smartcard (No Generic/EMV/readers[0] fallback)
        matched_reader = None
        for r in readers:
            if any(k in r for k in ("AK9563", "Alcor", "Smartcard")):
                matched_reader = r
                break

        if not matched_reader:
            return False

        self.target_reader_name = matched_reader
        hCard = SCARDHANDLE(0)
        dwProto = DWORD(0)
        rv = self.lib.SCardConnect(
            self.hContext,
            matched_reader.encode('latin1'),
            SCARD_SHARE_SHARED,
            SCARD_PROTOCOL_TX,
            byref(hCard),
            byref(dwProto)
        )
        if rv == SCARD_S_SUCCESS:
            self.hCard = hCard
            self.dwActiveProtocol = dwProto
            self.card_generation += 1
            self.open_channels.clear()
            self.in_transaction = False
            self.lease_deadline = 0.0
            return True
        return False

    def handle_reset_or_disconnect(self):
        """Cleanly releases invalid channel and transaction states upon reset/removal"""
        self.card_generation += 1
        self.open_channels.clear()
        if self.in_transaction:
            try:
                self.lib.SCardEndTransaction(self.hCard, SCARD_LEAVE_CARD)
            except:
                pass
            self.in_transaction = False
        self.lease_deadline = 0.0

        if self.hCard.value:
            try:
                self.lib.SCardDisconnect(self.hCard, SCARD_LEAVE_CARD)
            except:
                pass
            self.hCard = SCARDHANDLE(0)

    def reconnect_with_backoff(self) -> bool:
        """Exponential backoff reconnect loop (100ms, 200ms, 400ms)"""
        self.handle_reset_or_disconnect()
        for delay in (0.1, 0.2, 0.4):
            time.sleep(delay)
            if self.connect():
                return True
        return False

    def check_lease_expiry(self):
        """Enforces 30s CCHO transaction deadline and frees stuck locks"""
        if self.in_transaction and self.lease_deadline > 0.0:
            if time.time() > self.lease_deadline:
                if self.is_connected():
                    for ch in list(self.open_channels.keys()):
                        try:
                            self.raw_transmit_single(bytes([0x00, 0x70, 0x80, ch, 0x00]))
                        except:
                            pass
                    try:
                        self.lib.SCardEndTransaction(self.hCard, SCARD_LEAVE_CARD)
                    except:
                        pass
                self.open_channels.clear()
                self.in_transaction = False
                self.lease_deadline = 0.0

    def raw_transmit_single(self, apdu_bytes: bytes) -> tuple:
        """Single APDU transmission without automatic mutation replay (exact status preservation)"""
        if not self.is_connected():
            if not self.connect():
                return b"", "6F00", SCARD_E_NO_SMARTCARD

        pbSend = (c_ubyte * len(apdu_bytes))(*apdu_bytes)
        pbRecv = (c_ubyte * 4096)()
        pcbRecv = DWORD(4096)
        pci = SCARD_IO_REQUEST(self.dwActiveProtocol.value, 8)

        rv = self.lib.SCardTransmit(
            self.hCard,
            byref(pci),
            pbSend,
            DWORD(len(apdu_bytes)),
            None,
            pbRecv,
            byref(pcbRecv)
        )
        unsigned_rv = rv & 0xFFFFFFFF
        if unsigned_rv == SCARD_S_SUCCESS:
            data = bytes(pbRecv[:pcbRecv.value])
            sw = data[-2:].hex().upper() if len(data) >= 2 else "6F00"
            return data[:-2], sw, SCARD_S_SUCCESS
        else:
            if unsigned_rv in (SCARD_W_RESET_CARD, SCARD_W_REMOVED_CARD, SCARD_E_NO_SMARTCARD, SCARD_E_INVALID_HANDLE):
                self.handle_reset_or_disconnect()
            return b"", "6F00", unsigned_rv

    def transmit_protocol_apdu(self, apdu_hex: str) -> str:
        """Handles 6Cxx Le correction & arbitrary multi-frame 61xx loop preserving real final SW"""
        try:
            apdu_bytes = bytes.fromhex(apdu_hex)
        except:
            return "6F00"

        data, sw, rv = self.raw_transmit_single(apdu_bytes)
        if rv != SCARD_S_SUCCESS:
            return sw

        # 1. 6Cxx: Automatic Le correction
        if sw.startswith("6C"):
            correct_le = bytes.fromhex(sw[2:])
            if len(apdu_bytes) >= 5:
                apdu_bytes = apdu_bytes[:-1] + correct_le
            else:
                apdu_bytes = apdu_bytes + correct_le
            data, sw, rv = self.raw_transmit_single(apdu_bytes)
            if rv != SCARD_S_SUCCESS:
                return sw

        # 2. 61xx: Multi-frame GET RESPONSE loop
        cla = apdu_bytes[0]
        accumulated_data = bytearray(data)
        max_chain_frames = 20

        while sw.startswith("61") and max_chain_frames > 0:
            max_chain_frames -= 1
            le_byte = bytes.fromhex(sw[2:])
            get_resp_apdu = bytes([cla, 0xC0, 0x00, 0x00]) + le_byte
            frame_data, sw, rv = self.raw_transmit_single(get_resp_apdu)
            if rv != SCARD_S_SUCCESS:
                break
            accumulated_data.extend(frame_data)

        final_sw_bytes = bytes.fromhex(sw)
        return (accumulated_data + final_sw_bytes).hex().upper()

    def open_logical_channel(self, aid_hex: str) -> tuple:
        """
        Ordered CCHO transaction lease:
        1. SCardBeginTransaction FIRST (verify return code)
        2. MANAGE CHANNEL (Open)
        3. SELECT AID
        4. Register channel & 30s deadline
        """
        if not self.is_connected() and not self.connect():
            return None, "6F00"

        # 1. Begin transaction BEFORE channel manipulation. A USB replug can
        # leave pcscd alive while invalidating this process's old card handle.
        # Reconnect once before failing; no APDU has been sent at this point.
        for attempt in range(2):
            rv = self.lib.SCardBeginTransaction(self.hCard) & 0xFFFFFFFF
            if rv == SCARD_S_SUCCESS:
                self.in_transaction = True
                break
            if (
                attempt == 0
                and rv in RECOVERABLE_SESSION_ERRORS
                and self.reconnect_with_backoff()
            ):
                continue
            return None, "6F00"

        # 2. MANAGE CHANNEL (Open) -> 00 70 00 00 01
        data, sw, rv = self.raw_transmit_single(bytes([0x00, 0x70, 0x00, 0x00, 0x01]))
        if rv != SCARD_S_SUCCESS or sw != "9000" or not data:
            self.end_transaction()
            return None, sw

        ch = data[0]
        cla = encode_channel_cla(0x00, ch)
        try:
            aid_bytes = bytes.fromhex(aid_hex)
        except:
            aid_bytes = b""

        # 3. SELECT AID on opened channel
        sel_apdu = bytes([cla, 0xA4, 0x04, 0x00, len(aid_bytes)]) + aid_bytes
        data, sw, rv = self.raw_transmit_single(sel_apdu)

        if sw == "9000" or sw.startswith("61"):
            if sw.startswith("61"):
                le_b = bytes.fromhex(sw[2:])
                self.raw_transmit_single(bytes([cla, 0xC0, 0x00, 0x00]) + le_b)
            self.open_channels[ch] = self.card_generation
            self.lease_deadline = time.time() + 30.0
            return ch, "9000"
        else:
            # Close failed channel & rollback transaction
            self.raw_transmit_single(bytes([0x00, 0x70, 0x80, ch, 0x00]))
            self.end_transaction()
            return None, sw

    def close_logical_channel(self, ch: int):
        if ch in self.open_channels:
            del self.open_channels[ch]
        self.raw_transmit_single(bytes([0x00, 0x70, 0x80, ch, 0x00]))
        if not self.open_channels:
            self.end_transaction()

    def end_transaction(self):
        if self.is_connected() and self.in_transaction:
            try:
                self.lib.SCardEndTransaction(self.hCard, SCARD_LEAVE_CARD)
            except:
                pass
            self.in_transaction = False
            self.lease_deadline = 0.0

    # ----------------- High-Level Internal Read Workflows -----------------
    def read_iccid_flow(self) -> tuple:
        """Reads EF_ICCID (2FE2) directly from SIM. Returns (iccid_str, raw_hex) or (None, None)"""
        for _ in range(2):
            if not self.is_connected() and not self.connect():
                time.sleep(0.1)
                continue
            self.raw_transmit_single(bytes.fromhex("00A40004023F00"))
            self.raw_transmit_single(bytes.fromhex("00A40004022FE2"))
            data, sw, rv = self.raw_transmit_single(bytes.fromhex("00B000000A"))
            if rv == SCARD_S_SUCCESS and sw == "9000" and len(data) >= 10:
                raw_hex = data.hex().upper()
                swapped = ''.join(raw_hex[i+1] + raw_hex[i] for i in range(0, len(raw_hex), 2))
                return swapped.rstrip('F'), raw_hex
            self.raw_transmit_single(bytes.fromhex("00A40004027F10"))
            self.raw_transmit_single(bytes.fromhex("00A40004022FE2"))
            data, sw, rv = self.raw_transmit_single(bytes.fromhex("00B000000A"))
            if rv == SCARD_S_SUCCESS and sw == "9000" and len(data) >= 10:
                raw_hex = data.hex().upper()
                swapped = ''.join(raw_hex[i+1] + raw_hex[i] for i in range(0, len(raw_hex), 2))
                return swapped.rstrip('F'), raw_hex
        return None, None

    def read_imsi_flow(self) -> tuple:
        """Reads EF_IMSI (6F07) under USIM ADF. Returns (imsi_str, raw_hex) or (None, None)"""
        for _ in range(2):
            if not self.is_connected() and not self.connect():
                time.sleep(0.1)
                continue
            self.raw_transmit_single(bytes.fromhex("00A4040007A0000000871002"))
            self.raw_transmit_single(bytes.fromhex("00A40004026F07"))
            data, sw, rv = self.raw_transmit_single(bytes.fromhex("00B0000009"))
            if rv == SCARD_S_SUCCESS and sw == "9000" and len(data) >= 9:
                raw_hex = data.hex().upper()
                bcd = raw_hex[2:]
                swapped = ''.join(bcd[i+1] + bcd[i] for i in range(0, len(bcd), 2))
                return swapped[1:].rstrip('F'), raw_hex
        return None, None

    def read_spn_flow(self) -> tuple:
        """Reads EF_SPN (6F46) and decodes via GSM 03.38 + ESC. Returns (spn_str, raw_hex) or (None, None)"""
        for _ in range(2):
            if not self.is_connected() and not self.connect():
                time.sleep(0.1)
                continue
            self.raw_transmit_single(bytes.fromhex("00A4040007A0000000871002"))
            self.raw_transmit_single(bytes.fromhex("00A40004026F46"))
            data, sw, rv = self.raw_transmit_single(bytes.fromhex("00B0000011"))
            if rv == SCARD_S_SUCCESS and sw == "9000" and len(data) >= 2:
                spn_name = decode_spn_bytes(data)
                return spn_name, data.hex().upper()
        return None, None

    def read_operator_name_flow(self) -> str:
        """Reads SPN or matches PLMN from IMSI for cards without text SPN. Returns operator name string"""
        spn, _ = self.read_spn_flow()
        if spn and spn.strip():
            return spn.strip()
        imsi, _ = self.read_imsi_flow()
        if imsi and len(imsi) >= 5:
            mcc_mnc5 = imsi[:5]
            mcc_mnc6 = imsi[:6]
            plmn_map = {
                "23415": "Vodafone UK",
                "23430": "EE",
                "23433": "CMLink UK",
                "23410": "O2 UK",
                "23420": "Three UK",
                "23450": "JT (Jersey)",
                "26201": "Telekom.de",
                "26202": "Vodafone.de",
                "26203": "O2.de",
                "46000": "China Mobile",
                "46001": "China Unicom",
                "46011": "China Telecom",
                "45400": "CSL HK",
                "45404": "3 HK",
                "45406": "SmarTone HK",
                "45412": "CMHK",
                "310410": "AT&T",
                "310260": "T-Mobile US",
                "311480": "Verizon",
            }
            if mcc_mnc6 in plmn_map:
                return plmn_map[mcc_mnc6]
            if mcc_mnc5 in plmn_map:
                return plmn_map[mcc_mnc5]
            return f"PLMN-{mcc_mnc5}"
        return "VoWiFi"

    def read_smsc_flow(self) -> str:
        """3GPP TS 31.102 §4.2.23 structured EF_SMSP (6F42) parser with TON/NPI support"""
        for _ in range(2):
            if not self.is_connected() and not self.connect():
                time.sleep(0.1)
                continue
            self.raw_transmit_single(bytes.fromhex("00A4040007A0000000871002"))
            self.raw_transmit_single(bytes.fromhex("00A40004026F42"))
            data, sw, rv = self.raw_transmit_single(bytes.fromhex("00B2010400"))
            if sw.startswith("6C"):
                le_b = bytes.fromhex(sw[2:])
                data, sw, rv = self.raw_transmit_single(bytes([0x00, 0xB2, 0x01, 0x04]) + le_b)
            if rv == SCARD_S_SUCCESS and sw == "9000" and len(data) >= 28:
                sca_offset = len(data) - 14
                addr_len = data[sca_offset]
                if addr_len == 0xFF or addr_len < 2 or addr_len > 11:
                    for cand in range(0, len(data) - 12):
                        l = data[cand]
                        if 2 <= l <= 11 and (cand + 1 + l) <= len(data):
                            ton = data[cand + 1]
                            if ton in (0x91, 0x81, 0x90, 0x80):
                                sca_offset = cand
                                addr_len = l
                                break
                    else:
                        continue
                ton_npi = data[sca_offset + 1]
                bcd_bytes = data[sca_offset + 2 : sca_offset + 1 + addr_len]
                bcd_hex = bcd_bytes.hex().upper()
                swapped = ''.join(bcd_hex[i+1] + bcd_hex[i] for i in range(0, len(bcd_hex), 2)).rstrip('F')
                prefix = "+" if (ton_npi & 0x70) == 0x10 or ton_npi == 0x91 else ""
                if len(swapped) >= 4:
                    return f"{prefix}{swapped}"
        return None

    def read_ad_flow(self) -> str:
        """Reads EF_AD (6FAD). Returns raw hex or None"""
        for _ in range(2):
            if not self.is_connected() and not self.connect():
                time.sleep(0.1)
                continue
            self.raw_transmit_single(bytes.fromhex("00A4040007A0000000871002"))
            self.raw_transmit_single(bytes.fromhex("00A40004026FAD"))
            data, sw, rv = self.raw_transmit_single(bytes.fromhex("00B0000004"))
            if rv == SCARD_S_SUCCESS and sw == "9000" and len(data) >= 3:
                return data.hex().upper()
        return None

# ----------------- 4. Non-Blocking Main Event Loop & PTY Broker -----------------
def main():
    master, slave = pty.openpty()
    tty.setraw(master)
    tty.setraw(slave)
    slave_name = os.ttyname(slave)

    # Set non-blocking master PTY
    flags = fcntl.fcntl(master, fcntl.F_GETFL)
    fcntl.fcntl(master, fcntl.F_SETFL, flags | os.O_NONBLOCK)

    target_link = "/dev/ttyUSB9"
    try:
        if os.path.exists(target_link) or os.path.islink(target_link):
            os.remove(target_link)
    except:
        pass

    os.symlink(slave_name, target_link)
    os.chmod(slave_name, 0o666)

    # Parent process immediately closes slave handle for clean HUP/EOF propagation
    os.close(slave)

    pcsc = ProductionPCSC()
    pcsc.connect()

    imei = "353294708291051" # Apple iPhone 14 Pro A2650 TAC
    cfun_mode = 1
    cmee_mode = 2

    print(f"AK9563 Production Bridge Active: {slave_name} -> {target_link}")
    sys.stdout.flush()

    in_buf = bytearray()
    out_buf = bytearray()
    discard_until_eol = False
    MAX_BUF_LEN = 8192

    while True:
        pcsc.check_lease_expiry()

        read_fds = [master]
        write_fds = [master] if out_buf else []

        try:
            r, w, _ = select.select(read_fds, write_fds, [], 0.05)
        except Exception:
            continue

        # Handle Non-Blocking Write Queue
        if master in w and out_buf:
            try:
                n = os.write(master, out_buf)
                out_buf = out_buf[n:]
            except (IOError, OSError):
                pass

        # Handle Non-Blocking Read Stream
        if master in r:
            try:
                data = os.read(master, 1024)
                if not data:
                    time.sleep(0.05)
                    continue

                in_buf.extend(data)

                # Bounded framing: Discard whole line if input exceeds 8KB
                if len(in_buf) > MAX_BUF_LEN and not discard_until_eol:
                    discard_until_eol = True
                    out_buf.extend(b"\r\nERROR\r\n")

                while b"\r" in in_buf or b"\n" in in_buf:
                    idx_r = in_buf.find(b"\r")
                    idx_n = in_buf.find(b"\n")
                    split_idx = min(i for i in (idx_r, idx_n) if i != -1)
                    line_bytes = in_buf[:split_idx]
                    in_buf = in_buf[split_idx+1:]
                    if in_buf.startswith(b"\n"):
                        in_buf = in_buf[1:]

                    if discard_until_eol:
                        discard_until_eol = False
                        continue

                    cmd = line_bytes.decode("latin1", errors="ignore").strip()
                    if not cmd:
                        continue

                    cmd_u = cmd.upper()
                    resp = ""

                    # 1. AT+CMEE
                    if cmd_u == "AT+CMEE?":
                        resp = f"\r\n+CMEE: {cmee_mode}\r\n\r\nOK\r\n"
                    elif cmd_u == "AT+CMEE=?":
                        resp = "\r\n+CMEE: (0-2)\r\n\r\nOK\r\n"
                    elif cmd_u.startswith("AT+CMEE="):
                        m = re.search(r'AT\+CMEE=(\d+)', cmd_u)
                        if m and int(m.group(1)) in (0, 1, 2):
                            cmee_mode = int(m.group(1))
                            resp = "\r\nOK\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 100\r\n" if cmee_mode else "\r\nERROR\r\n"

                    # 2. eSIM LPA Logical Channels (AT+CCHO / AT+CGLA / AT+CCHC)
                    elif cmd_u.startswith("AT+CCHO="):
                        m = re.search(r'AT\+CCHO=\s*"?([0-9A-Fa-f]+)"?', cmd_u)
                        if m:
                            aid = m.group(1)
                            ch, sw = pcsc.open_logical_channel(aid)
                            if ch is not None:
                                resp = f"\r\n+CCHO: {ch}\r\n\r\nOK\r\n"
                            else:
                                resp = f"\r\n+CME ERROR: 100\r\n" if cmee_mode else "\r\nERROR\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 100\r\n" if cmee_mode else "\r\nERROR\r\n"

                    elif cmd_u.startswith("AT+CGLA="):
                        m = re.search(r'AT\+CGLA=\s*(\d+)\s*,\s*(\d+)\s*,\s*"?([0-9A-Fa-f]+)"?', cmd_u)
                        if m:
                            ch = int(m.group(1))
                            decl_len = int(m.group(2))
                            apdu_in = m.group(3)

                            # If USIM AKA authenticate is on basic channel 0 or channel 1 without prior CCHO:
                            if ch in (0, 1) and ch not in pcsc.open_channels:
                                pcsc.open_channels[ch] = pcsc.card_generation
                                pcsc.lease_deadline = time.time() + 30.0

                            if ch in pcsc.open_channels:
                                if len(apdu_in) >= 2:
                                    base_cla = int(apdu_in[:2], 16)
                                    enc_cla = encode_channel_cla(base_cla, ch)
                                    apdu_in = f"{enc_cla:02X}" + apdu_in[2:]
                                resp_hex = pcsc.transmit_protocol_apdu(apdu_in)
                                pcsc.lease_deadline = time.time() + 30.0
                                resp = f"\r\n+CGLA: {len(resp_hex)//2},\"{resp_hex}\"\r\n\r\nOK\r\n"
                            else:
                                resp = "\r\n+CME ERROR: 100\r\n" if cmee_mode else "\r\nERROR\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 100\r\n" if cmee_mode else "\r\nERROR\r\n"

                    elif cmd_u.startswith("AT+CCHC="):
                        m = re.search(r'AT\+CCHC=\s*(\d+)', cmd_u)
                        if m:
                            pcsc.close_logical_channel(int(m.group(1)))
                        resp = "\r\nOK\r\n"

                    # 3. USIM EAP-AKA Authenticate (AT+CSIM)
                    elif cmd_u.startswith("AT+CSIM="):
                        m = re.search(r'AT\+CSIM=\s*(\d+)\s*,\s*"?([0-9A-Fa-f]+)"?', cmd_u)
                        if m:
                            decl_len = int(m.group(1))
                            apdu_in = m.group(2)
                            if apdu_in.startswith("0088"):
                                pcsc.raw_transmit_single(bytes.fromhex("00A4040007A0000000871002"))
                            resp_hex = pcsc.transmit_protocol_apdu(apdu_in)
                            resp = f"\r\n+CSIM: {len(resp_hex)//2},\"{resp_hex}\"\r\n\r\nOK\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 100\r\n" if cmee_mode else "\r\nERROR\r\n"

                    # 4. CRSM File Access (Zero Fake Identities)
                    elif cmd_u.startswith("AT+CRSM="):
                        if "28423" in cmd_u:  # EF_IMSI
                            imsi, raw_imsi = pcsc.read_imsi_flow()
                            if raw_imsi:
                                resp = f"\r\n+CRSM: 144,0,\"{raw_imsi}\"\r\n\r\nOK\r\n"
                            else:
                                resp = "\r\n+CME ERROR: 10\r\n" if cmee_mode else "\r\nERROR\r\n"
                        elif "28589" in cmd_u:  # EF_AD
                            raw_ad = pcsc.read_ad_flow()
                            if raw_ad:
                                resp = f"\r\n+CRSM: 144,0,\"{raw_ad}\"\r\n\r\nOK\r\n"
                            else:
                                resp = "\r\n+CME ERROR: 10\r\n" if cmee_mode else "\r\nERROR\r\n"
                        elif "28486" in cmd_u:  # EF_SPN
                            spn, raw_spn = pcsc.read_spn_flow()
                            if raw_spn:
                                resp = f"\r\n+CRSM: 144,0,\"{raw_spn}\"\r\n\r\nOK\r\n"
                            else:
                                resp = "\r\n+CME ERROR: 10\r\n" if cmee_mode else "\r\nERROR\r\n"
                        elif "12258" in cmd_u:  # EF_ICCID
                            iccid, raw_iccid = pcsc.read_iccid_flow()
                            if raw_iccid:
                                resp = f"\r\n+CRSM: 144,0,\"{raw_iccid}\"\r\n\r\nOK\r\n"
                            else:
                                resp = "\r\n+CME ERROR: 10\r\n" if cmee_mode else "\r\nERROR\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 100\r\n" if cmee_mode else "\r\nERROR\r\n"

                    # 5. SMS Center (SMSC)
                    elif cmd_u.startswith("AT+CSCA?"):
                        smsc = pcsc.read_smsc_flow()
                        if smsc:
                            resp = f"\r\n+CSCA: \"{smsc}\",145\r\n\r\nOK\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 10\r\n" if cmee_mode else "\r\nERROR\r\n"
                    elif cmd_u.startswith("AT+CSCA="):
                        resp = "\r\nOK\r\n"

                    # 6. SIM Identities & Real Status
                    elif cmd_u in ("AT+CIMI", "AT+QINISTAT"):
                        imsi, _ = pcsc.read_imsi_flow()
                        if imsi:
                            resp = f"\r\n{imsi}\r\n\r\nOK\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 10\r\n" if cmee_mode else "\r\nERROR\r\n"
                    elif "QCCID" in cmd_u or "CCID" in cmd_u or "ICCID" in cmd_u:
                        iccid, _ = pcsc.read_iccid_flow()
                        if iccid:
                            resp = f"\r\n+QCCID: {iccid}\r\n\r\nOK\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 10\r\n" if cmee_mode else "\r\nERROR\r\n"
                    elif cmd_u.startswith("AT+CPIN?"):
                        iccid, _ = pcsc.read_iccid_flow()
                        if iccid:
                            resp = "\r\n+CPIN: READY\r\n\r\nOK\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 10\r\n" if cmee_mode else "\r\nERROR\r\n"

                    # 7. Operator Name Query (AT+COPS?) - Enhanced Dynamic Resolution
                    elif cmd_u.startswith("AT+COPS?"):
                        op_name = pcsc.read_operator_name_flow()
                        if op_name:
                            resp = f"\r\n+COPS: 0,0,\"{op_name} (VoWiFi)\",7\r\n\r\nOK\r\n"
                        else:
                            resp = "\r\n+COPS: 0\r\n\r\nOK\r\n"

                    # 8. Standard 3GPP Measurement on Non-RF Devices
                    elif cmd_u == "AT+CSQ":
                        resp = "\r\n+CSQ: 99,99\r\n\r\nOK\r\n"
                    elif cmd_u == "AT+CSQ=?":
                        resp = "\r\n+CSQ: (0-31,99),(99)\r\n\r\nOK\r\n"
                    elif cmd_u == "AT+CREG?":
                        resp = "\r\n+CREG: 0,0\r\n\r\nOK\r\n"
                    elif cmd_u == "AT+CREG=?":
                        resp = "\r\n+CREG: (0-2)\r\n\r\nOK\r\n"
                    elif cmd_u.startswith("AT+CREG="):
                        resp = "\r\nOK\r\n"
                    elif cmd_u == "AT+CEREG?":
                        resp = "\r\n+CEREG: 0,0\r\n\r\nOK\r\n"
                    elif cmd_u == "AT+CEREG=?":
                        resp = "\r\n+CEREG: (0-2)\r\n\r\nOK\r\n"
                    elif cmd_u.startswith("AT+CEREG="):
                        resp = "\r\nOK\r\n"
                    elif cmd_u == "AT+CGREG?":
                        resp = "\r\n+CGREG: 0,0\r\n\r\nOK\r\n"
                    elif cmd_u == "AT+CGREG=?":
                        resp = "\r\n+CGREG: (0-2)\r\n\r\nOK\r\n"
                    elif cmd_u.startswith("AT+CGREG="):
                        resp = "\r\nOK\r\n"

                    # 9. Flight Mode State Tracking
                    elif cmd_u.startswith("AT+CFUN="):
                        m = re.search(r'AT\+CFUN=(\d+)', cmd_u)
                        if m and int(m.group(1)) in (0, 1, 4):
                            cfun_mode = int(m.group(1))
                            resp = "\r\nOK\r\n"
                        else:
                            resp = "\r\n+CME ERROR: 100\r\n" if cmee_mode else "\r\nERROR\r\n"
                    elif cmd_u.startswith("AT+CFUN?"):
                        resp = f"\r\n+CFUN: {cfun_mode}\r\n\r\nOK\r\n"

                    # 10. Basic Identity & Handshakes
                    elif cmd_u in ("AT", "ATE0", "ATE1", "ATV1", "ATZ"):
                        resp = "\r\nOK\r\n"
                    elif cmd_u in ("ATI", "AT+CGMI", "AT+GMI"):
                        resp = "\r\nQuectel\r\nAK9563_SmartReader\r\nRevision: EC20EQBR05A01E64\r\nOK\r\n"
                    elif cmd_u in ("AT+CGMM", "AT+GMM"):
                        resp = "\r\nEC20\r\nOK\r\n"
                    elif cmd_u in ("AT+GSN", "AT+CGSN") or cmd_u.startswith("AT+CGSN"):
                        resp = f"\r\n{imei}\r\n\r\nOK\r\n"
                    elif cmd_u.startswith("AT+CPMS"):
                        resp = "\r\n+CPMS: \"ME\",0,100,\"ME\",0,100,\"ME\",0,100\r\n\r\nOK\r\n"
                    elif cmd_u.startswith("AT+CMGF") or cmd_u.startswith("AT+CMGL"):
                        resp = "\r\nOK\r\n"
                    else:
                        resp = "\r\nERROR\r\n"

                    out_buf.extend(safe_at_encode(resp))

            except (IOError, OSError):
                time.sleep(0.05)
            except Exception as e:
                time.sleep(0.05)

if __name__ == "__main__":
    main()
