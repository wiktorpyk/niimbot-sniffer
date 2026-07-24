#!/usr/bin/env python3
"""
niimbot_sniffer.py — Streaming Niimbot USB protocol analyzer

Consumes a raw PCAP byte stream produced by USBPcapCMD.exe (link-type
DLT_USBPCAP = 249) either live via a pipe or from a saved .pcap file, extracts
USB bulk/interrupt payloads, reassembles/scans them for Niimbot protocol
frames (0x55 0x55 ... 0xAA 0xAA), and prints a formatted, filterable log.

------------------------------------------------------------------------
Niimbot frame format (from niimbluelib, packets/packet.ts):

    Standard packet:
        [0x55][0x55][CMD][LEN][ ...LEN bytes of DATA... ][XOR_CHECKSUM][0xAA][0xAA]

        checksum = CMD ^ LEN ^ DATA[0] ^ DATA[1] ^ ... ^ DATA[LEN-1]

    Firmware/CRC32 packet (only used during firmware upgrade exchange):
        [0x55][0x55][CMD][CHUNK_HI][CHUNK_LO][LEN][ ...DATA... ]
        [CRC32 (4 bytes, big endian)][0xAA][0xAA]

    Note: RequestCommandId.Connect (0xC1) packets are prefixed on the wire
    with a single extra 0x03 byte before the 0x55 0x55 head.
------------------------------------------------------------------------

USAGE
-----
Live capture (Windows, elevated shell). The script launches USBPcapCMD.exe
internally, so no manual piping is required:

    python niimbot_sniffer.py --live
    python niimbot_sniffer.py --live --device 1
    python niimbot_sniffer.py --live --device "\\\\.\\USBPcap1"

List available USBPcap devices (just runs USBPcapCMD.exe and shows its
device list, then exits):

    python niimbot_sniffer.py --list-devices

Parsing an already-captured file:

    python niimbot_sniffer.py -f capture.pcap

Filtering out noisy/uninteresting commands (heartbeats, bitmap rows, etc.):

    python niimbot_sniffer.py -f capture.pcap --exclude PrintBitmapRow,Heartbeat,In_HeartbeatBasic

Collapsing the (often huge) run of bitmap-row print packets into a single
summary line instead of dumping every row:

    python niimbot_sniffer.py -f capture.pcap --truncate-print

Saving a copy of the raw captured pcap bytes and/or the decoded text log
while still watching live (works the same with -f):

    python niimbot_sniffer.py --live --save-pcap out.pcap --save-decoded out.log

Edit the DISALLOWED_COMMANDS list below to make an exclusion filter the
permanent default; leave it empty ([]) to show every captured command.
Edit TRUNCATE_PRINT_COMMANDS / TRUNCATE_PRINT_PACKETS to change what counts
as "print data" for the --truncate-print collapsing feature.
Edit USBPCAP_CMD_DEFAULT_PATH below if USBPcapCMD.exe lives somewhere other
than the standard install location.
"""

import sys
import struct
import argparse
import io
import subprocess
import threading
from typing import Optional, Dict, List, Tuple

# Default location of USBPcapCMD.exe (override with --usbpcap-exe).
USBPCAP_CMD_DEFAULT_PATH = r"C:\Program Files\USBPcap\USBPcapCMD.exe"

# ============================================================================
# 1. Niimbot Command ID tables (mirrors commands.ts)
# ============================================================================

REQUEST_COMMAND_IDS: Dict[int, str] = {
    0xC1: "Connect",
    0xDA: "CancelPrint",
    0x59: "CalibrateHeight",
    0xDC: "Heartbeat",
    0x8E: "LabelPositioningCalibration",
    0xE3: "PageEnd",
    0x05: "PrinterLog",
    0x03: "PageStart",
    0x85: "PrintBitmapRow",
    0x83: "PrintBitmapRowIndexed",
    0x20: "PrintClear",
    0x84: "PrintEmptyRow",
    0xF3: "PrintEnd",
    0x40: "PrinterInfo",
    0xAF: "PrinterConfig",
    0xA5: "PrinterStatusData",
    0x28: "PrinterReset",
    0x15: "PrintQuantity",
    0x01: "PrintStart",
    0xA3: "PrintStatus",
    0x1A: "RfidInfo",
    0x1C: "RfidInfo2",
    0x54: "RfidSuccessTimes",
    0x27: "SetAutoShutdownTime",
    0x21: "SetDensity",
    0x23: "SetLabelType",
    0x13: "SetPageSize",
    0x58: "SoundSettings",
    0x0B: "AntiFake",
    0x70: "WriteRFID",
    0x5A: "PrintTestPage",
    0xF5: "StartFirmwareUpgrade",
    0x91: "FirmwareCrc",
    0x92: "FirmwareCommit",
    0x9B: "FirmwareChunk",
    0x9C: "FirmwareNoMoreChunks",
    0x86: "PrinterCheckLine",
    0x12: "GetCurrentTimeFormat",
    0x07: "PrinterConfig2",
    0x09: "GetKeyFunction",
    0x0D: "GetPrintQuality",
    0xA2: "GetPrinterConfigurationWifi",
}

RESPONSE_COMMAND_IDS: Dict[int, str] = {
    0x00: "In_NotSupported",
    0xC2: "In_Connect",
    0x69: "In_CalibrateHeight",
    0xD0: "In_CancelPrint",
    0x0C: "In_AntiFake",
    0xDD: "In_HeartbeatAdvanced1",
    0xDE: "In_HeartbeatBasic",
    0xDF: "In_HeartbeatUnknown",
    0xD9: "In_HeartbeatAdvanced2",
    0x8F: "In_LabelPositioningCalibration",
    0x04: "In_PageStart",
    0x30: "In_PrintClear",
    0xD3: "In_PrinterCheckLine",
    0xF4: "In_PrintEnd",
    0xBF: "In_PrinterConfig",
    0x06: "In_PrinterLog",
    0x47: "In_PrinterInfoAutoShutDownTime",
    0x4D: "In_PrinterInfoBluetoothAddress",
    0x42: "In_PrinterInfoSpeed",
    0x41: "In_PrinterInfoDensity",
    0x46: "In_PrinterInfoLanguage",
    0x4A: "In_PrinterInfoChargeLevel",
    0x4C: "In_PrinterInfoHardWareVersion",
    0x43: "In_PrinterInfoLabelType",
    0x48: "In_PrinterInfoPrinterCode",
    0x4B: "In_PrinterInfoSerialNumber",
    0x49: "In_PrinterInfoSoftWareVersion",
    0x4F: "In_PrinterInfoArea",
    0xB5: "In_PrinterStatusData",
    0x38: "In_PrinterReset",
    0xB3: "In_PrintStatus",
    0xDB: "In_PrintError",
    0x16: "In_PrintQuantity",
    0x02: "In_PrintStart",
    0x1B: "In_RfidInfo",
    0x1D: "In_RfidInfo2",
    0x64: "In_RfidSuccessTimes",
    0x37: "In_SetAutoShutdownTime",
    0x31: "In_SetDensity",
    0x33: "In_SetLabelType",
    0x14: "In_SetPageSize",
    0x68: "In_SoundSettings",
    0xE4: "In_PageEnd",
    0xE0: "In_PrinterPageIndex",
    0x6A: "In_PrintTestPage",
    0x71: "In_WriteRFID",
    0xF6: "In_StartFirmwareUpgrade",
    0x90: "In_RequestFirmwareCrc",
    0x9A: "In_RequestFirmwareChunk",
    0x9D: "In_FirmwareCheckResult",
    0x9E: "In_FirmwareResult",
    0xC6: "In_ResetTimeout",
    0x11: "In_GetCurrentTimeFormat",
    0x08: "In_PrinterConfig2",
    0x0A: "In_GetKeyFunction",
    0x0D: "In_GetPrintQuality",  # duplicate value w/ request table, harmless
    0xB2: "In_GetPrinterConfigurationWifi",
}

# ============================================================================
# 2. CONFIGURATION — exclusion filter
#
# Populate with command names (string, case-insensitive) OR raw numeric IDs
# (int) to hide from the log. Leave empty to display every Niimbot command
# seen on the wire. Can also be overridden at runtime with --exclude.
# ============================================================================

DISALLOWED_COMMANDS: List = [
    "Heartbeat",
    "Connect",
    "In_Connect",
    "In_HeartbeatBasic",
    "In_HeartbeatAdvanced1",
    "In_HeartbeatAdvanced2",
    # "PrintBitmapRow",
    # "PrintBitmapRowIndexed",
    # "PrintEmptyRow",
]

# ============================================================================
# 2b. CONFIGURATION — print-packet truncation
#
# When --truncate-print is passed (or TRUNCATE_PRINT_PACKETS is True below),
# consecutive frames whose command is in TRUNCATE_PRINT_COMMANDS are not
# logged individually. Instead they're tallied and a single summary line is
# emitted once the run ends (a different command appears, direction flips,
# or the stream ends), showing the total count and a per-command breakdown.
# This is aimed squarely at PrintBitmapRow/PrintBitmapRowIndexed/PrintEmptyRow
# floods, which can be thousands of near-identical frames per label.
# ============================================================================

TRUNCATE_PRINT_PACKETS: bool = False  # permanent default; --truncate-print flips this on

TRUNCATE_PRINT_COMMANDS: List = [
    "PrintBitmapRow",
    "PrintBitmapRowIndexed",
    "PrintEmptyRow",
]

NIIMBOT_HEAD = b"\x55\x55"
NIIMBOT_TAIL = b"\xAA\xAA"

# ============================================================================
# 3. PCAP / USBPcap structures
# ============================================================================

PCAP_GLOBAL_HEADER_LEN = 24
PCAP_RECORD_HEADER_LEN = 16

LINKTYPE_USBPCAP = 249

# USBPcap per-packet header (USBPCAP_BUFFER_PACKET_HEADER), little-endian.
# Fixed portion is 27 bytes; `headerLen` tells us the *actual* total header
# size (it can grow, e.g. with an isochronous packet info array), so we
# always trust headerLen to locate the start of the USB payload.
#   u16 headerLen
#   u64 irpId
#   u32 status
#   u16 function
#   u8  info            (bit0: 1 = pending-completed transfer)
#   u16 bus
#   u16 device
#   u8  endpoint         (bit7: 1 = device-to-host / IN, 0 = host-to-device / OUT)
#   u8  transfer         (0 isoch,1 interrupt,2 control,3 bulk)
#   u32 dataLength
USBPCAP_HDR_FIXED_FMT = "<H Q I H B H H B B I"
USBPCAP_HDR_FIXED_LEN = struct.calcsize(USBPCAP_HDR_FIXED_FMT)  # 27 bytes


class TeeStream:
    """Wraps a readable stream and copies every byte read from it into a
    second file object (e.g. to save a copy of the raw captured pcap data
    to disk while it's simultaneously being parsed live)."""

    def __init__(self, stream: io.BufferedIOBase, tee_file):
        self.stream = stream
        self.tee_file = tee_file

    def read(self, n: int = -1) -> bytes:
        data = self.stream.read(n)
        if data:
            self.tee_file.write(data)
            self.tee_file.flush()
        return data

    def close(self) -> None:
        self.stream.close()


class MultiWriter:
    """A minimal, print()-compatible file-like object that fans writes out
    to multiple underlying streams (e.g. real stdout + a saved log file)."""

    def __init__(self, *streams):
        self.streams = streams

    def write(self, data) -> None:
        for s in self.streams:
            s.write(data)

    def flush(self) -> None:
        for s in self.streams:
            s.flush()


def resolve_usbpcap_device(device: str) -> str:
    """Accepts either a bare index ('1') or a full device path
    ('\\\\.\\USBPcap1') and returns the full device path USBPcapCMD.exe
    expects."""
    device = device.strip()
    if device.isdigit():
        return f"\\\\.\\USBPcap{device}"
    return device


def list_usbpcap_devices(usbpcap_exe: str) -> None:
    """Runs USBPcapCMD.exe with no arguments, which prints its interactive
    device list to stdout, and relays that output to the console."""
    try:
        result = subprocess.run([usbpcap_exe], input=b"\n", capture_output=True, timeout=10)
    except FileNotFoundError:
        sys.stderr.write(f"[!] Could not find USBPcapCMD.exe at: {usbpcap_exe}\n")
        sys.exit(1)
    except subprocess.TimeoutExpired as e:
        # USBPcapCMD.exe waits on stdin for a selection; we already fed it a
        # newline above, but if it still hangs just show whatever it printed.
        sys.stdout.write((e.stdout or b"").decode(errors="replace"))
        sys.stderr.write((e.stderr or b"").decode(errors="replace"))
        return
    sys.stdout.write(result.stdout.decode(errors="replace"))
    sys.stderr.write(result.stderr.decode(errors="replace"))


def start_usbpcap_capture(usbpcap_exe: str, device_path: str) -> subprocess.Popen:
    """Launches USBPcapCMD.exe internally, capturing the live pcap stream on
    its stdout pipe. Its stderr is drained on a background thread so any
    warnings/errors it prints don't block the process or get lost."""
    try:
        proc = subprocess.Popen(
            [usbpcap_exe, "-d", device_path, "-A", "-o", "-"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        sys.stderr.write(f"[!] Could not find USBPcapCMD.exe at: {usbpcap_exe}\n")
        sys.exit(1)

    def _drain_stderr():
        for line in iter(proc.stderr.readline, b""):
            sys.stderr.write("[USBPcapCMD] " + line.decode(errors="replace"))
        proc.stderr.close()

    threading.Thread(target=_drain_stderr, daemon=True).start()
    return proc


class PcapReader:
    """Minimal streaming pcap reader: global header + records, no mmap/seek
    requirements, works on a live, non-seekable pipe (sys.stdin.buffer)."""

    def __init__(self, stream: io.BufferedIOBase):
        self.stream = stream
        self.byte_order = "<"  # assume little-endian; corrected after magic check
        self.linktype: Optional[int] = None
        self._read_global_header()

    def _read_exact(self, n: int) -> Optional[bytes]:
        buf = b""
        while len(buf) < n:
            chunk = self.stream.read(n - len(buf))
            if not chunk:
                return None  # EOF / pipe closed
            buf += chunk
        return buf

    def _read_global_header(self) -> None:
        hdr = self._read_exact(PCAP_GLOBAL_HEADER_LEN)
        if hdr is None:
            raise EOFError("Stream closed before pcap global header was received")

        magic = hdr[0:4]
        if magic == b"\xa1\xb2\xc3\xd4":
            self.byte_order = ">"
        elif magic == b"\xd4\xc3\xb2\xa1":
            self.byte_order = "<"
        elif magic == b"\xa1\xb2\x3c\x4d":       # nanosecond-resolution variants
            self.byte_order = ">"
        elif magic == b"\x4d\x3c\xb2\xa1":
            self.byte_order = "<"
        else:
            raise ValueError(f"Unrecognized pcap magic number: {magic.hex()}")

        (self.linktype,) = struct.unpack(self.byte_order + "I", hdr[20:24])

        if self.linktype != LINKTYPE_USBPCAP:
            sys.stderr.write(
                f"[!] Warning: link-type is {self.linktype}, expected "
                f"{LINKTYPE_USBPCAP} (DLT_USBPCAP). Continuing anyway.\n"
            )

    def records(self):
        """Generator yielding raw per-packet capture data (bytes) one at a time."""
        endian = self.byte_order
        while True:
            rec_hdr = self._read_exact(PCAP_RECORD_HEADER_LEN)
            if rec_hdr is None:
                return  # clean EOF
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", rec_hdr)
            data = self._read_exact(incl_len)
            if data is None:
                return  # truncated stream, stop cleanly
            yield data


def parse_usbpcap_payload(record: bytes) -> Optional[Tuple[bool, bytes]]:
    """Strip the USBPcap per-packet header off a raw pcap record.

    Returns (is_device_to_host, usb_payload_bytes) or None if the record is
    too short / malformed / carries no USB data.
    """
    if len(record) < 2:
        return None

    (header_len,) = struct.unpack("<H", record[0:2])
    if header_len < USBPCAP_HDR_FIXED_LEN or header_len > len(record):
        return None

    fixed = record[:USBPCAP_HDR_FIXED_LEN]
    try:
        (_hlen, _irp, _status, _func, _info, _bus, _dev,
         endpoint, _xfer, data_length) = struct.unpack(USBPCAP_HDR_FIXED_FMT, fixed)
    except struct.error:
        return None

    direction_in = bool(endpoint & 0x80)  # bit7 set = device -> host (IN)
    payload = record[header_len:]
    return direction_in, payload


# ============================================================================
# 4. Niimbot frame scanning (byte-stream oriented, handles frames that span
#    or share USB transfer boundaries by keeping a per-direction residual
#    buffer, since USB bulk transfers do not necessarily align 1:1 with
#    protocol frames).
# ============================================================================

class NiimbotFrame:
    __slots__ = ("command_id", "data", "checksum_ok", "raw", "is_crc32", "chunk_number")

    def __init__(self, command_id: int, data: bytes, checksum_ok: bool, raw: bytes,
                 is_crc32: bool = False, chunk_number: Optional[int] = None):
        self.command_id = command_id
        self.data = data
        self.checksum_ok = checksum_ok
        self.raw = raw
        self.is_crc32 = is_crc32
        self.chunk_number = chunk_number


class NiimbotStreamScanner:
    """Feed raw USB payload bytes in; get complete Niimbot frames out.

    Maintains a bounded residual buffer per direction so a frame split
    across two USB transfers is still reassembled correctly.
    """

    MAX_BUFFER = 1 << 20  # 1 MB safety cap per direction

    def __init__(self):
        self._buf = {True: bytearray(), False: bytearray()}

    def feed(self, is_in: bytes, chunk: bytes) -> List[NiimbotFrame]:
        buf = self._buf[is_in]
        buf.extend(chunk)
        if len(buf) > self.MAX_BUFFER:
            # Drop stale garbage rather than growing unbounded on non-Niimbot traffic.
            del buf[: len(buf) - self.MAX_BUFFER]

        frames: List[NiimbotFrame] = []

        while True:
            head_idx = buf.find(NIIMBOT_HEAD)
            if head_idx == -1:
                if len(buf) > 1:
                    del buf[:-1]  # keep last byte in case it's half of 0x55 0x55
                break
            if head_idx > 0:
                del buf[:head_idx]

            # Need at least head(2) + cmd(1) + len(1) to know how much more to wait for.
            if len(buf) < 4:
                break

            cmd = buf[2]
            data_len = buf[3]
            std_total = 2 + 1 + 1 + data_len + 1 + 2  # head+cmd+len+data+chk+tail

            if len(buf) >= std_total and bytes(buf[std_total - 2:std_total]) == NIIMBOT_TAIL:
                raw = bytes(buf[:std_total])
                data = bytes(buf[4:4 + data_len])
                checksum = buf[4 + data_len]
                calc = cmd ^ data_len
                for b in data:
                    calc ^= b
                frames.append(NiimbotFrame(cmd, data, calc == checksum, raw))
                del buf[:std_total]
                continue

            # Fall back: maybe this is a CRC32 firmware-exchange frame instead
            # (head, cmd, chunkHi, chunkLo, len, data..., crc32(4), tail)
            crc_total = 2 + 1 + 2 + 1 + data_len + 4 + 2
            if len(buf) >= 6:
                crc_data_len = buf[5]
                crc_total2 = 2 + 1 + 2 + 1 + crc_data_len + 4 + 2
                if len(buf) >= crc_total2 and bytes(buf[crc_total2 - 2:crc_total2]) == NIIMBOT_TAIL:
                    raw = bytes(buf[:crc_total2])
                    chunk_number = (buf[3] << 8) | buf[4]
                    data = bytes(buf[6:6 + crc_data_len])
                    raw_crc = bytes(buf[6 + crc_data_len: 6 + crc_data_len + 4])
                    frames.append(NiimbotFrame(cmd, data, True, raw, is_crc32=True,
                                                chunk_number=chunk_number))
                    del buf[:crc_total2]
                    continue

            # Not enough bytes yet to decide either shape -> wait for more data,
            # unless the buffer has grown absurdly large for a plausible frame.
            if len(buf) > max(std_total, crc_total, 512):
                # Garbage / false-positive head match; skip just the head bytes
                # and keep scanning rather than stalling forever.
                del buf[:2]
                continue
            break

        return frames


# ============================================================================
# 5. Formatting / logging
# ============================================================================

def hexdump(data: bytes, indent: str = "    ") -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        hex_part = f"{hex_part:<47}"
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{indent}{offset:04x}  {hex_part} |{ascii_part}|")
    return "\n".join(lines) if lines else f"{indent}(empty)"


def command_name(command_id: int, is_in: bool) -> str:
    table = RESPONSE_COMMAND_IDS if is_in else REQUEST_COMMAND_IDS
    return table.get(command_id, "UNKNOWN")


def is_excluded(command_id: int, name: str, exclude_set) -> bool:
    if not exclude_set:
        return False
    return command_id in exclude_set or name.lower() in exclude_set


def build_exclude_set(names_and_ids: List):
    out = set()
    for item in names_and_ids:
        if isinstance(item, int):
            out.add(item)
        else:
            s = str(item).strip()
            if not s:
                continue
            try:
                out.add(int(s, 0))  # accepts "0x21" or "33"
            except ValueError:
                out.add(s.lower())
    return out


def log_frame(seq: int, is_in: bool, frame: NiimbotFrame, exclude_set) -> None:
    name = command_name(frame.command_id, is_in)
    if is_excluded(frame.command_id, name, exclude_set):
        return

    direction = "PRINTER -> HOST (IN)" if is_in else "HOST -> PRINTER (OUT)"
    checksum_flag = "" if frame.checksum_ok else "  [CHECKSUM MISMATCH]"
    kind = "CRC32-FW" if frame.is_crc32 else "STD"

    print(f"[{seq:06d}] {direction}  cmd=0x{frame.command_id:02X} ({name})  "
          f"len={len(frame.data)}  type={kind}{checksum_flag}")
    if frame.is_crc32 and frame.chunk_number is not None:
        print(f"    chunk#={frame.chunk_number}")
    print(hexdump(frame.data))
    print()


# ============================================================================
# 5b. Print-packet run collapsing
#
# Sits between the frame scanner and log_frame(). Consecutive frames whose
# command name is in `truncate_set` (regardless of exact sub-type, e.g. a
# mix of PrintBitmapRow/PrintBitmapRowIndexed/PrintEmptyRow all count
# together as "print data") get tallied instead of printed one-by-one. The
# run breaks — and a summary line is flushed — as soon as:
#   - a non-truncated command appears,
#   - the transfer direction flips,
#   - or the caller explicitly calls flush() (e.g. at end of stream).
# ============================================================================

class PrintRunCollapser:
    def __init__(self, truncate_set):
        self.truncate_set = truncate_set
        self._active = False
        self._direction_in: Optional[bool] = None
        self._first_seq: Optional[int] = None
        self._last_seq: Optional[int] = None
        self._counts: Dict[str, int] = {}
        self._checksum_fail_count = 0

    def _start(self, seq: int, is_in: bool) -> None:
        self._active = True
        self._direction_in = is_in
        self._first_seq = seq
        self._last_seq = seq
        self._counts = {}
        self._checksum_fail_count = 0

    def _tally(self, seq: int, name: str, checksum_ok: bool) -> None:
        self._last_seq = seq
        self._counts[name] = self._counts.get(name, 0) + 1
        if not checksum_ok:
            self._checksum_fail_count += 1

    def flush(self) -> None:
        if not self._active:
            return
        total = sum(self._counts.values())
        direction = "PRINTER -> HOST (IN)" if self._direction_in else "HOST -> PRINTER (OUT)"
        breakdown = ", ".join(f"{name}={n}" for name, n in sorted(self._counts.items()))
        fail_note = f"  [{self._checksum_fail_count} checksum mismatches]" if self._checksum_fail_count else ""
        if self._first_seq == self._last_seq:
            seq_range = f"[{self._first_seq:06d}]"
        else:
            seq_range = f"[{self._first_seq:06d}-{self._last_seq:06d}]"
        print(f"{seq_range} {direction}  *** {total} print packet(s) collapsed *** "
              f"({breakdown}){fail_note}")
        print()
        self._active = False
        self._counts = {}
        self._checksum_fail_count = 0

    def handle(self, seq: int, is_in: bool, frame: NiimbotFrame, exclude_set) -> None:
        """Route one frame through the collapser. Either accumulates it
        silently, flushes a pending summary line, or falls back to a normal
        log_frame() call for commands outside the truncate set."""
        name = command_name(frame.command_id, is_in)

        if name in self.truncate_set:
            if self._active and self._direction_in != is_in:
                self.flush()
            if not self._active:
                self._start(seq, is_in)
            self._tally(seq, name, frame.checksum_ok)
            return

        # Non-truncated command: close out any pending run first, then log normally.
        if self._active:
            self.flush()
        log_frame(seq, is_in, frame, exclude_set)


# ============================================================================
# 6. Main
# ============================================================================

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Streaming Niimbot USB protocol analyzer for USBPcap captures."
    )
    parser.add_argument("-f", "--file", help="Read from a saved .pcap file instead of live capture.")
    parser.add_argument(
        "--live", action="store_true",
        help="Capture live by launching USBPcapCMD.exe internally (Windows, elevated shell). "
             "This is the default mode when -f/--file is not given."
    )
    parser.add_argument(
        "--device", default="1",
        help="USBPcap device to capture from: either an index (e.g. '1', meaning "
             "\\\\.\\USBPcap1) or a full device path. Default: 1."
    )
    parser.add_argument(
        "--usbpcap-exe", default=USBPCAP_CMD_DEFAULT_PATH,
        help=f"Path to USBPcapCMD.exe. Default: {USBPCAP_CMD_DEFAULT_PATH}"
    )
    parser.add_argument(
        "--list-devices", action="store_true",
        help="Run USBPcapCMD.exe to list available capture devices, then exit."
    )
    parser.add_argument(
        "--save-pcap", default=None,
        help="Also write a copy of the raw captured pcap bytes to this file "
             "(works with both --live and -f)."
    )
    parser.add_argument(
        "--save-decoded", default=None,
        help="Also write a copy of the decoded text log to this file, in "
             "addition to printing it to stdout."
    )
    parser.add_argument(
        "--exclude", default="",
        help="Comma-separated list of command names or numeric IDs to hide "
             "(overrides/extends the DISALLOWED_COMMANDS list in the script)."
    )
    parser.add_argument(
        "--truncate-print", dest="truncate_print", action="store_true", default=None,
        help="Collapse consecutive print-data packets (see TRUNCATE_PRINT_COMMANDS) "
             "into a single summary line showing the total count instead of a full "
             "hex dump for every row."
    )
    parser.add_argument(
        "--no-truncate-print", dest="truncate_print", action="store_false",
        help="Force full per-packet logging of print-data packets even if "
             "TRUNCATE_PRINT_PACKETS is True in the script."
    )
    parser.add_argument(
        "--truncate-commands", default="",
        help="Comma-separated list of command names to treat as 'print data' for "
             "--truncate-print, overriding/extending TRUNCATE_PRINT_COMMANDS."
    )
    args = parser.parse_args()

    exclude_list = list(DISALLOWED_COMMANDS)
    if args.exclude:
        exclude_list.extend(part.strip() for part in args.exclude.split(",") if part.strip())
    exclude_set = build_exclude_set(exclude_list)

    truncate_enabled = TRUNCATE_PRINT_PACKETS if args.truncate_print is None else args.truncate_print

    truncate_names = list(TRUNCATE_PRINT_COMMANDS)
    if args.truncate_commands:
        truncate_names.extend(part.strip() for part in args.truncate_commands.split(",") if part.strip())
    truncate_set = {n for n in truncate_names if n}

    if exclude_set:
        sys.stderr.write(f"[*] Excluding commands: {sorted(str(x) for x in exclude_set)}\n")
    else:
        sys.stderr.write("[*] No exclusion filter active — showing all Niimbot commands.\n")

    if truncate_enabled:
        sys.stderr.write(f"[*] Truncating print packets: {sorted(truncate_set)}\n")
    else:
        sys.stderr.write("[*] Print-packet truncation disabled — showing every packet.\n")

    if args.list_devices:
        list_usbpcap_devices(args.usbpcap_exe)
        return

    usbpcap_proc: Optional[subprocess.Popen] = None
    pcap_save_file = None
    decoded_save_file = None
    orig_stdout = sys.stdout

    if args.file:
        stream = open(args.file, "rb")
    else:
        device_path = resolve_usbpcap_device(args.device)
        sys.stderr.write(f"[*] Launching USBPcapCMD.exe on device {device_path} ...\n")
        usbpcap_proc = start_usbpcap_capture(args.usbpcap_exe, device_path)
        stream = usbpcap_proc.stdout

    if args.save_pcap:
        pcap_save_file = open(args.save_pcap, "wb")
        stream = TeeStream(stream, pcap_save_file)

    if args.save_decoded:
        decoded_save_file = open(args.save_decoded, "w", encoding="utf-8")
        sys.stdout = MultiWriter(orig_stdout, decoded_save_file)

    try:
        reader = PcapReader(stream)
    except EOFError as e:
        sys.stderr.write(f"[!] {e}\n")
        sys.exit(1)
    except ValueError as e:
        sys.stderr.write(f"[!] {e}\n")
        sys.exit(1)

    sys.stderr.write(f"[*] pcap link-type={reader.linktype}, byte order="
                      f"{'big' if reader.byte_order == '>' else 'little'}-endian. Listening...\n")

    scanner = NiimbotStreamScanner()
    collapser = PrintRunCollapser(truncate_set) if truncate_enabled else None
    seq = 0

    try:
        for record in reader.records():
            parsed = parse_usbpcap_payload(record)
            if parsed is None:
                continue
            is_in, payload = parsed
            if not payload:
                continue

            for frame in scanner.feed(is_in, payload):
                seq += 1
                name = command_name(frame.command_id, is_in)
                if is_excluded(frame.command_id, name, exclude_set):
                    continue
                if collapser is not None:
                    collapser.handle(seq, is_in, frame, exclude_set)
                else:
                    log_frame(seq, is_in, frame, exclude_set)
                sys.stdout.flush()

    except KeyboardInterrupt:
        sys.stderr.write("\n[*] Interrupted by user, exiting.\n")
    finally:
        if collapser is not None:
            collapser.flush()
        sys.stdout = orig_stdout
        if args.file:
            stream.close()
        if usbpcap_proc is not None:
            usbpcap_proc.terminate()
            try:
                usbpcap_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                usbpcap_proc.kill()
        if pcap_save_file is not None:
            pcap_save_file.close()
        if decoded_save_file is not None:
            decoded_save_file.close()


if __name__ == "__main__":
    main()
