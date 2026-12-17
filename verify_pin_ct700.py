"""Offline plaintext PIN verify on a PC/SC Part 10 pinpad.

Default is a DRY RUN: no VERIFY is sent. Use --live for one real attempt.
"""
import argparse
import datetime
import os
import struct

from smartcard.scard import (
    SCARD_LEAVE_CARD,
    SCARD_PROTOCOL_T0,
    SCARD_PROTOCOL_T1,
    SCARD_S_SUCCESS,
    SCARD_SCOPE_USER,
    SCARD_SHARE_SHARED,
    SCardBeginTransaction,
    SCardConnect,
    SCardControl,
    SCardDisconnect,
    SCardEndTransaction,
    SCardEstablishContext,
    SCardGetErrorMessage,
    SCardReleaseContext,
    SCardTransmit,
)
from smartcard.System import readers

GET_PIN_TRY_COUNTER = bytes.fromhex("80 CA 9F 17 00")
VERIFY_PIN_DIRECT_IOCTL = 0x00312110

# EMV plaintext PIN block template: 2L PP PP FF FF FF FF FF
# The reader fills in L (length) and the BCD digits.
VERIFY_TEMPLATE = bytes.fromhex("00 20 00 80 08 20 FF FF FF FF FF FF FF")
PIN_DIGITS = 4


def check(rc: int, what: str) -> None:
    if rc != SCARD_S_SUCCESS:
        raise RuntimeError(f"{what} failed: {SCardGetErrorMessage(rc)}")


def transmit(hcard, proto, apdu: bytes) -> tuple[bytes, int, int]:
    rc, resp = SCardTransmit(hcard, proto, list(apdu))
    check(rc, "SCardTransmit")
    if len(resp) == 2 and resp[0] == 0x6C:  # wrong Le: resend with the right one
        rc, resp = SCardTransmit(hcard, proto, list(apdu[:-1]) + [resp[1]])
        check(rc, "SCardTransmit")
    buf = bytearray(resp)
    while len(buf) >= 2 and buf[-2] == 0x61:
        le = buf[-1]
        del buf[-2:]
        rc, more = SCardTransmit(hcard, proto, [0x00, 0xC0, 0x00, 0x00, le])
        check(rc, "GET RESPONSE")
        buf.extend(more)
    if len(buf) < 2:
        raise RuntimeError("Card response too short")
    return bytes(buf[:-2]), buf[-2], buf[-1]


def build_verify_payload(apdu: bytes, min_digits: int = PIN_DIGITS,
                         max_digits: int = PIN_DIGITS) -> bytes:
    header = struct.pack(
        "<BBBBBHBBHB3sI",
        30,                                # bTimerOut
        30,                                # bTimerOut2
        0x89,                              # bmFormatString: BCD, offset 1 byte
        0x47,                              # bmPINBlockString: 4-bit length, 7 bytes
        0x04,                              # bmPINLengthFormat: bit offset 4
        (min_digits << 8) | max_digits,    # wPINMaxExtraDigit: min/max
        0x02,                              # bEntryValidationCondition: OK key
        0x01,                              # bNumberMessage
        0x0409,                            # wLangId
        0x00,                              # bMsgIndex
        b"\x00\x00\x00",                   # bTeoPrologue
        len(apdu),                         # ulDataLength
    )
    return header + apdu


def interpret_sw(sw1: int, sw2: int) -> str:
    known = {
        0x9000: "Correct PIN",
        0x6983: "PIN blocked",
        0x6400: "Keypad entry timed out",
        0x6401: "Cancelled on keypad",
        0x6B80: "Reader rejected a parameter in the structure",
    }
    if sw1 == 0x63 and (sw2 & 0xF0) == 0xC0:
        return f"Wrong PIN (remaining tries: {sw2 & 0x0F})"
    return known.get((sw1 << 8) | sw2, f"Status word: {sw1:02X}{sw2:02X}")


def find_tag(data: bytes, wanted: int):
    """Return the value of the first BER-TLV tag found, or None."""
    i = 0
    while i < len(data):
        if data[i] in (0x00, 0xFF):
            i += 1
            continue
        first = data[i]
        tag = first
        i += 1
        if first & 0x1F == 0x1F:
            while i < len(data):
                tag = (tag << 8) | data[i]
                i += 1
                if not data[i - 1] & 0x80:
                    break
        if i >= len(data):
            break
        length = data[i]
        i += 1
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(data[i:i + n], "big")
            i += n
        value = data[i:i + length]
        i += length
        if tag == wanted:
            return value
        if first & 0x20:
            found = find_tag(value, wanted)
            if found is not None:
                return found
    return None


def terminal_values() -> dict:
    """Typical contact terminal data for Algeria (country and currency 012)."""
    now = datetime.datetime.now()
    return {
        0x9F1A: bytes.fromhex("0012"),            # terminal country code
        0x5F2A: bytes.fromhex("0012"),            # currency code (DZD)
        0x9F35: bytes.fromhex("22"),              # terminal type
        0x9F33: bytes.fromhex("E0B8C8"),          # terminal capabilities
        0x9F40: bytes.fromhex("6000F0A001"),      # additional capabilities
        0x9F02: bytes.fromhex("000000000100"),    # amount (no payment is made)
        0x9F03: bytes(6),                         # other amount
        0x9C: bytes(1),                           # transaction type: purchase
        0x9A: bytes.fromhex(now.strftime("%y%m%d")),
        0x9F21: bytes.fromhex(now.strftime("%H%M%S")),
        0x9F37: os.urandom(4),                    # unpredictable number
        0x95: bytes(5),                           # TVR
    }


def build_gpo(fci: bytes) -> bytes:
    """Answer the card's PDOL with terminal data (zeros for unknown tags)."""
    pdol = find_tag(fci, 0x9F38) or b""
    if pdol:
        print("PDOL (9F38):", pdol.hex(" ").upper())
    values = terminal_values()
    data = b""
    i = 0
    while i < len(pdol):
        tag = pdol[i]
        i += 1
        if tag & 0x1F == 0x1F:
            tag = (tag << 8) | pdol[i]
            i += 1
        length = pdol[i]
        i += 1
        value = values.get(tag, b"")
        if len(value) != length:
            value = bytes(length)
        print(f"  tag {tag:X} ({length}): {value.hex().upper()}")
        data += value
    n = len(data)
    return bytes([0x80, 0xA8, 0x00, 0x00, n + 2, 0x83, n]) + data


def print_cvm_list(hcard, proto, gpo: bytes) -> None:
    if gpo[:1] == b"\x80":
        afl = (find_tag(gpo, 0x80) or b"")[2:]
    else:
        afl = find_tag(gpo, 0x94) or b""
    for i in range(0, len(afl) - 3, 4):
        sfi, first, last = afl[i] >> 3, afl[i + 1], afl[i + 2]
        for rec in range(first, last + 1):
            data, s1, s2 = transmit(hcard, proto,
                                    bytes([0x00, 0xB2, rec, (sfi << 3) | 4, 0x00]))
            cvm = find_tag(data, 0x8E) if (s1, s2) == (0x90, 0x00) else None
            if cvm:
                print("CVM list (8E):", cvm.hex(" ").upper())
                return
    print("CVM list not found")


def run(hcard, proto, aid: bytes, live: bool) -> None:
    select = bytes([0x00, 0xA4, 0x04, 0x00, len(aid)]) + aid + b"\x00"
    fci, s1, s2 = transmit(hcard, proto, select)
    print(f"SELECT {aid.hex().upper()} -> SW={s1:02X}{s2:02X}")
    if (s1, s2) != (0x90, 0x00):
        raise RuntimeError("SELECT failed, VERIFY not sent")
    gpo, s1, s2 = transmit(hcard, proto, build_gpo(fci))
    print(f"GPO -> SW={s1:02X}{s2:02X}")
    if (s1, s2) != (0x90, 0x00):
        raise RuntimeError("GPO failed, VERIFY not sent")
    print_cvm_list(hcard, proto, gpo)

    data, s1, s2 = transmit(hcard, proto, GET_PIN_TRY_COUNTER)
    tries = None
    if (s1, s2) == (0x90, 0x00) and data[:3] == b"\x9F\x17\x01" and len(data) >= 4:
        tries = data[3]
        print("PIN tries remaining:", tries)
    else:
        print(f"Try counter not readable (SW={s1:02X}{s2:02X})")

    payload = build_verify_payload(VERIFY_TEMPLATE)
    print(f"PIN_VERIFY_STRUCTURE ({len(payload)} bytes):", payload.hex(" ").upper())

    if not live:
        print("Dry run: VERIFY not sent. Use --live for one real attempt.")
        return
    if tries is not None and tries < 2:
        raise RuntimeError("Fewer than 2 tries left, refusing to send VERIFY")
    if input("Type YES to send ONE VERIFY: ").strip() != "YES":
        print("Aborted.")
        return

    print(f"Enter your {PIN_DIGITS}-digit PIN on the CT700 and press OK...")
    rc, resp = SCardControl(hcard, VERIFY_PIN_DIRECT_IOCTL, list(payload))
    check(rc, "SCardControl")
    print("Raw response:", bytes(resp).hex(" ").upper())
    if len(resp) >= 2:
        print("Result:", interpret_sw(resp[-2], resp[-1]))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--aid", default="A000000520")
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    matches = [r for r in readers() if "CT7" in str(r)]
    if not matches:
        raise RuntimeError("CT7xx reader not found")
    reader_name = str(matches[0])
    print("Using reader:", reader_name)

    rc, hctx = SCardEstablishContext(SCARD_SCOPE_USER)
    check(rc, "SCardEstablishContext")
    try:
        rc, hcard, proto = SCardConnect(
            hctx, reader_name, SCARD_SHARE_SHARED,
            SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1)
        check(rc, "SCardConnect")
        try:
            # Keep other programs from talking to the card mid-sequence
            check(SCardBeginTransaction(hcard), "SCardBeginTransaction")
            try:
                run(hcard, proto, bytes.fromhex(args.aid), args.live)
            finally:
                SCardEndTransaction(hcard, SCARD_LEAVE_CARD)
        finally:
            SCardDisconnect(hcard, SCARD_LEAVE_CARD)
    finally:
        SCardReleaseContext(hctx)


if __name__ == "__main__":
    main()