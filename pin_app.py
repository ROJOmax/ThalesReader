"""Desktop PIN verification app. Keep verify_pin_ct700.py in the same folder."""
import datetime
import queue
import threading
import time
import tkinter as tk

from smartcard.scard import *
from smartcard.System import readers

import verify_pin_ct700 as emv

AIDS = ["A000000520", "A0000002802010"]


class Cancelled(Exception):
    pass


# ---------- card logic (runs in a worker thread, never touches the GUI) ----------

def wait_for_card(hctx, reader, cancel, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if cancel.is_set():
            raise Cancelled()
        rc, hcard, proto = SCardConnect(
            hctx, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1)
        if rc == SCARD_S_SUCCESS:
            return hcard, proto
        time.sleep(0.5)
    raise RuntimeError("No card inserted")


def select(hcard, proto, name):
    apdu = bytes([0, 0xA4, 4, 0, len(name)]) + name + b"\x00"
    fci, s1, s2 = emv.transmit(hcard, proto, apdu)
    return fci if (s1, s2) == (0x90, 0x00) else None


def directory_entries(record):
    """Yield every application entry (tag 61) in a directory record."""
    body = emv.find_tag(record, 0x70) or b""
    i = 0
    while i + 1 < len(body):
        tag, length = body[i], body[i + 1]
        i += 2
        if length == 0x81:
            length = body[i]
            i += 1
        if tag == 0x61:
            yield body[i:i + length]
        i += length

# read all aids from the card and return a list of (label, aid_hex) tuples, best priority first
# def list_applications(hcard, proto):
#     """Return [(label, aid_hex)], best priority first."""
#     found = []
#     fci = select(hcard, proto, b"1PAY.SYS.DDF01")
#     sfi = emv.find_tag(fci, 0x88) if fci else None
#     if sfi:
#         for rec in range(1, 17):
#             data, s1, s2 = emv.transmit(
#                 hcard, proto, bytes([0, 0xB2, rec, (sfi[0] << 3) | 4, 0]))
#             if (s1, s2) != (0x90, 0x00):
#                 break
#             for entry in directory_entries(data):
#                 aid = emv.find_tag(entry, 0x4F)
#                 if aid:
#                     label = (emv.find_tag(entry, 0x50) or b"").decode("latin-1")
#                     prio = (emv.find_tag(entry, 0x87) or b"\x0f")[0] & 0x0F
#                     found.append((prio or 15, label or aid.hex().upper(),
#                                   aid.hex().upper()))
#     if not found:  # no directory: try the AIDs we know
#         for hex_aid in AIDS:
#             if select(hcard, proto, bytes.fromhex(hex_aid)) is not None:
#                 found.append((15, hex_aid, hex_aid))
#     if not found:
#         raise RuntimeError("No supported application on this card")
#     return [(label, aid) for _, label, aid in sorted(found, key=lambda f: f[0])]


# livret epargne aid
LIVRET_AID = bytes.fromhex("A000000520")

# read only cnap
def list_applications(hcard, proto):
    fci = select(hcard, proto, LIVRET_AID)
    if fci is None or emv.find_tag(fci, 0x84) != LIVRET_AID:
        raise RuntimeError("Not a CNEP card")
    return [("Livret Epargne", LIVRET_AID.hex().upper())]


def supports_plaintext_pin(records):
    for record in records:
        cvm = emv.find_tag(record, 0x8E)
        if cvm:  # 8 bytes of amounts, then 2-byte rules
            return any(cvm[i] & 0x3F in (0x01, 0x03)
                       for i in range(8, len(cvm) - 1, 2))
    return False


def read_records(hcard, proto, gpo):
    if gpo[:1] == b"\x80":
        afl = (emv.find_tag(gpo, 0x80) or b"")[2:]
    else:
        afl = emv.find_tag(gpo, 0x94) or b""
    for i in range(0, len(afl) - 3, 4):
        sfi = afl[i] >> 3
        for rec in range(afl[i + 1], afl[i + 2] + 1):
            data, s1, s2 = emv.transmit(
                hcard, proto, bytes([0, 0xB2, rec, (sfi << 3) | 4, 0]))
            if (s1, s2) == (0x90, 0x00):
                yield data


def card_details(records):
    def first(tag):
        return next((v for r in records if (v := emv.find_tag(r, tag))), b"")

    pan = first(0x5A).hex().upper().rstrip("F")
    if not pan:  # fall back to Track 2 equivalent data
        pan = first(0x57).hex().upper().split("D")[0]
    expiry = first(0x5F24).hex()  # YYMMDD
    name = first(0x5F20).decode("latin-1").strip()
    # Show only first 6 and last 4 digits of the card number
    masked = pan[:6] + "*" * (len(pan) - 10) + pan[-4:] if len(pan) > 10 else "-"
    return {
        "Cardholder": name or "-",
        "Card number": masked,
        "Expiry": f"{expiry[2:4]}/{expiry[:2]}" if len(expiry) == 6 else "-",
    }


def extra_details(fci, records):
    """Return (operator fields, technical fields). No Track 1/2 data."""
    def first(tag):
        return next((v for d in [fci] + records if (v := emv.find_tag(d, tag))), b"")

    def shown(tag):
        return first(tag).hex().upper() or "-"

    start, end = first(0x5F25).hex(), first(0x5F24).hex()  # YYMMDD
    today = datetime.date.today().strftime("%y%m%d")
    if not end:
        validity = "-"
    elif end < today:
        validity = "EXPIRED"
    elif start and start > today:
        validity = "Not yet valid"
    else:
        validity = "Valid"
    country = shown(0x5F28)
    operator = {
        "Validity": validity,
        "Application": (first(0x9F12) or first(0x50)).decode("latin-1") or "-",
        "Issuer country": "Algeria" if country == "0012" else country,
    }
    technical = {
        "AID": shown(0x84),
        "Valid from (YYMMDD)": start or "-",
        "Card sequence number": shown(0x5F34),
        "Currency": shown(0x9F42),
        "Preferred language": first(0x5F2D).decode("latin-1") or "-",
        "Service code": shown(0x5F30),
        "Usage control": shown(0x9F07),
    }
    return operator, technical


def session(post, cancel, confirmed=None, aid=None, ask_choice=False):
    """One complete attempt: detect, read, verify."""
    matches = [str(r) for r in readers() if "CT7" in str(r)]
    if not matches:
        raise RuntimeError("Pinpad reader not found")
    rc, hctx = SCardEstablishContext(SCARD_SCOPE_USER)
    emv.check(rc, "SCardEstablishContext")
    hcard = None
    try:
        post("status", "Insert your card...")
        hcard, proto = wait_for_card(hctx, matches[0], cancel)
        post("status", "Reading card, do not remove it...")
        emv.check(SCardBeginTransaction(hcard), "SCardBeginTransaction")

        apps = list_applications(hcard, proto)
        if aid not in [a for _, a in apps]:
            if ask_choice and len(apps) > 1:
                return post("choose", apps)
            aid = apps[0][1]
        fci = select(hcard, proto, bytes.fromhex(aid))
        if fci is None:
            raise RuntimeError("Application refused (it may be blocked)")
        command = emv.build_gpo(fci)
        if proto == SCARD_PROTOCOL_T1:
            command += b"\x00"
        gpo, s1, s2 = emv.transmit(hcard, proto, command)
        if (s1, s2) != (0x90, 0x00):
            raise RuntimeError(f"GPO failed ({s1:02X}{s2:02X})")
        records = list(read_records(hcard, proto, gpo))
        details = card_details(records)
        operator, technical = extra_details(fci, records)
        post("details", {**details, **operator})
        atc, s1, s2 = emv.transmit(hcard, proto, bytes.fromhex("80CA9F3600"))
        value = emv.find_tag(atc, 0x9F36) if (s1, s2) == (0x90, 0x00) else None
        technical["Transaction counter"] = str(int.from_bytes(value, "big")) if value else "-"
        post("tech", technical)
        if not supports_plaintext_pin(records):
            return post("error", "This card does not support offline plaintext PIN")
        card = details["Card number"]

        data, s1, s2 = emv.transmit(hcard, proto, emv.GET_PIN_TRY_COUNTER)
        tries = data[3] if (s1, s2) == (0x90, 0x00) and len(data) >= 4 else None
        post("details", {"PIN tries": "-" if tries is None else str(tries)})
        if tries == 0:
            return post("blocked", "PIN is blocked. Contact your bank.")
        if tries in (1, None) and confirmed != card:
            return post("last", "Only 1 try left. A wrong PIN will block it."
                        if tries else "Try counter unreadable. A wrong PIN may block the card.")

        left = "" if tries is None else f" ({tries} tries left)"
        post("status", f"Enter your PIN on the reader and press OK{left}")
        payload = emv.build_verify_payload(emv.VERIFY_TEMPLATE, 4, 12)
        rc, resp = SCardControl(hcard, emv.VERIFY_PIN_DIRECT_IOCTL, list(payload))
        emv.check(rc, "PIN entry")
        if len(resp) < 2:
            raise RuntimeError("No status word from reader")

        sw1, sw2 = resp[-2], resp[-1]
        if (sw1, sw2) == (0x90, 0x00):
            post("ok", "PIN correct")
        elif sw1 == 0x63 and sw2 & 0xF0 == 0xC0 and sw2 & 0x0F:
            post("wrong", f"Wrong PIN. Tries left: {sw2 & 0x0F}")
        elif (sw1, sw2) in ((0x63, 0xC0), (0x69, 0x83)):
            post("blocked", "Wrong PIN. The PIN is now blocked.")
        else:  # timeout, cancel, or another error
            post("error", emv.interpret_sw(sw1, sw2))
    finally:
        if hcard is not None:
            SCardEndTransaction(hcard, SCARD_LEAVE_CARD)
            SCardDisconnect(hcard, SCARD_RESET_CARD)  # forget the verified state
        SCardReleaseContext(hctx)


# ---------- GUI (main thread only) ----------

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Card PIN Verification")
        self.geometry("520x440")
        self.events = queue.Queue()
        self.cancel = threading.Event()
        self.confirmed = self.card = None

        self.status = tk.Label(self, text="Press Start to begin",
                               font=("Segoe UI", 13), wraplength=480)
        self.status.pack(pady=18)
        self.info = tk.Label(self, font=("Consolas", 12), justify="left")
        self.info.pack(pady=8)
        self.button = tk.Button(self, text="Start card insertion",
                                width=26, command=self.start)
        self.button.pack(pady=12)
        self.cancel_button = tk.Button(self, text="Cancel", width=26,
                                       state="disabled", command=self.cancel.set)
        self.cancel_button.pack()
        self.after(100, self.poll)

    def show(self, text, color="black"):
        self.status.config(text=text, fg=color)

    def post(self, kind, value):
        self.events.put((kind, value))

    def start(self):
        confirmed, self.confirmed = self.confirmed, None
        self.cancel.clear()
        self.info.config(text="")
        self.button.config(state="disabled")
        self.cancel_button.config(state="normal")
        threading.Thread(target=self.work, args=(confirmed,), daemon=True).start()

    def work(self, confirmed):
        try:
            session(self.post, self.cancel, confirmed)
        except Cancelled:
            self.post("error", "Cancelled")
        except Exception as exc:
            self.post("error", str(exc))
        finally:
            self.post("done", None)

    def poll(self):
        while not self.events.empty():
            kind, value = self.events.get()
            if kind == "status":
                self.show(value)
            elif kind == "details":
                self.card = value.get("Card number", self.card)
                lines = [f"{k:14}: {v}" for k, v in value.items()]
                old = self.info.cget("text")
                self.info.config(text="\n".join(([old] if old else []) + lines))
                self.cancel_button.config(state="disabled")
            elif kind == "ok":
                self.show(value, "green")
                self.button.config(text="Start card insertion")
            elif kind in ("wrong", "blocked", "error"):
                self.show(value, "red")
                self.button.config(text="Try again" if kind == "wrong"
                                   else "Start card insertion")
            elif kind == "last":
                self.show(value, "darkorange")
                self.button.config(text="Continue anyway")
                self.confirmed = self.card
            elif kind == "done":
                self.button.config(state="normal")
                self.cancel_button.config(state="disabled")
        self.after(100, self.poll)


if __name__ == "__main__":
    App().mainloop()