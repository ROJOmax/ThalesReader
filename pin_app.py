"""Desktop PIN verification app. Keep verify_pin_ct700.py in the same folder."""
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


def select_application(hcard, proto):
    for hex_aid in AIDS:
        aid = bytes.fromhex(hex_aid)
        apdu = bytes([0, 0xA4, 4, 0, len(aid)]) + aid + b"\x00"
        fci, s1, s2 = emv.transmit(hcard, proto, apdu)
        if (s1, s2) == (0x90, 0x00):
            return fci
    raise RuntimeError("No supported application on this card")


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


def session(post, cancel, allow_last_try):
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

        fci = select_application(hcard, proto)
        gpo, s1, s2 = emv.transmit(hcard, proto, emv.build_gpo(fci))
        if (s1, s2) != (0x90, 0x00):
            raise RuntimeError(f"GPO failed ({s1:02X}{s2:02X})")
        post("details", card_details(list(read_records(hcard, proto, gpo))))

        data, s1, s2 = emv.transmit(hcard, proto, emv.GET_PIN_TRY_COUNTER)
        tries = data[3] if (s1, s2) == (0x90, 0x00) and len(data) >= 4 else None
        if tries == 0:
            return post("blocked", "PIN is blocked. Contact your bank.")
        if tries == 1 and not allow_last_try:
            return post("last", "Only 1 try left. A wrong PIN will block it.")

        left = "" if tries is None else f" ({tries} tries left)"
        post("status", f"Enter your PIN on the reader and press OK{left}")
        payload = emv.build_verify_payload(emv.VERIFY_TEMPLATE)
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
        self.geometry("520x330")
        self.events = queue.Queue()
        self.cancel = threading.Event()
        self.allow_last_try = False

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
        allow, self.allow_last_try = self.allow_last_try, False
        self.cancel.clear()
        self.info.config(text="")
        self.button.config(state="disabled")
        self.cancel_button.config(state="normal")
        threading.Thread(target=self.work, args=(allow,), daemon=True).start()

    def work(self, allow_last_try):
        try:
            session(self.post, self.cancel, allow_last_try)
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
                self.info.config(text="\n".join(f"{k:12}: {v}" for k, v in value.items()))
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
                self.button.config(text="Use my last try")
                self.allow_last_try = True
            elif kind == "done":
                self.button.config(state="normal")
                self.cancel_button.config(state="disabled")
        self.after(100, self.poll)


if __name__ == "__main__":
    App().mainloop()