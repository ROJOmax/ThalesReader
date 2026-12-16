"""Modern UI. Keep pin_app.py and verify_pin_ct700.py in the same folder."""
import queue
import threading

import customtkinter as ctk

from pin_app import Cancelled, session

GREEN, RED, ORANGE, BLUE = "#16a34a", "#dc2626", "#d97706", "#2563eb"
MUTED = ("gray40", "gray65")
FIELDS = ("Cardholder", "Card number", "Expiry")


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Card PIN Verification")
        self.geometry("480x560")
        self.minsize(440, 540)
        self.events = queue.Queue()
        self.cancel = threading.Event()
        self.allow_last_try = False

        ctk.CTkLabel(self, text="PIN Verification",
                     font=("Segoe UI", 26, "bold")).pack(pady=(28, 2))
        ctk.CTkLabel(self, text="Insert a card and use the reader keypad",
                     font=("Segoe UI", 13), text_color=MUTED).pack()

        # Card details panel
        card = ctk.CTkFrame(self, corner_radius=16)
        card.pack(fill="x", padx=28, pady=22)
        self.values = {}
        for name in FIELDS:
            ctk.CTkLabel(card, text=name.upper(), font=("Segoe UI", 11),
                         text_color=MUTED).pack(anchor="w", padx=20, pady=(12, 0))
            value = ctk.CTkLabel(card, text="—", font=("Consolas", 18))
            value.pack(anchor="w", padx=20)
            self.values[name] = value
        ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

        # Status banner and progress bar
        self.status = ctk.CTkLabel(
            self, text="Ready", height=56, corner_radius=12, fg_color=BLUE,
            text_color="white", font=("Segoe UI", 14, "bold"), wraplength=390)
        self.status.pack(fill="x", padx=28)
        self.progress = ctk.CTkProgressBar(self, mode="indeterminate", height=6)
        self.progress.pack(fill="x", padx=40, pady=14)
        self.progress.set(0)

        self.button = ctk.CTkButton(self, text="Start card insertion", height=44,
                                    corner_radius=12, font=("Segoe UI", 15, "bold"),
                                    command=self.start)
        self.button.pack(fill="x", padx=28, pady=(8, 8))
        self.cancel_button = ctk.CTkButton(
            self, text="Cancel", height=36, corner_radius=12, state="disabled",
            fg_color="transparent", border_width=1, text_color=MUTED,
            command=self.cancel.set)
        self.cancel_button.pack(fill="x", padx=28)
        self.after(100, self.poll)

    def show(self, text, color=BLUE):
        self.status.configure(text=text, fg_color=color)

    def post(self, kind, value):
        self.events.put((kind, value))

    def start(self):
        allow, self.allow_last_try = self.allow_last_try, False
        self.cancel.clear()
        for label in self.values.values():
            label.configure(text="—")
        self.button.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self.progress.start()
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
                for name, text in value.items():
                    self.values[name].configure(text=text)
                self.cancel_button.configure(state="disabled")
            elif kind == "ok":
                self.show("✓  " + value, GREEN)
                self.button.configure(text="Start card insertion")
            elif kind in ("wrong", "blocked", "error"):
                self.show("✕  " + value, RED)
                self.button.configure(
                    text="Try again" if kind == "wrong" else "Start card insertion")
            elif kind == "last":
                self.show(value, ORANGE)
                self.button.configure(text="Use my last try")
                self.allow_last_try = True
            elif kind == "done":
                self.progress.stop()
                self.progress.set(0)
                self.button.configure(state="normal")
                self.cancel_button.configure(state="disabled")
        self.after(100, self.poll)


if __name__ == "__main__":
    ctk.set_appearance_mode("system")   # follows Windows light/dark mode
    ctk.set_default_color_theme("blue")
    App().mainloop()