"""Modern UI. Keep pin_app.py and verify_pin_ct700.py in the same folder."""
import queue
import threading

import customtkinter as ctk

from pin_app import Cancelled, session

GREEN, RED, ORANGE, BLUE = "#16a34a", "#dc2626", "#d97706", "#2563eb"
MUTED = ("gray40", "gray65")
FIELDS = ("Cardholder", "Card number", "Expiry", "Validity",
          "Application", "Issuer country", "PIN tries")


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Card PIN Verification")
        self.geometry("560x680")
        self.minsize(520, 660)
        self.technical = {}
        self.events = queue.Queue()
        self.cancel = threading.Event()
        self.confirmed = self.card = self.aid = None
        self.choices = None

        ctk.CTkLabel(self, text="PIN Verification",
                     font=("Segoe UI", 26, "bold")).pack(pady=(28, 2))
        ctk.CTkLabel(self, text="Insert a card and use the reader keypad",
                     font=("Segoe UI", 13), text_color=MUTED).pack()

        # Card details panel
        card = ctk.CTkFrame(self, corner_radius=16)
        card.pack(fill="x", padx=28, pady=22)
        self.values = {}
        card.grid_columnconfigure((0, 1), weight=1)
        for i, name in enumerate(FIELDS):
            cell = ctk.CTkFrame(card, fg_color="transparent")
            cell.grid(row=i // 2, column=i % 2, sticky="w", padx=20, pady=8)
            ctk.CTkLabel(cell, text=name.upper(), font=("Segoe UI", 11),
                         text_color=MUTED).pack(anchor="w")
            value = ctk.CTkLabel(cell, text="—", font=("Consolas", 16),
                                 wraplength=220, justify="left")
            value.pack(anchor="w")
            self.values[name] = value
        self.tech_button = ctk.CTkButton(
            card, text="Technical details", height=28, state="disabled",
            command=self.show_technical)
        self.tech_button.grid(row=3, column=1, sticky="e", padx=20, pady=8)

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

    def show_technical(self):
        window = ctk.CTkToplevel(self)
        window.title("Technical details")
        text = "\n".join(f"{k:22} {v}" for k, v in self.technical.items())
        ctk.CTkLabel(window, text=text, font=("Consolas", 13),
                     justify="left").pack(padx=24, pady=24)
        window.after(200, window.lift)

    def post(self, kind, value):
        self.events.put((kind, value))

    def start(self):
        confirmed, self.confirmed = self.confirmed, None
        self.clear_choices()
        self.cancel.clear()
        for label in self.values.values():
            label.configure(text="—", text_color=("gray10", "gray90"))
        self.tech_button.configure(state="disabled")
        self.button.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self.progress.start()
        threading.Thread(target=self.work, args=(confirmed, self.aid), daemon=True).start()

    def clear_choices(self):
        if self.choices:
            self.choices.destroy()
            self.choices = None

    def show_choices(self, apps):
        self.clear_choices()
        self.choices = ctk.CTkFrame(self, fg_color="transparent")
        self.choices.pack(fill="x", padx=28, before=self.button)
        for label, aid in apps:
            ctk.CTkButton(self.choices, text=label,
                          command=lambda a=aid: self.pick(a)).pack(fill="x", pady=3)
        self.geometry("480x680")

    def pick(self, aid):
        self.aid = aid
        self.start()

    def work(self, confirmed, aid):
        try:
            session(self.post, self.cancel, confirmed, aid, ask_choice=True)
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
            elif kind == "tech":
                self.technical = value
                self.tech_button.configure(state="normal")
            elif kind == "choose":
                self.show("Choose an application, keep the card inserted")
                self.show_choices(value)
            elif kind == "details":
                self.card = value.get("Card number", self.card)
                for name, text in value.items():
                    self.values[name].configure(text=text)
                    if text in ("EXPIRED", "Not yet valid"):
                        self.values[name].configure(text_color=RED)
                self.cancel_button.configure(state="disabled")
            elif kind == "ok":
                self.aid = None
                self.show("✓  " + value, GREEN)
                self.button.configure(text="Start card insertion")
            elif kind in ("wrong", "blocked", "error"):
                if kind != "wrong":
                    self.aid = None
                self.show("✕  " + value, RED)
                self.button.configure(
                    text="Try again" if kind == "wrong" else "Start card insertion")
            elif kind == "last":
                self.show(value, ORANGE)
                self.button.configure(text="Continue anyway")
                self.confirmed = self.card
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