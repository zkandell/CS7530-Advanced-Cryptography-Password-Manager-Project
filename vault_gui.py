# vault_gui.py — Basic Tkinter GUI & Live Memory/Disk Inspector for CS 7530 Credential Vault


import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from tkinter.scrolledtext import ScrolledText
from typing import Optional

from cryptography.exceptions import InvalidTag

from vault_core import PasswordGenerator
from vault_model import Vault, Credential


AUTO_LOCK_SECONDS = 120
CLIPBOARD_CLEAR_SECONDS = 15


class CredentialDialog(tk.Toplevel):
    # Simple modal dialog for adding or editing a credential.

    MIN_PW_LENGTH = 8
    MAX_PW_LENGTH = 40
    DEFAULT_PW_LENGTH = 16

    def __init__(self, parent: tk.Tk, cred: Optional[Credential] = None):
        super().__init__(parent)
        self.title("Edit Credential" if cred else "Add Credential")
        self.resizable(False, False)
        self.result: Optional[dict] = None

        frame = ttk.Frame(self, padding=12)
        frame.grid(row=0, column=0, sticky="nsew")

        self.vars = {
            "title": tk.StringVar(value=cred.title if cred else ""),
            "url": tk.StringVar(value=cred.url if cred else ""),
            "username": tk.StringVar(value=cred.username if cred else ""),
            "password": tk.StringVar(value=cred.password if cred else ""),
            "notes": tk.StringVar(value=cred.notes if cred else ""),
        }

        top_fields = [
            ("Title:", "title"),
            ("URL:", "url"),
            ("Username:", "username"),
            ("Password:", "password"),
        ]
        for row_idx, (label, key) in enumerate(top_fields):
            ttk.Label(frame, text=label).grid(row=row_idx, column=0, sticky="w", pady=4)
            entry = ttk.Entry(frame, textvariable=self.vars[key], width=40)
            entry.grid(row=row_idx, column=1, padx=(8, 4), pady=4, sticky="ew")

        self.entropy_label = ttk.Label(frame, text="", width=11, anchor="e")
        self.entropy_label.grid(row=3, column=2, padx=(4, 0))

        self.gen_btn = ttk.Button(frame, text="Generate", command=self._on_generate)
        self.gen_btn.grid(row=3, column=3, padx=(4, 0))

        # Password generator options directly below the Password field
        self.pw_length = tk.IntVar(value=self.DEFAULT_PW_LENGTH)
        self.use_lower = tk.BooleanVar(value=True)
        self.use_upper = tk.BooleanVar(value=True)
        self.use_digits = tk.BooleanVar(value=True)
        self.use_special = tk.BooleanVar(value=True)

        gen_opts = ttk.Frame(frame, padding=(0, 2, 0, 6))
        gen_opts.grid(row=4, column=1, columnspan=3, padx=(8, 0), sticky="ew")
        gen_opts.columnconfigure(1, weight=1)

        ttk.Label(gen_opts, text="Length:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.length_value_label = ttk.Label(gen_opts, text=str(self.DEFAULT_PW_LENGTH), width=3, anchor="e")
        self.length_value_label.grid(row=0, column=2, padx=(6, 0))
        self.length_scale = ttk.Scale(
            gen_opts,
            from_=self.MIN_PW_LENGTH,
            to=self.MAX_PW_LENGTH,
            orient="horizontal",
            value=self.DEFAULT_PW_LENGTH,
        )
        self.length_scale.grid(row=0, column=1, sticky="ew")

        checks_frame = ttk.Frame(gen_opts)
        checks_frame.grid(row=1, column=0, columnspan=3, sticky="w", pady=(4, 0))

        checkbox_specs = [
            ("Lower (a-z)", self.use_lower),
            ("Upper (A-Z)", self.use_upper),
            ("Numeric (0-9)", self.use_digits),
            ("Special (!@#)", self.use_special),
        ]
        for text, var in checkbox_specs:
            ttk.Checkbutton(
                checks_frame,
                text=text,
                variable=var,
                command=self._on_options_change,
            ).pack(side="left", padx=(0, 8))

        self.length_scale.config(command=self._on_length_change)

        ttk.Label(frame, text="Notes:").grid(row=5, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=self.vars["notes"], width=40).grid(
            row=5, column=1, padx=(8, 4), pady=4, sticky="ew"
        )

        btn_row = ttk.Frame(frame)
        btn_row.grid(row=6, column=0, columnspan=4, pady=(12, 0), sticky="e")
        ttk.Button(btn_row, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btn_row, text="Save", command=self._on_save).pack(side="right")

        self._update_entropy()

        self.transient(parent)
        self.grab_set()
        self.wait_window(self)

    def _on_length_change(self, value: str) -> None:
        length = int(round(float(value)))
        if length == self.pw_length.get():
            return
        self.pw_length.set(length)
        self.length_value_label.config(text=str(length))
        self._on_options_change()

    def _on_options_change(self) -> None:
        if self._update_entropy():
            self._on_generate()

    def _update_entropy(self) -> bool:
        length = self.pw_length.get()
        use_lower = self.use_lower.get()
        use_upper = self.use_upper.get()
        use_digits = self.use_digits.get()
        use_special = self.use_special.get()

        has_pool = any((use_lower, use_upper, use_digits, use_special))
        self.gen_btn.config(state="normal" if has_pool else "disabled")

        entropy = PasswordGenerator.calculate_entropy(
            length=length,
            use_lower=use_lower,
            use_upper=use_upper,
            use_digits=use_digits,
            use_special=use_special,
        )
        self.entropy_label.config(text=f"{entropy:.1f} bits")
        return has_pool

    def _on_generate(self) -> None:
        try:
            pw, entropy = PasswordGenerator.generate(
                length=self.pw_length.get(),
                use_lower=self.use_lower.get(),
                use_upper=self.use_upper.get(),
                use_digits=self.use_digits.get(),
                use_special=self.use_special.get(),
            )
        except ValueError:
            self._update_entropy()
            return
        self.vars["password"].set(pw)
        self.entropy_label.config(text=f"{entropy:.1f} bits")

    def _on_save(self) -> None:
        if not self.vars["title"].get().strip():
            messagebox.showwarning("Missing Title", "Title is required.", parent=self)
            return
        self.result = {k: v.get() for k, v in self.vars.items()}
        self.destroy()


class VaultApp(tk.Tk):
    # Main application window with credential list and Memory vs. Disk inspector.

    def __init__(self):
        super().__init__()
        self.title("CS 7530 — Secure Local Credential Vault")
        self.geometry("1120x660")

        self.vault = Vault()
        self._lock_seconds_left = AUTO_LOCK_SECONDS
        self._lock_job: Optional[str] = None
        self._clipboard_job: Optional[str] = None

        self._build_ui()
        self._bind_activity_resets()
        self._refresh_ui()

    def _build_ui(self) -> None:
        # Top control bar
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")

        ttk.Button(top, text="New Vault", command=self._new_vault).pack(side="left", padx=2)
        ttk.Button(top, text="Open / Unlock", command=self._open_vault).pack(side="left", padx=2)
        self.lock_btn = ttk.Button(top, text="Lock Vault", command=self._lock_vault)
        self.lock_btn.pack(side="left", padx=2)
        self.rekey_btn = ttk.Button(top, text="Change Master PW", command=self._change_master_pw)
        self.rekey_btn.pack(side="left", padx=2)

        self.status_label = ttk.Label(top, text="Status: NO VAULT LOADED", font=("TkDefaultFont", 10, "bold"))
        self.status_label.pack(side="right", padx=8)

        # Horizontal split: Left = Vault Controls, Right = Memory vs Disk Inspector
        main_pane = ttk.PanedWindow(self, orient="horizontal")
        main_pane.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        # --- Left Pane: Credentials ---
        left = ttk.Frame(main_pane, padding=4)
        main_pane.add(left, weight=1)

        cols = ("title", "username", "url")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("title", text="Title")
        self.tree.heading("username", text="Username")
        self.tree.heading("url", text="URL")
        self.tree.column("title", width=150)
        self.tree.column("username", width=140)
        self.tree.column("url", width=170)
        self.tree.pack(fill="both", expand=True)

        actions = ttk.Frame(left, padding=(0, 6, 0, 0))
        actions.pack(fill="x")
        self.add_btn = ttk.Button(actions, text="Add", command=self._add_cred)
        self.edit_btn = ttk.Button(actions, text="Edit", command=self._edit_cred)
        self.del_btn = ttk.Button(actions, text="Delete", command=self._delete_cred)
        self.copy_btn = ttk.Button(actions, text="Copy PW", command=self._copy_pw)

        for btn in (self.add_btn, self.edit_btn, self.del_btn, self.copy_btn):
            btn.pack(side="left", padx=2)

        self.clip_label = ttk.Label(actions, text="")
        self.clip_label.pack(side="right")

        # --- Right Pane: Live Crypto Inspector (RAM vs Disk) ---
        inspector_pane = ttk.PanedWindow(main_pane, orient="vertical")
        main_pane.add(inspector_pane, weight=1)

        mem_frame = ttk.LabelFrame(inspector_pane, text="In-Memory / RAM (Decrypted State)", padding=4)
        inspector_pane.add(mem_frame, weight=1)
        self.mem_text = ScrolledText(mem_frame, wrap="none", font=("Courier", 10), height=14)
        self.mem_text.pack(fill="both", expand=True)

        disk_frame = ttk.LabelFrame(inspector_pane, text="On-Disk / vault.json (Encrypted Storage)", padding=4)
        inspector_pane.add(disk_frame, weight=1)
        self.disk_text = ScrolledText(disk_frame, wrap="none", font=("Courier", 10), height=14)
        self.disk_text.pack(fill="both", expand=True)

    def _bind_activity_resets(self) -> None:
        self.bind_all("<Key>", lambda _e: self._reset_watchdog())
        self.bind_all("<Button-1>", lambda _e: self._reset_watchdog())

    def _reset_watchdog(self) -> None:
        if not self.vault.is_locked:
            self._lock_seconds_left = AUTO_LOCK_SECONDS

    def _tick_watchdog(self) -> None:
        if self.vault.is_locked:
            return
        self._lock_seconds_left -= 1
        if self._lock_seconds_left <= 0:
            self._lock_vault()
            messagebox.showinfo("Auto-Locked", "Vault locked due to inactivity.")
            return
        self.status_label.config(
            text=f"UNLOCKED ({self.vault.filepath.name}) | Auto-lock: {self._lock_seconds_left}s"
        )
        self._lock_job = self.after(1000, self._tick_watchdog)

    def _refresh_ui(self) -> None:
        unlocked = not self.vault.is_locked
        state = "normal" if unlocked else "disabled"

        for widget in (self.lock_btn, self.rekey_btn, self.add_btn, self.edit_btn, self.del_btn, self.copy_btn):
            widget.config(state=state)

        # Refresh tree
        for item in self.tree.get_children():
            self.tree.delete(item)
        if unlocked:
            for cred in self.vault.credentials:
                self.tree.insert("", "end", iid=cred.id, values=(cred.title, cred.username, cred.url))
            self.status_label.config(
                text=f"UNLOCKED ({self.vault.filepath.name}) | Auto-lock: {self._lock_seconds_left}s"
            )
        else:
            name = self.vault.filepath.name if self.vault.filepath else "None"
            self.status_label.config(text=f"LOCKED ({name})")

        # Refresh Memory & Disk inspector panes
        self.mem_text.config(state="normal")
        self.mem_text.delete("1.0", "end")
        self.mem_text.insert("1.0", self.vault.get_memory_snapshot())
        self.mem_text.config(state="disabled")

        self.disk_text.config(state="normal")
        self.disk_text.delete("1.0", "end")
        self.disk_text.insert("1.0", self.vault.get_disk_snapshot())
        self.disk_text.config(state="disabled")

    def _new_vault(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Create New Vault",
            defaultextension=".json",
            filetypes=[("Vault JSON", "*.json")],
        )
        if not path:
            return
        pw = simpledialog.askstring("Master Passphrase", "Enter new master passphrase:", show="*", parent=self)
        if not pw:
            return

        self.vault.create(path, pw)
        self._lock_seconds_left = AUTO_LOCK_SECONDS
        self._refresh_ui()
        if self._lock_job:
            self.after_cancel(self._lock_job)
        self._lock_job = self.after(1000, self._tick_watchdog)

    def _open_vault(self) -> None:
        path = filedialog.askopenfilename(
            title="Open Vault",
            filetypes=[("Vault JSON", "*.json")],
        )
        if not path:
            return
        pw = simpledialog.askstring("Unlock Vault", "Enter master passphrase:", show="*", parent=self)
        if not pw:
            return

        try:
            self.vault.unlock(path, pw)
        except InvalidTag:
            messagebox.showerror(
                "Authentication Failed (InvalidTag)",
                "Wrong master passphrase OR vault file has been tampered with.",
            )
            self._refresh_ui()
            return
        except Exception as exc:
            messagebox.showerror("Error", f"Could not open vault:\n{exc}")
            return

        self._lock_seconds_left = AUTO_LOCK_SECONDS
        self._refresh_ui()
        if self._lock_job:
            self.after_cancel(self._lock_job)
        self._lock_job = self.after(1000, self._tick_watchdog)

    def _lock_vault(self) -> None:
        if self._lock_job:
            self.after_cancel(self._lock_job)
            self._lock_job = None
        self.vault.lock()
        self._refresh_ui()

    def _change_master_pw(self) -> None:
        old_pw = simpledialog.askstring("Verify", "Enter current master passphrase:", show="*", parent=self)
        if not old_pw:
            return
        new_pw = simpledialog.askstring("New Passphrase", "Enter new master passphrase:", show="*", parent=self)
        if not new_pw:
            return
        try:
            self.vault.change_master_passphrase(old_pw, new_pw)
            self._refresh_ui()
            messagebox.showinfo("Success", "Master passphrase updated (only DEK re-wrapped).")
        except InvalidTag:
            messagebox.showerror("Error", "Current master passphrase is incorrect.")

    def _get_selected_cred(self) -> Optional[Credential]:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Select Entry", "Please select a credential first.")
            return None
        cred_id = sel[0]
        return next((c for c in self.vault.credentials if c.id == cred_id), None)

    def _add_cred(self) -> None:
        dlg = CredentialDialog(self)
        if dlg.result:
            self.vault.add_credential(**dlg.result)
            self._refresh_ui()

    def _edit_cred(self) -> None:
        cred = self._get_selected_cred()
        if not cred:
            return
        dlg = CredentialDialog(self, cred=cred)
        if dlg.result:
            self.vault.update_credential(cred.id, **dlg.result)
            self._refresh_ui()

    def _delete_cred(self) -> None:
        cred = self._get_selected_cred()
        if not cred:
            return
        if messagebox.askyesno("Confirm Delete", f"Delete '{cred.title}'?"):
            self.vault.delete_credential(cred.id)
            self._refresh_ui()

    def _copy_pw(self) -> None:
        cred = self._get_selected_cred()
        if not cred:
            return
        self.clipboard_clear()
        self.clipboard_append(cred.password)
        self.clip_label.config(text=f"Clipboard clears in {CLIPBOARD_CLEAR_SECONDS}s")

        if self._clipboard_job:
            self.after_cancel(self._clipboard_job)
        self._clipboard_job = self.after(CLIPBOARD_CLEAR_SECONDS * 1000, self._clear_clipboard)

    def _clear_clipboard(self) -> None:
        self.clipboard_clear()
        self.clip_label.config(text="Clipboard cleared")


if __name__ == "__main__":
    app = VaultApp()
    app.mainloop()
