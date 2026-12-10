"""Simple desktop GUI built with tkinter for login, registration, and vault management."""

import tkinter as tk
from tkinter import messagebox, ttk

from auth import AuthManager
from crypto import decrypt_secret, encrypt_secret
from storage import Storage


class PasswordManagerApp:
    """Main desktop application window."""

    def __init__(self, root: tk.Tk, auth: AuthManager, storage: Storage) -> None:
        self.root = root
        self.auth = auth
        self.storage = storage
        self.root.title("Desktop Password Manager")
        self.root.geometry("680x440")
        self.root.minsize(560, 360)

        self.container = ttk.Frame(self.root, padding=16)
        self.container.pack(fill="both", expand=True)

        self.show_login_screen()

    def _clear_container(self) -> None:
        for widget in self.container.winfo_children():
            widget.destroy()

    def show_login_screen(self) -> None:
        self._clear_container()

        ttk.Label(self.container, text="Password Manager Login", font=("Segoe UI", 16, "bold")).pack(
            pady=(10, 20)
        )

        form = ttk.Frame(self.container)
        form.pack()

        ttk.Label(form, text="Username:").grid(row=0, column=0, sticky="w", pady=6, padx=(0, 10))
        username_entry = ttk.Entry(form, width=30)
        username_entry.grid(row=0, column=1, pady=6)

        ttk.Label(form, text="Master Password:").grid(row=1, column=0, sticky="w", pady=6, padx=(0, 10))
        password_entry = ttk.Entry(form, width=30, show="*")
        password_entry.grid(row=1, column=1, pady=6)

        def on_login(_event=None) -> None:
            ok, message = self.auth.login(username_entry.get(), password_entry.get())
            if ok:
                self.show_vault_screen()
            else:
                messagebox.showerror("Login Failed", message)

        password_entry.bind("<Return>", on_login)

        buttons = ttk.Frame(self.container)
        buttons.pack(pady=20)

        ttk.Button(buttons, text="Login", command=on_login).pack(side="left", padx=6)
        ttk.Button(buttons, text="Create Account", command=self.show_register_screen).pack(
            side="left", padx=6
        )

        username_entry.focus_set()

    def show_register_screen(self) -> None:
        self._clear_container()

        ttk.Label(self.container, text="Create Account", font=("Segoe UI", 16, "bold")).pack(
            pady=(10, 20)
        )

        form = ttk.Frame(self.container)
        form.pack()

        ttk.Label(form, text="Username:").grid(row=0, column=0, sticky="w", pady=6, padx=(0, 10))
        username_entry = ttk.Entry(form, width=30)
        username_entry.grid(row=0, column=1, pady=6)

        ttk.Label(form, text="Master Password:").grid(row=1, column=0, sticky="w", pady=6, padx=(0, 10))
        password_entry = ttk.Entry(form, width=30, show="*")
        password_entry.grid(row=1, column=1, pady=6)

        ttk.Label(form, text="Confirm Password:").grid(
            row=2, column=0, sticky="w", pady=6, padx=(0, 10)
        )
        confirm_entry = ttk.Entry(form, width=30, show="*")
        confirm_entry.grid(row=2, column=1, pady=6)

        def on_register() -> None:
            if password_entry.get() != confirm_entry.get():
                messagebox.showerror("Error", "Passwords do not match.")
                return
            ok, message = self.auth.register(username_entry.get(), password_entry.get())
            if ok:
                messagebox.showinfo("Success", message)
                self.show_login_screen()
            else:
                messagebox.showerror("Registration Failed", message)

        buttons = ttk.Frame(self.container)
        buttons.pack(pady=20)

        ttk.Button(buttons, text="Register", command=on_register).pack(side="left", padx=6)
        ttk.Button(buttons, text="Back to Login", command=self.show_login_screen).pack(
            side="left", padx=6
        )

        username_entry.focus_set()

    def show_vault_screen(self) -> None:
        if not self.auth.is_authenticated() or self.auth.current_session is None:
            self.show_login_screen()
            return

        self._clear_container()
        session = self.auth.current_session

        header = ttk.Frame(self.container)
        header.pack(fill="x", pady=(0, 10))

        ttk.Label(header, text=f"Vault - {session.username}", font=("Segoe UI", 14, "bold")).pack(
            side="left"
        )
        ttk.Button(header, text="Logout", command=self._on_logout).pack(side="right")

        controls = ttk.Frame(self.container)
        controls.pack(fill="x", pady=(0, 10))

        ttk.Button(controls, text="Add Entry", command=lambda: self._open_entry_dialog()).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(controls, text="View Password", command=self._view_selected_password).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(controls, text="Edit Entry", command=self._edit_selected_entry).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(controls, text="Delete Entry", command=self._delete_selected_entry).pack(
            side="left"
        )

        columns = ("id", "site", "username", "password")
        self.tree = ttk.Treeview(self.container, columns=columns, show="headings", height=12)
        self.tree.heading("id", text="ID")
        self.tree.heading("site", text="Website / App")
        self.tree.heading("username", text="Username")
        self.tree.heading("password", text="Password")

        self.tree.column("id", width=45, anchor="center")
        self.tree.column("site", width=200)
        self.tree.column("username", width=200)
        self.tree.column("password", width=160)

        self.tree.pack(fill="both", expand=True)
        self._refresh_entries()

    def _on_logout(self) -> None:
        self.auth.logout()
        self.show_login_screen()

    def _refresh_entries(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)

        if self.auth.current_session is None:
            return

        rows = self.storage.list_entries(self.auth.current_session.user_id)
        for row in rows:
            self.tree.insert(
                "",
                "end",
                values=(row["id"], row["site"], row["username"], "••••••••"),
            )

    def _get_selected_row_values(self) -> tuple | None:
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select an entry first.")
            return None
        return self.tree.item(selected[0], "values")

    def _view_selected_password(self) -> None:
        values = self._get_selected_row_values()
        if values is None or self.auth.current_session is None:
            return

        entry_id = int(values[0])
        rows = self.storage.list_entries(self.auth.current_session.user_id)
        match = next((r for r in rows if int(r["id"]) == entry_id), None)
        if match is None:
            messagebox.showerror("Error", "Entry not found.")
            return

        try:
            plain_pwd = decrypt_secret(match["encrypted_password"], self.auth.current_session.vault_key)
            messagebox.showinfo(
                f"Password for {match['site']}",
                f"Username: {match['username']}\nPassword: {plain_pwd}",
            )
        except ValueError as exc:
            messagebox.showerror("Decryption Error", str(exc))

    def _open_entry_dialog(self, existing_row: dict | None = None) -> None:
        if self.auth.current_session is None:
            return
        vault_key = self.auth.current_session.vault_key
        user_id = self.auth.current_session.user_id

        dialog = tk.Toplevel(self.root)
        dialog.title("Edit Entry" if existing_row else "Add Entry")
        dialog.geometry("360x200")
        dialog.transient(self.root)
        dialog.grab_set()

        frame = ttk.Frame(dialog, padding=14)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="Website / App:").grid(row=0, column=0, sticky="w", pady=5)
        site_entry = ttk.Entry(frame, width=28)
        site_entry.grid(row=0, column=1, pady=5)

        ttk.Label(frame, text="Username:").grid(row=1, column=0, sticky="w", pady=5)
        user_entry = ttk.Entry(frame, width=28)
        user_entry.grid(row=1, column=1, pady=5)

        ttk.Label(frame, text="Password:").grid(row=2, column=0, sticky="w", pady=5)
        pwd_entry = ttk.Entry(frame, width=28)
        pwd_entry.grid(row=2, column=1, pady=5)

        if existing_row is not None:
            site_entry.insert(0, existing_row["site"])
            user_entry.insert(0, existing_row["username"])
            try:
                pwd_entry.insert(0, decrypt_secret(existing_row["encrypted_password"], vault_key))
            except ValueError as exc:
                messagebox.showerror("Decryption Error", str(exc))
                dialog.destroy()
                return

        def on_save() -> None:
            site = site_entry.get().strip()
            username = user_entry.get().strip()
            password = pwd_entry.get()

            if not site or not username or not password:
                messagebox.showwarning("Missing Fields", "All fields are required.")
                return

            encrypted_pwd = encrypt_secret(password, vault_key)
            if existing_row is None:
                self.storage.add_entry(user_id, site, username, encrypted_pwd)
            else:
                self.storage.update_entry(int(existing_row["id"]), user_id, site, username, encrypted_pwd)

            self._refresh_entries()
            dialog.destroy()

        btn_row = ttk.Frame(frame)
        btn_row.grid(row=3, column=0, columnspan=2, pady=14)

        ttk.Button(btn_row, text="Save", command=on_save).pack(side="left", padx=6)
        ttk.Button(btn_row, text="Cancel", command=dialog.destroy).pack(side="left", padx=6)

        site_entry.focus_set()

    def _edit_selected_entry(self) -> None:
        values = self._get_selected_row_values()
        if values is None or self.auth.current_session is None:
            return

        entry_id = int(values[0])
        rows = self.storage.list_entries(self.auth.current_session.user_id)
        match = next((r for r in rows if int(r["id"]) == entry_id), None)
        if match is not None:
            self._open_entry_dialog(dict(match))

    def _delete_selected_entry(self) -> None:
        values = self._get_selected_row_values()
        if values is None or self.auth.current_session is None:
            return

        entry_id = int(values[0])
        site = values[1]
        confirm = messagebox.askyesno("Confirm Delete", f"Delete entry for '{site}'?")
        if confirm:
            self.storage.delete_entry(entry_id, self.auth.current_session.user_id)
            self._refresh_entries()