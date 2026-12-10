"""Entry point for the Desktop Password Manager application."""

import tkinter as tk

from auth import AuthManager
from gui import PasswordManagerApp
from storage import Storage


def main() -> None:
    storage = Storage()
    auth = AuthManager(storage)

    root = tk.Tk()
    PasswordManagerApp(root, auth, storage)
    root.mainloop()


if __name__ == "__main__":
    main()