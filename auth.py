"""Authentication and active session management for the password manager."""

from dataclasses import dataclass

from crypto import derive_vault_key, hash_master_password, verify_master_password
from storage import Storage


@dataclass
class Session:
    """Holds authenticated user details and the derived vault key in memory."""

    user_id: int
    username: str
    vault_key: bytes


class AuthManager:
    """Handles account registration, login, and logout."""

    def __init__(self, storage: Storage) -> None:
        self.storage = storage
        self.current_session: Session | None = None

    def register(self, username: str, master_password: str) -> tuple[bool, str]:
        clean_username = username.strip()
        if not clean_username or not master_password:
            return False, "Username and master password are required."
        if len(master_password) < 6:
            return False, "Master password must be at least 6 characters."
        if self.storage.get_user_by_username(clean_username) is not None:
            return False, "That username is already registered."

        salt, pwd_hash = hash_master_password(master_password)
        self.storage.create_user(clean_username, salt, pwd_hash)
        return True, "Account created. You can now log in."

    def login(self, username: str, master_password: str) -> tuple[bool, str]:
        clean_username = username.strip()
        if not clean_username or not master_password:
            return False, "Please enter both username and master password."

        user = self.storage.get_user_by_username(clean_username)
        if user is None or not verify_master_password(
            master_password, user["salt"], user["password_hash"]
        ):
            return False, "Invalid username or master password."

        vault_key = derive_vault_key(master_password, user["salt"])
        self.current_session = Session(
            user_id=int(user["id"]),
            username=str(user["username"]),
            vault_key=vault_key,
        )
        return True, f"Welcome, {user['username']}."

    def logout(self) -> None:
        """Clear the active user session and in-memory vault key."""
        self.current_session = None

    def is_authenticated(self) -> bool:
        return self.current_session is not None