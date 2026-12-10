"""Local SQLite storage layer for user accounts and encrypted password entries."""

from contextlib import closing
from pathlib import Path
import sqlite3


DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "vault.db"


class Storage:
    """Manages local SQLite tables and parameterized CRUD operations."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL UNIQUE,
                        salt TEXT NOT NULL,
                        password_hash TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS entries (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        site TEXT NOT NULL,
                        username TEXT NOT NULL,
                        encrypted_password TEXT NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
                    );
                    """
                )

    def create_user(self, username: str, salt: str, password_hash: str) -> int:
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
                    (username, salt, password_hash),
                )
                return int(cursor.lastrowid)

    def get_user_by_username(self, username: str) -> sqlite3.Row | None:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT id, username, salt, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()

    def add_entry(self, user_id: int, site: str, username: str, encrypted_password: str) -> int:
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO entries (user_id, site, username, encrypted_password)
                    VALUES (?, ?, ?, ?)
                    """,
                    (user_id, site, username, encrypted_password),
                )
                return int(cursor.lastrowid)

    def list_entries(self, user_id: int) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            return conn.execute(
                """
                SELECT id, site, username, encrypted_password
                FROM entries
                WHERE user_id = ?
                ORDER BY site COLLATE NOCASE ASC, id ASC
                """,
                (user_id,),
            ).fetchall()

    def update_entry(
        self,
        entry_id: int,
        user_id: int,
        site: str,
        username: str,
        encrypted_password: str,
    ) -> bool:
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    UPDATE entries
                    SET site = ?, username = ?, encrypted_password = ?
                    WHERE id = ? AND user_id = ?
                    """,
                    (site, username, encrypted_password, entry_id, user_id),
                )
                return cursor.rowcount > 0

    def delete_entry(self, entry_id: int, user_id: int) -> bool:
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    "DELETE FROM entries WHERE id = ? AND user_id = ?",
                    (entry_id, user_id),
                )
                return cursor.rowcount > 0