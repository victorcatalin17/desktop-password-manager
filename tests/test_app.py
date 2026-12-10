"""Unit tests for authentication, encryption, and local vault storage."""

from pathlib import Path
import tempfile
import unittest

from auth import AuthManager
from crypto import decrypt_secret, encrypt_secret
from storage import Storage


class TestPasswordManagerApp(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        db_path = Path(self.temp_dir.name) / "test_vault.db"
        self.storage = Storage(db_path)
        self.auth = AuthManager(self.storage)

    def tearDown(self) -> None:
        self.auth.logout()
        self.storage = None
        self.auth = None
        try:
            self.temp_dir.cleanup()
        except PermissionError:
            pass

    def test_register_login_and_logout(self) -> None:
        ok, _ = self.auth.register("alice", "StrongPass123")
        self.assertTrue(ok)

        # Duplicate username should fail
        dup_ok, _ = self.auth.register("alice", "StrongPass123")
        self.assertFalse(dup_ok)

        # Wrong password should fail
        bad_login, _ = self.auth.login("alice", "WrongPass")
        self.assertFalse(bad_login)
        self.assertFalse(self.auth.is_authenticated())

        # Valid login and logout
        good_login, _ = self.auth.login("alice", "StrongPass123")
        self.assertTrue(good_login)
        self.assertTrue(self.auth.is_authenticated())

        self.auth.logout()
        self.assertFalse(self.auth.is_authenticated())
        self.assertIsNone(self.auth.current_session)

    def test_encrypt_decrypt_and_crud(self) -> None:
        self.auth.register("bob", "MasterKey2026")
        self.auth.login("bob", "MasterKey2026")
        assert self.auth.current_session is not None

        vault_key = self.auth.current_session.vault_key
        user_id = self.auth.current_session.user_id

        enc_pwd = encrypt_secret("MySecret#99", vault_key)
        self.assertNotEqual(enc_pwd, "MySecret#99")

        entry_id = self.storage.add_entry(user_id, "example.com", "bob@example.com", enc_pwd)
        rows = self.storage.list_entries(user_id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(decrypt_secret(rows[0]["encrypted_password"], vault_key), "MySecret#99")

        updated_enc = encrypt_secret("UpdatedSecret#100", vault_key)
        self.assertTrue(
            self.storage.update_entry(entry_id, user_id, "example.com", "bob_new", updated_enc)
        )
        rows_after_update = self.storage.list_entries(user_id)
        self.assertEqual(rows_after_update[0]["username"], "bob_new")
        self.assertEqual(
            decrypt_secret(rows_after_update[0]["encrypted_password"], vault_key),
            "UpdatedSecret#100",
        )

        self.assertTrue(self.storage.delete_entry(entry_id, user_id))
        self.assertEqual(len(self.storage.list_entries(user_id)), 0)


if __name__ == "__main__":
    unittest.main()