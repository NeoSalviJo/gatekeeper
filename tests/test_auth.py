import os
import tempfile
import unittest

from gatekeeper import auth
from gatekeeper.db import init_db


class AuthTests(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.remove(self.db_path)
        init_db(self.db_path)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_register_and_login(self):
        auth.register(self.db_path, "alice", "correcthorsebattery")
        token = auth.login(self.db_path, "alice", "correcthorsebattery")
        self.assertTrue(token)
        self.assertEqual(auth.verify_session(self.db_path, token), "alice")

    def test_duplicate_registration_rejected(self):
        auth.register(self.db_path, "alice", "correcthorsebattery")
        with self.assertRaises(auth.UserExistsError):
            auth.register(self.db_path, "alice", "anotherpassword")

    def test_wrong_password_rejected(self):
        auth.register(self.db_path, "alice", "correcthorsebattery")
        with self.assertRaises(auth.InvalidCredentialsError):
            auth.login(self.db_path, "alice", "wrongpassword")

    def test_account_locks_after_max_attempts(self):
        auth.register(self.db_path, "alice", "correcthorsebattery")
        for _ in range(auth.MAX_FAILED_ATTEMPTS - 1):
            with self.assertRaises(auth.InvalidCredentialsError):
                auth.login(self.db_path, "alice", "wrongpassword")
        with self.assertRaises(auth.AccountLockedError):
            auth.login(self.db_path, "alice", "wrongpassword")
        with self.assertRaises(auth.AccountLockedError):
            auth.login(self.db_path, "alice", "correcthorsebattery")

    def test_unlock_restores_access(self):
        auth.register(self.db_path, "alice", "correcthorsebattery")
        for _ in range(auth.MAX_FAILED_ATTEMPTS):
            try:
                auth.login(self.db_path, "alice", "wrongpassword")
            except auth.AuthError:
                pass
        auth.unlock_account(self.db_path, "alice")
        token = auth.login(self.db_path, "alice", "correcthorsebattery")
        self.assertTrue(token)

    def test_invalid_session_token(self):
        self.assertIsNone(auth.verify_session(self.db_path, "not-a-real-token"))


if __name__ == "__main__":
    unittest.main()
