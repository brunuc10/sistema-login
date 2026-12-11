import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["DATABASE_PATH"] = str(Path(tempfile.mkdtemp()) / "test.db")

import app  # noqa: E402


class PasswordTest(unittest.TestCase):
    def test_hash_nao_guarda_senha_e_verifica(self):
        stored = app.hash_password("senha-segura-123")
        self.assertNotIn("senha-segura-123", stored)
        self.assertTrue(app.verify_password("senha-segura-123", stored))
        self.assertFalse(app.verify_password("senha-errada", stored))

    def test_validacao_do_cadastro(self):
        self.assertIsNone(
            app.valid_registration("Bruno", "bruno@exemplo.com", "12345678")
        )
        self.assertEqual(
            app.valid_registration("B", "invalido", "12345678"), "dados_invalidos"
        )
        self.assertEqual(
            app.valid_registration("Bruno", "bruno@exemplo.com", "123"),
            "senha_curta",
        )


class SessionTest(unittest.TestCase):
    def test_sessao_cria_e_logout_apaga(self):
        app.init_db()
        with app.connect() as conn:
            cursor = conn.execute(
                "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                ("Bruno", "bruno@exemplo.com", app.hash_password("12345678")),
            )
            user_id = cursor.lastrowid
        token = app.create_session(user_id)
        self.assertEqual(app.user_from_token(token)["email"], "bruno@exemplo.com")
        app.delete_session(token)  # logout
        self.assertIsNone(app.user_from_token(token))


if __name__ == "__main__":
    unittest.main()
