#!/usr/bin/env python3
"""Sistema de login com cadastro, login e logout.

Somente biblioteca padrão do Python 3.10+: sem `pip install`.
Usuários e sessões ficam em SQLite; senhas nunca são salvas em texto puro
(PBKDF2-HMAC-SHA256 com salt aleatório por usuário).
"""

from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("DATABASE_PATH", BASE_DIR / "data" / "app.db"))
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))
SESSION_DAYS = 7
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

MESSAGES = {
    "cadastro_ok": ("success", "Conta criada com sucesso. Agora faça login."),
    "login_ok": ("success", "Login realizado com sucesso."),
    "logout_ok": ("success", "Você saiu da sua conta."),
    "precisa_login": ("error", "Faça login para acessar essa página."),
    "credenciais_invalidas": ("error", "E-mail ou senha incorretos."),
    "email_existente": ("error", "Já existe uma conta com esse e-mail."),
    "dados_invalidos": ("error", "Confira os dados informados e tente novamente."),
    "senhas_diferentes": ("error", "As senhas não conferem."),
    "senha_curta": ("error", "A senha precisa ter pelo menos 8 caracteres."),
}


# ---------------------------------------------------------------- banco ----
def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )


# ---------------------------------------------------------------- senhas ---
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return f"pbkdf2_sha256$310000${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def valid_registration(name: str, email: str, password: str) -> str | None:
    """Retorna a chave da mensagem de erro, ou None se estiver tudo certo."""
    if len(name.strip()) < 2 or not EMAIL_RE.match(email.strip()):
        return "dados_invalidos"
    if len(password) < 8:
        return "senha_curta"
    return None


# --------------------------------------------------------------- sessões ---
def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)
    with connect() as conn:
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (hashlib.sha256(token.encode()).hexdigest(), user_id, expires.isoformat()),
        )
    return token


def user_from_token(token: str | None) -> sqlite3.Row | None:
    if not token:
        return None
    with connect() as conn:
        row = conn.execute(
            """
            SELECT users.* FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token_hash = ? AND sessions.expires_at > ?
            """,
            (
                hashlib.sha256(token.encode()).hexdigest(),
                datetime.now(timezone.utc).isoformat(),
            ),
        ).fetchone()
    return row


def delete_session(token: str | None) -> None:
    if token:
        with connect() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (hashlib.sha256(token.encode()).hexdigest(),),
            )


# ----------------------------------------------------------------- telas ---
def page(title: str, body: str, wide: bool = False, script: str = "") -> bytes:
    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} · Sistema de Login</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <main class="card{' wide' if wide else ''}">{body}</main>
  <script src="/static/app.js"></script>{script}
</body>
</html>""".encode()


def flash(query: dict) -> str:
    key = query.get("msg", [""])[0]
    if key not in MESSAGES:
        return ""
    kind, text = MESSAGES[key]
    return f'<p class="alert {kind}" role="alert">{html.escape(text)}</p>'


def auth_form(kind: str, csrf: str, query: dict) -> bytes:
    is_register = kind == "cadastro"
    title = "Criar conta" if is_register else "Entrar"
    name_field = (
        '<label>Nome<input name="name" autocomplete="name" required minlength="2" '
        'placeholder="Seu nome"></label>'
        if is_register
        else ""
    )
    confirm_field = (
        '<label>Confirmar senha<input type="password" name="confirm_password" '
        'autocomplete="new-password" required minlength="8" '
        'placeholder="Repita a senha"></label>'
        if is_register
        else ""
    )
    switch = (
        'Já tem conta? <a href="/login">Faça login</a>'
        if is_register
        else 'Ainda não tem conta? <a href="/cadastro">Cadastre-se</a>'
    )
    body = f"""
      <h1>{title}</h1>
      <p class="subtitle">{'Preencha os dados para começar.' if is_register else 'Bem-vindo de volta.'}</p>
      {flash(query)}
      <form method="post" action="/{kind}">
        <input type="hidden" name="csrf_token" value="{csrf}">
        {name_field}
        <label>E-mail<input type="email" name="email" autocomplete="email" required
          placeholder="voce@exemplo.com"></label>
        <label>Senha
          <span class="password-wrap">
            <input type="password" name="password"
              autocomplete="{'new-password' if is_register else 'current-password'}"
              required minlength="8" placeholder="Mínimo de 8 caracteres">
            <button type="button" class="toggle-password" aria-label="Mostrar senha">Mostrar</button>
          </span>
        </label>
        {confirm_field}
        <button class="primary" type="submit">{title}</button>
      </form>
      <p class="switch">{switch}</p>
    """
    return page(title, body)


def dashboard(user: sqlite3.Row, csrf: str, query: dict) -> bytes:
    body = f"""
      <h1>Olá, {html.escape(user["name"])}!</h1>
      <p class="subtitle">Você está logado como {html.escape(user["email"])}.</p>
      {flash(query)}
      <form method="post" action="/logout">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <button class="primary danger" type="submit">Sair (logout)</button>
      </form>
    """
    return page("Dashboard", body)


# -------------------------------------------------------------- servidor ---
class Handler(BaseHTTPRequestHandler):
    server_version = "SistemaLogin/1.0"

    # -- utilidades
    def cookies(self) -> dict[str, str]:
        jar = SimpleCookie(self.headers.get("Cookie", ""))
        return {key: morsel.value for key, morsel in jar.items()}

    def csrf_token(self) -> tuple[str, str | None]:
        """Retorna (token, cookie_para_definir_ou_None)."""
        existing = self.cookies().get("csrf_token")
        if existing:
            return existing, None
        token = secrets.token_urlsafe(32)
        return token, self.cookie_header("csrf_token", token, http_only=False)

    @staticmethod
    def cookie_header(name: str, value: str, *, http_only: bool = True,
                      max_age: int | None = None) -> str:
        parts = [f"{name}={value}", "Path=/", "SameSite=Lax"]
        if http_only:
            parts.append("HttpOnly")
        if os.environ.get("COOKIE_SECURE") == "1":
            parts.append("Secure")
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        return "; ".join(parts)

    def send_html(self, content: bytes, status: int = 200,
                  extra_cookies: list[str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for cookie in extra_cookies or []:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(content)

    def redirect(self, location: str, extra_cookies: list[str] | None = None) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        for cookie in extra_cookies or []:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def csrf_ok(self, data: dict[str, str]) -> bool:
        expected = self.cookies().get("csrf_token", "")
        return bool(expected) and hmac.compare_digest(
            expected, data.get("csrf_token", "")
        )

    # -- rotas
    def do_GET(self) -> None:  # noqa: N802 (nome exigido pela stdlib)
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        user = user_from_token(self.cookies().get("session"))

        if parsed.path == "/":
            self.redirect("/dashboard" if user else "/login")
        elif parsed.path in ("/login", "/cadastro"):
            if user:
                self.redirect("/dashboard")
                return
            csrf, cookie = self.csrf_token()
            self.send_html(
                auth_form(parsed.path[1:], csrf, query),
                extra_cookies=[cookie] if cookie else None,
            )
        elif parsed.path == "/dashboard":
            if not user:
                self.redirect("/login?msg=precisa_login")
                return
            csrf, cookie = self.csrf_token()
            self.send_html(
                dashboard(user, csrf, query),
                extra_cookies=[cookie] if cookie else None,
            )
        elif parsed.path.startswith("/static/"):
            self.serve_static(parsed.path)
        else:
            self.send_html(page("Não encontrado", "<h1>404</h1><p>Página não encontrada.</p>"), 404)

    def serve_static(self, path: str) -> None:
        name = Path(path).name  # nunca deixa sair da pasta static
        file_path = BASE_DIR / "static" / name
        types = {".css": "text/css", ".js": "text/javascript"}
        if file_path.suffix not in types or not file_path.is_file():
            self.send_html(page("Não encontrado", "<h1>404</h1>"), 404)
            return
        content = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{types[file_path.suffix]}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        data = self.form()
        if path not in ("/cadastro", "/login", "/logout") or not self.csrf_ok(data):
            self.send_html(page("Erro", "<h1>400</h1><p>Requisição inválida.</p>"), 400)
            return
        handler = {
            "/cadastro": self.post_cadastro,
            "/login": self.post_login,
            "/logout": self.post_logout,
        }[path]
        handler(data)

    def post_cadastro(self, data: dict[str, str]) -> None:
        name = data.get("name", "").strip()
        email = data.get("email", "").strip().lower()
        password = data.get("password", "")
        if password != data.get("confirm_password", ""):
            self.redirect("/cadastro?msg=senhas_diferentes")
            return
        error = valid_registration(name, email, password)
        if error:
            self.redirect(f"/cadastro?msg={error}")
            return
        try:
            with connect() as conn:
                conn.execute(
                    "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email, hash_password(password)),
                )
        except sqlite3.IntegrityError:
            self.redirect("/cadastro?msg=email_existente")
            return
        self.redirect("/login?msg=cadastro_ok")

    def post_login(self, data: dict[str, str]) -> None:
        email = data.get("email", "").strip().lower()
        password = data.get("password", "")
        with connect() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
        # Mesmo sem usuário, verifica um hash fictício para não vazar
        # pelo tempo de resposta quais e-mails estão cadastrados.
        stored = user["password_hash"] if user else hash_password(secrets.token_hex(8))
        if not user or not verify_password(password, stored):
            self.redirect("/login?msg=credenciais_invalidas")
            return
        token = create_session(user["id"])
        self.redirect(
            "/dashboard?msg=login_ok",
            [self.cookie_header("session", quote(token), max_age=SESSION_DAYS * 86400)],
        )

    def post_logout(self, data: dict[str, str]) -> None:
        delete_session(self.cookies().get("session"))
        self.redirect(
            "/login?msg=logout_ok",
            [self.cookie_header("session", "", max_age=0)],
        )

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.address_string()} - {format % args}")


def main() -> None:
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Sistema de login em http://{HOST}:{PORT}  (Ctrl+C para parar)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
