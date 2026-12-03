"""Виправлена версія сервісу «Нотатки»."""
import argparse
import ast
import hashlib
import hmac
import json
import logging
import operator
import os
import re
import secrets
import sqlite3
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
NOTES_DIR = os.path.realpath(os.path.join(BASE, "files"))
LOG_FILE = os.path.join(BASE, "logs", "server_after.log")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
ITERATIONS = 200_000
SESSIONS = {}


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS).hex()


def make_user(conn, name, password, role):
    salt = secrets.token_bytes(16)
    conn.execute("INSERT INTO users VALUES (?, ?, ?, ?)", (name, salt.hex(), hash_password(password, salt), role))


def build_db(admin_password):
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (username TEXT, salt TEXT, pwd TEXT, role TEXT)")
    make_user(conn, "admin", admin_password, "admin")
    make_user(conn, "alice", "alice-pass", "user")
    conn.commit()
    return conn


ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
db = build_db(ADMIN_PASSWORD)


def check_login(username, password):
    row = db.execute("SELECT username, salt, pwd, role FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        hash_password(password, b"0" * 16)         # вирівнювання часу відповіді
        return None
    if hmac.compare_digest(hash_password(password, bytes.fromhex(row[1])), row[2]):
        return row[0], row[3]
    return None


OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}


def safe_calc(expr):
    """Обчислює лише арифметику з числами та знаками + - * / і дужками."""
    def walk(node):
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in OPS:
            return OPS[type(node.op)](walk(node.left), walk(node.right))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -walk(node.operand)
        raise ValueError("unsupported expression")
    if len(expr) > 100:
        raise ValueError("too long")
    return walk(ast.parse(expr, mode="eval"))


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, text):
        data = text.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        logging.info("%s %s", self.client_address[0], fmt % args)

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if url.path == "/login":
                row = check_login(q.get("username", ""), q.get("password", ""))
                if row:
                    token = secrets.token_urlsafe(16)
                    SESSIONS[token] = row[1]
                    self.reply(200, f"Welcome, {row[0]} (role: {row[1]}) token={token}")
                else:
                    self.reply(401, "Wrong username or password")
            elif url.path == "/ping":
                host = q.get("host", "")
                if not HOST_RE.match(host):
                    self.reply(400, "Bad request")
                    return
                try:
                    out = subprocess.run(["ping", "-c", "1", "-W", "1", host], capture_output=True,
                                         text=True, timeout=5, check=False)
                except FileNotFoundError:
                    self.reply(503, "ping is not available")
                    return
                self.reply(200, out.stdout + out.stderr)
            elif url.path == "/notes":
                name = q.get("name", "welcome.txt")
                path = os.path.realpath(os.path.join(NOTES_DIR, name))
                if not NAME_RE.match(name) or os.path.commonpath([NOTES_DIR, path]) != NOTES_DIR:
                    self.reply(400, "Bad request")
                    return
                with open(path, encoding="utf-8") as f:
                    self.reply(200, f.read())
            elif url.path == "/calc":
                try:
                    self.reply(200, str(safe_calc(q.get("expr", "0"))))
                except (ValueError, SyntaxError, ZeroDivisionError, RecursionError):
                    self.reply(400, "Bad request")
            elif url.path == "/report":
                with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
                    f.write("report for " + q.get("title", "untitled")[:200])
                    name = os.path.basename(f.name)
                self.reply(200, "report saved as " + name)
            elif url.path == "/admin":
                if SESSIONS.get(self.headers.get("X-Token", "")) != "admin":
                    self.reply(403, "Forbidden")
                    return
                self.reply(200, "admin panel")
            else:
                self.reply(404, "Not found")
        except FileNotFoundError:
            self.reply(404, "Not found")
        except Exception:                                   # деталі лише в журнал
            logging.exception("unhandled error")
            self.reply(500, "Internal server error")

    def do_POST(self):
        url = urlparse(self.path)
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 65536)
            body = self.rfile.read(length)
            if url.path == "/import":
                obj = json.loads(body)
                if not isinstance(obj, (dict, list)):
                    raise ValueError("bad type")
                self.reply(200, "imported: " + json.dumps(obj)[:500])
            else:
                self.reply(404, "Not found")
        except ValueError:
            self.reply(400, "Bad request")
        except Exception:
            logging.exception("unhandled error")
            self.reply(500, "Internal server error")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    logging.basicConfig(filename=LOG_FILE, level=logging.INFO, format="%(asctime)s %(message)s")
    if "ADMIN_PASSWORD" not in os.environ:
        print("Generated admin password:", ADMIN_PASSWORD)
    print(f"Fixed service on {args.host}:{args.port}")
    HTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
