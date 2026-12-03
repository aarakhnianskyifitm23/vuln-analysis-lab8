"""Навчальний сервіс «Нотатки» з навмисно впровадженими вразливостями (НЕ ВИКОРИСТОВУВАТИ У ПРОДАКШЕНІ)."""
import argparse
import base64
import hashlib
import logging
import os
import pickle
import random
import sqlite3
import subprocess
import tempfile
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
NOTES_DIR = os.path.join(BASE, "files")
LOG_FILE = os.path.join(BASE, "logs", "server_before.log")
ADMIN_PASSWORD = "admin123"          # жорстко закодований пароль
SECRET_KEY = "key-2026-hardcoded"    # жорстко закодований ключ

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE users (username TEXT, pwd TEXT, role TEXT)")
db.execute("INSERT INTO users VALUES ('admin', ?, 'admin')", (hashlib.md5(ADMIN_PASSWORD.encode()).hexdigest(),))
db.execute("INSERT INTO users VALUES ('alice', ?, 'user')", (hashlib.md5(b"alice-pass").hexdigest(),))
db.commit()


def check_login(username, password):
    pwd_hash = hashlib.md5(password.encode()).hexdigest()
    query = "SELECT username, role FROM users WHERE username = '" + username + "' AND pwd = '" + pwd_hash + "'"
    try:
        return db.execute(query).fetchone()
    except sqlite3.Error:
        pass
    return None


def make_token():
    return "".join(random.choice("0123456789abcdef") for _ in range(16))


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, text):
        data = text.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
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
                    self.reply(200, f"Welcome, {row[0]} (role: {row[1]}) token={make_token()}")
                else:
                    self.reply(401, "Wrong username or password")
            elif url.path == "/ping":
                out = subprocess.run("ping -c 1 -W 1 " + q.get("host", ""), shell=True,
                                     capture_output=True, text=True)
                self.reply(200, out.stdout + out.stderr)
            elif url.path == "/notes":
                with open(os.path.join(NOTES_DIR, q.get("name", "welcome.txt")), encoding="utf-8") as f:
                    self.reply(200, f.read())
            elif url.path == "/calc":
                self.reply(200, str(eval(q.get("expr", "0"))))
            elif url.path == "/report":
                path = tempfile.mktemp(suffix=".txt")
                with open(path, "w", encoding="utf-8") as f:
                    f.write("report for " + q.get("title", "untitled"))
                self.reply(200, "report saved to " + path)
            elif url.path == "/admin":
                assert q.get("role") == "admin"
                self.reply(200, "admin panel: SECRET_KEY=" + SECRET_KEY)
            else:
                self.reply(404, "Not found")
        except Exception:
            self.reply(500, traceback.format_exc())

    def do_POST(self):
        url = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            if url.path == "/import":
                obj = pickle.loads(base64.b64decode(body))
                self.reply(200, "imported: " + repr(obj))
            else:
                self.reply(404, "Not found")
        except Exception:
            self.reply(500, traceback.format_exc())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    logging.basicConfig(filename=LOG_FILE, level=logging.INFO, format="%(asctime)s %(message)s")
    print(f"Vulnerable service on 0.0.0.0:{args.port}")
    HTTPServer(("0.0.0.0", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
