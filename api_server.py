import os
import json
import time
import hmac
import hashlib
import ssl
from urllib.parse import urlparse, unquote, parse_qsl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pg8000

# Load local private settings
if os.path.exists(".env"):
    with open(".env") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                os.environ.setdefault(k, v)

TOKEN = os.getenv("BOT_TOKEN")
DATABASE_URL = os.getenv("DATABASE_URL")
PORT = int(os.getenv("PORT", "8080"))
BOT_USERNAME = os.getenv("BOT_USERNAME", "OrbitMinerX_bot")
ALLOWED_ORIGIN = "https://cryptoinvetpro.github.io"

if not TOKEN or not DATABASE_URL:
    raise SystemExit("BOT_TOKEN or DATABASE_URL missing")

url = urlparse(DATABASE_URL)

def connect():
    return pg8000.connect(
        host=url.hostname,
        port=url.port or 5432,
        database=unquote(url.path.lstrip("/")),
        user=unquote(url.username),
        password=unquote(url.password),
        ssl_context=ssl.create_default_context()
    )

def verify_init_data(init_data):
    try:
        values = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = values.pop("hash", None)

        if not received_hash:
            return None

        auth_date = int(values.get("auth_date", "0"))
        if time.time() - auth_date > 86400 or auth_date > time.time() + 60:
            return None

        check_string = "\n".join(
            f"{k}={v}" for k, v in sorted(values.items())
        )

        secret = hmac.new(
            b"WebAppData", TOKEN.encode(), hashlib.sha256
        ).digest()

        calculated = hmac.new(
            secret, check_string.encode(), hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(calculated, received_hash):
            return None

        user = json.loads(values.get("user", "{}"))
        return user if user.get("id") else None

    except Exception:
        return None

def get_profile(uid):
    now = int(time.time())

    c = connect()
    try:
        cur = c.cursor()

        cur.execute(
            "SELECT * FROM users WHERE uid=%s FOR UPDATE",
            (uid,)
        )
        row = cur.fetchone()

        if not row:
            c.rollback()
            return None

        elapsed = max(0, min(now - row[4], 86400))
        earned = elapsed / 3600 * row[3]

        cur.execute("""
            UPDATE users
            SET coins=coins+%s, last=%s
            WHERE uid=%s
        """, (earned, now, uid))

        cur.execute("""
            SELECT uid, username, coins, speed, last, ref
            FROM users WHERE uid=%s
        """, (uid,))
        u = cur.fetchone()

        cur.execute(
            "SELECT COUNT(*) FROM referrals WHERE referrer=%s",
            (uid,)
        )
        referrals = cur.fetchone()[0]

        c.commit()

        return {
            "uid": u[0],
            "username": u[1],
            "coins": round(u[2], 4),
            "speed": u[3],
            "referrals": referrals,
            "referral_link": f"https://t.me/{BOT_USERNAME}?start={uid}"
        }

    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

def purchase_upgrade(uid):
    now = int(time.time())
    c = connect()

    try:
        cur = c.cursor()
        cur.execute(
            "SELECT coins, speed, last FROM users WHERE uid=%s FOR UPDATE",
            (uid,)
        )
        row = cur.fetchone()

        if not row:
            c.rollback()
            return {"error": "User not registered"}

        coins, speed, last = row
        earned = max(0, min(now - last, 86400)) / 3600 * speed
        balance = coins + earned

        if balance < 100:
            cur.execute(
                "UPDATE users SET coins=%s, last=%s WHERE uid=%s",
                (balance, now, uid)
            )
            c.commit()
            return {"error": "You need 100 ORB"}

        cur.execute("""
            UPDATE users
            SET coins=%s, speed=%s, last=%s
            WHERE uid=%s
        """, (balance - 100, speed + 5, now, uid))

        c.commit()
        return {"success": True, "message": "Turbo Core activated!"}

    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

class Handler(BaseHTTPRequestHandler):

    def send_json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        origin = self.headers.get("Origin", "")
        if origin != ALLOWED_ORIGIN:
            self.send_json(403, {"error": "Origin not allowed"})
            return

        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"status": "online"})
        else:
            self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        if self.headers.get("Origin", "") != ALLOWED_ORIGIN:
            self.send_json(403, {"error": "Origin not allowed"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 10000:
                self.send_json(413, {"error": "Request too large"})
                return

            data = json.loads(self.rfile.read(length))
            user = verify_init_data(data.get("initData", ""))

            if not user:
                self.send_json(401, {"error": "Telegram verification failed"})
                return

            uid = int(user["id"])

            if self.path == "/api/me":
                result = get_profile(uid)
                if result is None:
                    self.send_json(404, {"error": "Start the Telegram bot first"})
                else:
                    self.send_json(200, result)

            elif self.path == "/api/upgrade":
                result = purchase_upgrade(uid)
                self.send_json(200 if result.get("success") else 400, result)

            else:
                self.send_json(404, {"error": "Unknown endpoint"})

        except Exception as e:
            print("API error:", type(e).__name__)
            self.send_json(500, {"error": "Server error"})

    def log_message(self, fmt, *args):
        print("API:", fmt % args)

if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"ORBIT API running on port {PORT}")
    server.serve_forever()
