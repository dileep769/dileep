from urllib.parse import unquote

"""QuantumShield local HTTPS application."""
import hashlib, hmac, os, re, secrets, sqlite3, ssl, threading, time
from pathlib import Path
from flask import Flask, request, g, render_template, Response, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException
from transfers import LIMIT
from service import hub, run, Problem
import quantumshield as qs

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=LIMIT, TRUSTED_HOSTS=["127.0.0.1", "localhost"])
HOME = Path(os.environ.get("QS_HOME", Path.home() / ".local/share/quantumshield"))
HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
if HOME.stat().st_mode & 0o077:
    raise RuntimeError("Use a private QS_HOME directory with mode 0700.")
DB = HOME / "accounts.sqlite3"
COOKIE = "__Host-qs"
IDLE = 1800
ABSOLUTE = 8 * 3600
lock = threading.Lock()
dummy = generate_password_hash(secrets.token_hex(20))


def database():
    db = sqlite3.connect(DB, timeout=8)
    db.row_factory = sqlite3.Row
    return db


def init():
    db = database()
    with db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user TEXT,csrf TEXT,created INTEGER,seen INTEGER);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,user TEXT,at INTEGER,event TEXT,peer TEXT,elapsed REAL);
        CREATE INDEX IF NOT EXISTS owner ON events(user,id);
        CREATE TABLE IF NOT EXISTS failures(name TEXT,at INTEGER);
        """)
    db.close()


init()


def sql(q, args=()):
    if "db" not in g:
        g.db = database()
        g.db.isolation_level = None
    return g.db.execute(q, args)


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db:
        db.close()


def event(label, peer="", elapsed=None, user=None):
    who = user or g.user
    sql(
        "INSERT INTO events(user,at,event,peer,elapsed) VALUES (?,?,?,?,?)",
        (who, int(time.time()), label, peer, elapsed),
    )
    sql(
        "DELETE FROM events WHERE user=? AND id NOT IN (SELECT id FROM events WHERE user=? ORDER BY id DESC LIMIT 300)",
        (who, who),
    )


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise Problem("Expected JSON.")
    return data


def account(name):
    if not isinstance(name, str) or not re.fullmatch("[a-z][a-z0-9_]{2,23}", name):
        raise Problem(
            "Use 3–24 lowercase letters, digits or underscores. Start with a letter."
        )
    return name


@app.before_request
def guard():
    if not request.path.startswith("/api/"):
        return
    if not request.is_secure:
        raise Problem("Use HTTPS.", 403)
    if request.method == "POST":
        if request.headers.get("X-QuantumShield") != "1" or request.headers.get(
            "Origin", request.host_url.rstrip("/")
        ) != request.host_url.rstrip("/"):
            raise Problem("Reload this page and try again.", 403)
    if request.endpoint == "auth":
        return
    now = int(time.time())
    token = digest(request.cookies.get(COOKIE, ""))
    s = sql(
        "SELECT * FROM sessions WHERE token=? AND seen>? AND created>?",
        (token, now - IDLE, now - ABSOLUTE),
    ).fetchone()
    if not s:
        raise Problem("Sign in to continue.", 401)
    g.user, g.csrf, g.token = s["user"], s["csrf"], token
    if request.method == "POST" or request.endpoint not in ("me",):
        if not hmac.compare_digest(
            request.headers.get("X-CSRF", "").encode(), g.csrf.encode()
        ):
            raise Problem("Account changed. Reload this page.", 403)
    if request.method == "POST":
        sql("UPDATE sessions SET seen=? WHERE token=?", (now, token))


@app.after_request
def protect(r):
    r.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; img-src 'self' data:",
        }
    )
    return r


@app.errorhandler(Problem)
def problem(e):
    return {"error": str(e)}, e.status


@app.errorhandler(HTTPException)
def http(e):
    return {
        "error": "Maximum upload size is 5 MiB." if e.code == 413 else e.name
    }, e.code


@app.errorhandler(Exception)
def unexpected(e):
    app.logger.exception("Lab operation failed")
    if hasattr(g, "user"):
        event("Operation failed")
    return {"error": "Operation failed. Check the launcher log and reconnect."}, 500


@app.get("/")
@app.get("/chat")
def home():
    return render_template("index.html")


@app.post("/api/auth/<mode>")
def auth(mode):
    if mode not in ("register", "login"):
        raise Problem("Unknown action.", 404)
    data = body()
    name = account(data.get("username"))
    password = data.get("password")
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise Problem("Use 12–128 characters for your password.")
    with lock:
        now = int(time.time())
        sql("DELETE FROM failures WHERE at<=?", (now - 300,))
        if (
            sql("SELECT count(*) FROM failures WHERE name=?", (name,)).fetchone()[0]
            >= 5
        ):
            raise Problem("Too many failed sign-ins. Wait five minutes.", 429)
        row = sql("SELECT digest FROM users WHERE name=?", (name,)).fetchone()
        if mode == "register":
            if row:
                raise Problem("Username already registered.", 409)
            sql(
                "INSERT INTO users VALUES (?,?)",
                (name, generate_password_hash(password, method="scrypt")),
            )
        elif not check_password_hash(row[0] if row else dummy, password) or not row:
            sql("INSERT INTO failures VALUES (?,?)", (name, now))
            if row:
                event("Failed sign-in", user=name)
            raise Problem("Check your username and password.", 401)
        sql("DELETE FROM failures WHERE name=?", (name,))
        sql(
            "DELETE FROM sessions WHERE token=? OR seen<=? OR created<=?",
            (digest(request.cookies.get(COOKIE, "")), now - IDLE, now - ABSOLUTE),
        )
        raw, csrf = secrets.token_urlsafe(32), secrets.token_hex(32)
        sql(
            "INSERT INTO sessions VALUES (?,?,?,?,?)",
            (digest(raw), name, csrf, now, now),
        )
        event("Account created" if mode == "register" else "Signed in", user=name)
        r = jsonify(user=name, csrf=csrf)
        r.set_cookie(
            COOKIE, raw, secure=True, httponly=True, samesite="Strict", path="/"
        )
        return r


@app.get("/api/me")
def me():
    return {"user": g.user, "csrf": g.csrf}


@app.post("/api/logout")
def logout():
    sql("DELETE FROM sessions WHERE token=?", (g.token,))
    event("Signed out")
    r = jsonify(ok=True)
    r.delete_cookie(COOKIE, secure=True, httponly=True, samesite="Strict", path="/")
    return r


@app.get("/api/audit")
def audit():
    return {
        "events": [
            dict(row)
            for row in sql(
                "SELECT at,event,peer,elapsed FROM events WHERE user=? ORDER BY id DESC LIMIT 300",
                (g.user,),
            )
        ]
    }


@app.post("/api/benchmark")
def benchmark():
    result = run(hub.bench())
    event("Benchmark completed")
    return result


@app.route("/api/room/<peer>/<action>", methods=["GET", "POST"])
def room(peer, action):
    account(peer)
    if peer == g.user:
        raise Problem("Enter a different account.")
    if not sql("SELECT 1 FROM users WHERE name=?", (peer,)).fetchone():
        raise Problem("Register the other account first.", 404)
    if action not in ("connect", "state", "close", "message", "upload", "download") or (
        request.method == "GET"
    ) != (action == "state"):
        raise Problem("Unsupported request.", 405)
    rid = request.headers.get("X-Room")
    value = None
    if action == "message":
        value = body().get("text")
        if (
            not isinstance(value, str)
            or not value.strip()
            or not value.isprintable()
            or len(value.encode()) > 4096
        ):
            raise Problem("Enter a single printable line of up to 4096 bytes.")
    if action == "upload":
        name = secure_filename(unquote(request.headers.get("X-File-Name", "")))
        if not name or len(name) > 160:
            raise Problem("Use a short filename with Latin letters or digits.")
        if request.mimetype != "application/octet-stream" or not request.content_length:
            raise Problem("Select a nonempty file.")
        payload = request.get_data(cache=False)
        if not hmac.compare_digest(
            digest_bytes(payload), request.headers.get("X-SHA256", "").encode()
        ):
            event("Upload digest rejected", peer)
            raise Problem("Upload checksum mismatch.", 422)
        value = name, payload
    if action == "download":
        value = body().get("id")
        if not isinstance(value, str):
            raise Problem("Missing transfer ID.")
    try:
        result = run(hub.act(g.user, peer, action, rid, value))
    except (qs.LabError, ConnectionError) as e:
        event("Verification or transport failure", peer)
        raise Problem(
            "Channel or signature verification failed. Delivery blocked.", 422
        ) from e
    except Problem:
        if action == "download":
            event("Download denied", peer)
        raise
    if action == "download":
        name, content = result
        event("Download verified", peer)
        return Response(
            content,
            mimetype="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )
    if action == "upload":
        event("File sent", peer, result["ms"])
        event("File received", g.user, result["ms"], user=peer)
    if action == "message":
        elapsed = result["history"][-1]["ms"]
        event("Message sent", peer, elapsed)
        event("Message received", g.user, elapsed, user=peer)
    if action == "close":
        event("Channel cleared", peer)
        event("Channel cleared", g.user, user=peer)
    if action == "connect":
        event("Channel joined", peer, result["setup"])
    return result


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest().encode()


if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(HOME / "server.crt", HOME / "server.key")
    app.run(
        host="127.0.0.1", port=5443, ssl_context=ctx, debug=False, use_reloader=False
    )
