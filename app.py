import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, abort, g, jsonify, redirect, render_template, request, send_file, session, url_for

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("HPE_DATA", ROOT / "private")).resolve()
ADMINS = {"przemyslaw.krzywiec@ingrammicro.com", "sebastian.bardo@ingrammicro.com"}
EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")
DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
os.umask(0o077)


def key(name):
    path = DATA / name
    if not path.exists():
        if "init" not in sys.argv:
            raise RuntimeError("Najpierw uruchom python app.py init")
        with path.open("xb") as stream:
            stream.write(secrets.token_bytes(32))
    return path.read_bytes()


cipher = AESGCM(key("password.key"))
app = Flask(__name__, static_folder=None)
app.config.update(SECRET_KEY=key("session.key"), SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.getenv("HPE_HTTPS") == "1",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=8), SESSION_REFRESH_EACH_REQUEST=False,
                  MAX_CONTENT_LENGTH=24 * 1024 * 1024)


@app.template_filter("polish_date")
def polish_date(ms):
    return datetime.fromtimestamp(ms/1000,ZoneInfo("Europe/Warsaw")).strftime("%d.%m.%Y %H:%M")


def connect():
    db = sqlite3.connect(DATA / "portal.sqlite", timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def derive(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)


def protect(email, password):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    return nonce + cipher.encrypt(nonce, salt + derive(password, salt), email.encode())


def matches(user, password):
    blob = user["credential"]
    plain = cipher.decrypt(blob[:12], blob[12:], user["email"].encode())
    return hmac.compare_digest(plain[16:], derive(password, plain[:16]))


def init():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
          credential BLOB NOT NULL, forced INTEGER DEFAULT 1, active INTEGER DEFAULT 1, version INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, loadedAt INTEGER NOT NULL,
          count INTEGER NOT NULL, csv TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS grants(user_id INTEGER REFERENCES users ON DELETE CASCADE,
          report_id INTEGER REFERENCES reports ON DELETE CASCADE, PRIMARY KEY(user_id,report_id));
        CREATE TABLE IF NOT EXISTS failures(k TEXT PRIMARY KEY, n INTEGER, since INTEGER);
        """)
        for email in sorted(ADMINS):
            if not db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
                password = secrets.token_urlsafe(18)
                db.execute("INSERT INTO users(email,credential) VALUES (?,?)", (email, protect(email,password)))
                print(email, password)


@app.before_request
def guard():
    g.db = connect()
    g.user = g.db.execute("SELECT * FROM users WHERE id=? AND version=? AND active=1",
                          (session.get("uid"), session.get("version"))).fetchone()
    g.admin = bool(g.user and g.user["email"] in ADMINS)
    if request.method == "POST":
        token = request.headers.get("X-CSRF-Token") or request.form.get("csrf", "")
        if not session.get("csrf") or not hmac.compare_digest(token.encode(),session["csrf"].encode()):
            abort(403)
    session.setdefault("csrf", secrets.token_urlsafe(32))
    if request.endpoint in {"login","logo"}:
        return
    if not g.user:
        if request.path.startswith("/api/"):
            abort(401)
        return redirect(url_for("login"))
    if g.user["forced"] and request.endpoint not in {"profile", "logout"}:
        if request.path.startswith("/api/"):
            abort(403)
        return redirect(url_for("profile"))
    if request.endpoint == "admin" and not g.admin:
        abort(403)


@app.teardown_request
def close(_):
    if "db" in g:
        g.db.close()


@app.after_request
def headers(response):
    response.headers.update({"Cache-Control":"no-store", "X-Content-Type-Options":"nosniff",
                             "X-Frame-Options":"DENY", "Referrer-Policy":"same-origin"})
    return response


def signin(user):
    session.clear()
    session.update(uid=user["id"], version=user["version"], csrf=secrets.token_urlsafe(32))
    session.permanent = True


@app.route("/login", methods=["GET","POST"])
def login():
    if g.user:
        return redirect("/")
    message = ""
    if request.method == "POST":
        email = request.form.get("email","").strip().lower()[:255]
        password = request.form.get("password","")
        now = int(time.time())
        keys = ["email:"+email,"ip:"+str(request.remote_addr)]
        db = g.db
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM failures WHERE since < ?",(now-900,))
        for k, limit in zip(keys,(10,100)):
            row = db.execute("SELECT n FROM failures WHERE k=?",(k,)).fetchone()
            if row and row[0]>=limit:
                db.commit()
                return render_template("account.html",page="login",message="Zbyt wiele prób. Spróbuj za 15 minut."),429
        user = db.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
        valid = False
        if len(password)<=256:
            if user:
                valid = matches(user,password) and user["active"]
            else:
                derive(password,b"missing-account!")
        if valid:
            db.execute("DELETE FROM failures WHERE k=?",(keys[0],))
            db.commit()
            signin(user)
            return redirect("/")
        for k in keys:
            db.execute("INSERT INTO failures VALUES (?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1",(k,now))
        db.commit()
        message = "Nie można zalogować się przy użyciu podanych danych."
    return render_template("account.html",page="login",message=message)


@app.post("/logout")
def logout():
    with g.db:
        g.db.execute("UPDATE users SET version=version+1 WHERE id=?",(g.user["id"],))
    session.clear()
    return redirect("/login")


@app.route("/profile",methods=["GET","POST"])
def profile():
    message = ""
    if request.method=="POST":
        new = request.form.get("new","")
        old = request.form.get("old","")
        if not (12<=len(new)<=256 and new==request.form.get("confirm") and new!=old):
            message="Wpisz dwukrotnie takie samo nowe hasło (12–256 znaków), inne od dotychczasowego."
        elif len(old)>256 or not matches(g.user,old):
            message="Dotychczasowe hasło jest nieprawidłowe."
        else:
            with g.db:
                changed=g.db.execute("UPDATE users SET credential=?,forced=0,version=version+1 WHERE id=? AND version=? AND active=1",
                    (protect(g.user["email"],new),g.user["id"],g.user["version"])).rowcount
                if not changed:
                    abort(403)
            signin(g.db.execute("SELECT * FROM users WHERE id=?",(g.user["id"],)).fetchone())
            return redirect("/")
    return render_template("account.html",page="profile",message=message)


@app.route("/admin",methods=["GET","POST"])
def admin():
    message = ""
    temporary = ""
    if request.method=="POST":
        action = request.form.get("action")
        email = request.form.get("email","").strip().lower()
        with g.db:
            g.db.execute("BEGIN IMMEDIATE")
            user = g.db.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
            if action=="create":
                if len(email)>254 or not EMAIL.fullmatch(email) or user:
                    message="Adres jest niepoprawny lub konto już istnieje."
                else:
                    temporary=secrets.token_urlsafe(18)
                    g.db.execute("INSERT INTO users(email,credential) VALUES (?,?)",(email,protect(email,temporary)))
            elif not user:
                abort(404)
            elif action=="reset":
                temporary=secrets.token_urlsafe(18)
                g.db.execute("UPDATE users SET credential=?,forced=1,version=version+1 WHERE id=?",
                             (protect(email,temporary),user["id"]))
                g.db.execute("DELETE FROM failures WHERE k=?",("email:"+email,))
            elif email in ADMINS:
                abort(403)
            elif action=="delete":
                if request.form.get("confirmed")!="yes":
                    abort(400)
                g.db.execute("DELETE FROM users WHERE id=?",(user["id"],))
            elif action in {"block","activate"}:
                g.db.execute("UPDATE users SET active=?,version=version+1 WHERE id=?",(action=="activate",user["id"]))
            elif action=="access":
                g.db.execute("DELETE FROM grants WHERE user_id=?",(user["id"],))
                for rid in set(request.form.getlist("report")):
                    g.db.execute("INSERT INTO grants SELECT ?,id FROM reports WHERE id=?",(user["id"],rid))
            else:
                abort(400)
        if not message:
            message="Zapisano zmiany dla "+email+"."
    users=g.db.execute("SELECT email,id,active,forced FROM users ORDER BY email").fetchall()
    reports=g.db.execute("SELECT id,name,loadedAt FROM reports ORDER BY id DESC").fetchall()
    grants={tuple(row) for row in g.db.execute("SELECT user_id,report_id FROM grants")}
    return render_template("account.html",page="admin",users=users,reports=reports,grants=grants,
                           admins=ADMINS,message=message,temporary=temporary)


@app.get("/")
def dashboard():
    return render_template("dashboard.html")


@app.get("/logo.png")
def logo():
    return send_file(ROOT/"logo.png")


@app.route("/api/reports",methods=["GET","POST"])
def reports():
    if request.method=="POST":
        if not g.admin:
            abort(403)
        body=request.get_json()
        if not isinstance(body,dict) or not isinstance(body.get("csv"),str) or not body["csv"].strip():
            abort(400)
        if not isinstance(body.get("name"),str) or not 1<=len(body["name"])<=255 or type(body.get("count"))!=int or body["count"]<1:
            abort(400)
        timestamp=time.time_ns()//1000000
        with g.db:
            rid=g.db.execute("INSERT INTO reports(name,loadedAt,count,csv) VALUES (?,?,?,?)",
                (body["name"],timestamp,body["count"],body["csv"])).lastrowid
        return jsonify(id=rid,loadedAt=timestamp)
    rows=g.db.execute("SELECT id,name,loadedAt,count FROM reports WHERE ? OR id IN (SELECT report_id FROM grants WHERE user_id=?) ORDER BY loadedAt DESC,id DESC",
                      (g.admin,g.user["id"]))
    return jsonify([dict(row) for row in rows])


@app.get("/api/reports/<int:rid>")
def report(rid):
    row=g.db.execute("SELECT * FROM reports WHERE id=? AND (? OR id IN (SELECT report_id FROM grants WHERE user_id=?))",
                     (rid,g.admin,g.user["id"])).fetchone()
    if not row:
        abort(404)
    return jsonify(dict(row))


if __name__=="__main__":
    if sys.argv[1:]==["init"]:
        init()
    else:
        from waitress import serve
        serve(app,host="127.0.0.1",port=int(os.getenv("HPE_PORT","8080")),max_request_body_size=24*1024*1024)
