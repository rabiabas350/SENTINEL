import os, io, csv, json, uuid, sqlite3, secrets, base64, datetime as dt
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, render_template, flash, abort, send_file, jsonify, Response
from werkzeug.security import generate_password_hash, check_password_hash
import pqc, phish, ai_text, humanizer
from xml.sax.saxutils import escape as xesc

def hp(p): return generate_password_hash(p, method="pbkdf2:sha256:600000")   # PBKDF2-HMAC-SHA256, salted

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "instance", "app.db")
app = Flask(__name__)
os.makedirs(os.path.join(BASE, "instance"), exist_ok=True)
kf = os.path.join(BASE, "instance", "secret_key")
if not os.path.exists(kf): open(kf, "w").write(secrets.token_hex(32))
app.secret_key = open(kf).read()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=2*1024*1024,
                  PERMANENT_SESSION_LIFETIME=dt.timedelta(hours=2))

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row; g.db.execute("PRAGMA foreign_keys=ON")
    return g.db
@app.teardown_appcontext
def close(e):
    d = g.pop("db", None)
    if d: d.close()
def q(sql, a=(), one=False):
    r = db().execute(sql, a).fetchall(); return (r[0] if r else None) if one else r
def ex(sql, a=()):
    c = db().execute(sql, a); db().commit(); return c.lastrowid
def now(): return dt.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
def log(action, detail="", uid=None):
    ex("INSERT INTO security_logs(user_id,action,detail,ip) VALUES(?,?,?,?)", (uid or session.get("uid"), action, detail, request.remote_addr))
def notify(uid, level, msg): ex("INSERT INTO notifications(user_id,level,message) VALUES(?,?,?)", (uid, level, msg))

def init_db():
    with sqlite3.connect(DB) as c:
        c.executescript(open(os.path.join(BASE, "schema.sql")).read())
        if not c.execute("SELECT 1 FROM key_versions").fetchone():
            c.execute("INSERT INTO key_versions(version,alg,public_key) VALUES(1,?,?)", (pqc.ALG, pqc.new_key(1)))
        if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(10)
            c.execute("INSERT INTO users(username,email,pw,role) VALUES('admin','admin@local',?, 'admin')", (hp(pw),))
            print("\n*** Admin created -> username: admin  password: %s  (change it!) ***\n" % pw)
        if not c.execute("SELECT 1 FROM polls").fetchone():
            aid = c.execute("SELECT id FROM users WHERE role='admin'").fetchone()[0]
            pid = c.execute("INSERT INTO polls(question,created_by) VALUES(?,?)", ("How useful is the AI Text Humanizer?", aid)).lastrowid
            for l in ("Very useful", "Useful", "Needs improvement", "Not useful"): c.execute("INSERT INTO poll_options(poll_id,label) VALUES(?,?)", (pid, l))

# ---------- security helpers ----------
@app.before_request
def csrf_and_session():
    if "csrf" not in session: session["csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        t = request.form.get("csrf") or request.headers.get("X-CSRF")
        if not t or not secrets.compare_digest(t, session["csrf"]): abort(400, "CSRF check failed")
    g.user = q("SELECT * FROM users WHERE id=? AND active=1", (session["uid"],), one=True) if "uid" in session else None
@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"; r.headers["X-Frame-Options"] = "DENY"
    r.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:"
    return r
@app.context_processor
def ctx():
    n = q("SELECT COUNT(*) c FROM notifications WHERE user_id=? AND seen=0", (g.user["id"],), one=True)["c"] if g.user else 0
    return dict(me=g.user, csrf=session.get("csrf"), unread=n)
def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not g.user: return redirect(url_for("login"))
        return f(*a, **k)
    return w
def admin_required(f):
    @wraps(f)
    @login_required
    def w(*a, **k):
        if g.user["role"] != "admin": abort(403)
        return f(*a, **k)
    return w
def clean(s, n=200): return (s or "").strip()[:n]

# ---------- auth ----------
@app.route("/")
def index(): return redirect(url_for("dashboard" if g.user else "login"))
@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        u, e, p = clean(request.form["username"], 40), clean(request.form["email"], 120).lower(), request.form["password"]
        import re
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", u) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", e): flash("Invalid username or email", "red")
        elif len(p) < 8 or p.isalpha() or p.isdigit(): flash("Password: min 8 chars with letters and numbers", "red")
        elif q("SELECT 1 FROM users WHERE username=? OR email=?", (u, e)): flash("Username or email already used", "red")
        else:
            ex("INSERT INTO users(username,email,pw) VALUES(?,?,?)", (u, e, hp(p))); log("register", u)
            flash("Account created. Please log in.", "green"); return redirect(url_for("login"))
    return render_template("auth.html", mode="register")
@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        ident = clean(request.form["username"]).lower()
        u = q("SELECT * FROM users WHERE lower(username)=? OR email=?", (ident, ident), one=True)
        if u and u["active"] and check_password_hash(u["pw"], request.form["password"]):
            session.clear(); session.permanent = True; session["uid"] = u["id"]; session["csrf"] = secrets.token_hex(16)
            log("login", u["username"], u["id"]); return redirect(url_for("admin" if u["role"] == "admin" else "dashboard"))
        log("login_failed", ident); flash("Invalid credentials", "red")
    return render_template("auth.html", mode="login")
@app.route("/logout", methods=["POST"])
def logout(): log("logout"); session.clear(); return redirect(url_for("login"))
@app.route("/forgot", methods=["GET","POST"])
def forgot():
    link = None
    if request.method == "POST":
        u = q("SELECT * FROM users WHERE email=?", (clean(request.form["email"]).lower(),), one=True)
        if u:
            t = secrets.token_urlsafe(24); ex("UPDATE users SET reset_token=? WHERE id=?", (t + "|" + (dt.datetime.utcnow() + dt.timedelta(minutes=30)).isoformat(), u["id"]))
            link = url_for("reset", token=t, _external=True); log("reset_requested", u["username"], u["id"])
        flash("If the email exists, a reset link was generated (no mail server: shown below in this demo).", "yellow")
    return render_template("auth.html", mode="forgot", link=link)
@app.route("/reset/<token>", methods=["GET","POST"])
def reset(token):
    u = q("SELECT * FROM users WHERE reset_token LIKE ?", (token + "|%",), one=True)
    if not u or dt.datetime.fromisoformat(u["reset_token"].split("|")[1]) < dt.datetime.utcnow(): abort(404)
    if request.method == "POST":
        p = request.form["password"]
        if len(p) < 8: flash("Min 8 characters", "red")
        else:
            ex("UPDATE users SET pw=?, reset_token=NULL WHERE id=?", (hp(p), u["id"])); log("password_reset", "", u["id"])
            flash("Password updated", "green"); return redirect(url_for("login"))
    return render_template("auth.html", mode="reset")
@app.route("/profile", methods=["GET","POST"])
@login_required
def profile():
    if request.method == "POST":
        if request.form.get("form") == "pw":
            if not check_password_hash(g.user["pw"], request.form["old"]) or len(request.form["new"]) < 8: flash("Wrong current password or new one too short", "red")
            else: ex("UPDATE users SET pw=? WHERE id=?", (hp(request.form["new"]), g.user["id"])); log("password_change"); flash("Password changed", "green")
        else:
            e = clean(request.form["email"]).lower()
            if "@" in e and not q("SELECT 1 FROM users WHERE email=? AND id<>?", (e, g.user["id"])): ex("UPDATE users SET email=? WHERE id=?", (e, g.user["id"])); flash("Profile updated", "green")
            else: flash("Invalid or used email", "red")
        return redirect(url_for("profile"))
    return render_template("profile.html")

# ---------- dashboard ----------
def one(sql, *a): return q(sql, a, one=True)[0]
@app.route("/dashboard")
@login_required
def dashboard():
    u = g.user["id"]
    s = dict(gen=one("SELECT COUNT(*) FROM qr_codes WHERE user_id=?", u), scanned=one("SELECT COUNT(*) FROM qr_verifications WHERE user_id=?", u),
        authentic=one("SELECT COUNT(*) FROM qr_verifications WHERE user_id=? AND result='authentic'", u),
        invalid=one("SELECT COUNT(*) FROM qr_verifications WHERE user_id=? AND result='invalid'", u),
        phish=one("SELECT COUNT(*) FROM phishing_analysis WHERE user_id=? AND verdict!='safe'", u),
        safe=one("SELECT COUNT(*) FROM phishing_analysis WHERE user_id=? AND verdict='safe'", u),
        products=one("SELECT COUNT(*) FROM products WHERE user_id=?", u),
        verified=one("SELECT COUNT(*) FROM product_verifications WHERE user_id=? AND result='authentic'", u),
        bad=one("SELECT COUNT(*) FROM product_verifications WHERE user_id=? AND result!='authentic'", u),
        ai=one("SELECT COUNT(*) FROM ai_analyses WHERE user_id=?", u), avg_ai=round(one("SELECT COALESCE(AVG(ai_pct),0) FROM ai_analyses WHERE user_id=?", u)),
        hum=one("SELECT COUNT(*) FROM humanizer_runs WHERE user_id=?", u), docs=one("SELECT COUNT(*) FROM qr_codes WHERE user_id=? AND kind='document'", u),
        myvotes=one("SELECT COUNT(*) FROM votes WHERE user_id=?", u), votes=one("SELECT COUNT(*) FROM votes"), reviews=one("SELECT COUNT(*) FROM feedback WHERE hidden=0"),
        rating=round(one("SELECT COALESCE(AVG(rating),0) FROM feedback WHERE hidden=0"), 1))
    alerts = q("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 6", (u,))
    act = q("SELECT action,detail,created FROM security_logs WHERE user_id=? ORDER BY id DESC LIMIT 8", (u,))
    return render_template("dashboard.html", s=s, alerts=alerts, act=act)

# ---------- QR generation ----------
def make_qr(user_id, kind, data, days=None, product_row=None, extra=None):
    ver = q("SELECT * FROM key_versions WHERE active=1 ORDER BY version DESC", one=True)
    qid = uuid.uuid4().hex[:16]
    exp = (dt.datetime.utcnow() + dt.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S") if days else None
    payload = json.dumps({"id": qid, "kind": kind, "data": data, "issuer": user_id, "exp": exp, "extra": extra or {}}, sort_keys=True, separators=(",", ":"))
    h = pqc.sha256(payload.encode()); sig = pqc.sign(ver["version"], payload.encode())
    ex("INSERT INTO qr_codes(qr_id,user_id,kind,payload,sha256,signature,key_version,product_row,expires) VALUES(?,?,?,?,?,?,?,?,?)",
       (qid, user_id, kind, payload, h, sig, ver["version"], product_row, exp))
    return qid
def qr_text(row): return "PQCQR1|%s|%s" % (row["qr_id"], row["sha256"])   # signature (3.3KB) is kept server-side: too big for a QR
@app.route("/qr", methods=["GET","POST"])
@login_required
def qr_page():
    u = g.user["id"]
    if request.method == "POST":
        kind = request.form["kind"] if request.form["kind"] in ("url","custom","text") else "custom"
        days = int(request.form["days"]) if request.form.get("days", "").isdigit() and int(request.form["days"]) > 0 else None
        lines = [clean(l, 500) for l in request.form["data"].splitlines() if l.strip()][:50]   # one line = one QR (batch)
        if not lines: flash("Enter data", "red")
        for l in lines:
            qid = make_qr(u, kind, l, days)
            if kind == "url":
                host, sc, v, why = phish.analyze(l)
                ex("INSERT INTO phishing_analysis(user_id,url,host,score,verdict,detail) VALUES(?,?,?,?,?,?)", (u, l, host, sc, v, json.dumps(why)))
                if v != "safe": notify(u, "yellow", "Generated QR points to a %s URL: %s" % (v, l[:60]))
        if lines: log("qr_generate", "%d code(s)" % len(lines)); flash("%d QR code(s) generated & signed with %s" % (len(lines), pqc.ALG), "green")
        return redirect(url_for("qr_page"))
    s = "%" + request.args.get("s", "") + "%"
    rows = q("SELECT c.*, (SELECT 1 FROM revoked_qr r WHERE r.qr_id=c.qr_id) revoked FROM qr_codes c WHERE user_id=? AND payload LIKE ? ORDER BY id DESC", (u, s))
    return render_template("qr.html", rows=rows)
@app.route("/qr/<qid>.png")
@login_required
def qr_png(qid):
    import qrcode
    r = q("SELECT * FROM qr_codes WHERE qr_id=? AND (user_id=? OR ?='admin')", (qid, g.user["id"], g.user["role"]), one=True) or abort(404)
    b = io.BytesIO(); qrcode.make(qr_text(r), box_size=8, border=3).save(b, "PNG"); b.seek(0)
    return send_file(b, mimetype="image/png", download_name="qr_%s.png" % qid)

# ---------- verification ----------
def verify_text(text, uid):
    """returns (color, title, details list, qr_row)"""
    text = (text or "").strip()[:2000]
    if not text.startswith("PQCQR1|"):
        if text.lower().startswith(("http://", "https://", "www.")) or "." in text:
            host, sc, v, why = phish.analyze(text)
            ex("INSERT INTO phishing_analysis(user_id,url,host,score,verdict,detail) VALUES(?,?,?,?,?,?)", (uid, text, host, sc, v, json.dumps(why)))
            if v != "safe": notify(uid, "red" if v == "phishing" else "yellow", "Scanned QR contains %s URL (score %d): %s" % (v, sc, text[:60]))
            return "yellow", "Unknown issuer: not a PQC-signed QR. URL risk: %s (%d/100)" % (v.upper(), sc), why + ["Do NOT open it automatically."], None
        return "yellow", "Unknown QR format (not issued by this system)", [], None
    try: _, qid, h = text.split("|")
    except ValueError: return "red", "Malformed QR", [], None
    r = q("SELECT c.*, k.public_key, k.active kactive FROM qr_codes c JOIN key_versions k ON k.version=c.key_version WHERE qr_id=?", (qid,), one=True)
    if not r: return "yellow", "Unknown QR ID: no issuer record", ["This system never issued it."], None
    d = []
    if h != r["sha256"] or pqc.sha256(r["payload"].encode()) != r["sha256"]: return "red", "TAMPERED: hash mismatch", ["QR content differs from the signed record."], r
    if not pqc.verify(r["public_key"], r["payload"].encode(), r["signature"]): return "red", "INVALID: ML-DSA signature failed", [], r
    d.append("ML-DSA-65 signature valid (key v%d)" % r["key_version"]); d.append("SHA-256 integrity OK")
    iss = q("SELECT username FROM users WHERE id=?", (r["user_id"],), one=True); d.append("Issuer: %s" % (iss["username"] if iss else "?"))
    rv = q("SELECT reason FROM revoked_qr WHERE qr_id=?", (qid,), one=True)
    if rv: return "red", "REVOKED: " + (rv["reason"] or ""), d, r
    if r["expires"] and r["expires"] < now(): return "red", "EXPIRED on " + r["expires"], d, r
    if not r["kactive"]: d.append("Key version retired (older key)")
    if r["kind"] == "url":
        host, sc, v, why = phish.analyze(json.loads(r["payload"])["data"])
        d.append("Embedded URL risk: %s (%d/100). Not opened." % (v, sc))
        if v != "safe": return "yellow", "Authentic signature, but URL looks %s" % v, d + why, r
    return "green", "AUTHENTIC and verified", d, r
@app.route("/scan")
@login_required
def scan(): return render_template("scan.html")
@app.route("/api/verify", methods=["POST"])
@login_required
def api_verify():
    uid = g.user["id"]; text = (request.get_json(silent=True) or {}).get("text", "")
    color, title, det, r = verify_text(text, uid)
    res = {"green": "authentic", "red": "invalid", "yellow": "unknown"}[color]
    qid = r["qr_id"] if r else None
    ex("INSERT INTO qr_verifications(user_id,qr_id,result,detail) VALUES(?,?,?,?)", (uid, qid, res, title))
    if color == "red": notify(uid, "red", "Invalid/tampered QR scanned: " + title)
    extra = None
    if r and r["product_row"]:
        p = q("SELECT p.*, m.name mname FROM products p LEFT JOIN manufacturers m ON m.id=p.manufacturer_id WHERE p.id=?", (r["product_row"],), one=True)
        pres = res if not p["revoked"] else "invalid"
        if p["revoked"]: color, title = "red", "Product REVOKED"
        n = one("SELECT COUNT(*) FROM product_verifications WHERE product_id=?", p["product_id"])
        ex("INSERT INTO product_verifications(user_id,product_id,result,detail) VALUES(?,?,?,?)", (uid, p["product_id"], pres, title))
        if n >= 4: notify(p["user_id"], "yellow", "Duplicate-scan alert: product %s scanned %d times (not necessarily counterfeit)" % (p["product_id"], n + 1)); det.append("Alert: scanned %d times; review for possible cloning" % (n + 1))
        extra = {k: p[k] for k in ("product_id", "name", "brand", "batch", "mname")}
    tinfo = None
    if r and r["kind"] == "text" and color != "red":
        body = json.loads(r["payload"])["data"]; a = ai_text.analyze(body)
        tinfo = dict(text=body[:1500], ai=a["ai"], human=a["human"], verdict=a["verdict"], sentences=[dict(text=x["text"], level=x["level"], ai=x["ai"]) for x in a["sentences"]][:40]) if a else dict(text=body[:1500])
        if a: save_ai(uid, body, a, "scan")
    if r and r["kind"] == "document" and color != "red":
        ex_ = json.loads(r["payload"]).get("extra", {}); det.append("Signed document: %s (%s bytes). Scanning a QR does not prove a file is unchanged; use Documents > Verify with the file." % (ex_.get("filename"), ex_.get("size")))
    return jsonify(color=color, title=title, details=det, product=extra, text=tinfo)

# ---------- phishing ----------
@app.route("/phishing", methods=["GET","POST"])
@login_required
def phishing():
    res = None
    if request.method == "POST":
        url = clean(request.form["url"], 1000); host, sc, v, why = phish.analyze(url)
        ex("INSERT INTO phishing_analysis(user_id,url,host,score,verdict,detail) VALUES(?,?,?,?,?,?)", (g.user["id"], url, host, sc, v, json.dumps(why)))
        res = dict(url=url, score=sc, verdict=v, why=why)
    rows = q("SELECT * FROM phishing_analysis WHERE user_id=? ORDER BY id DESC LIMIT 100", (g.user["id"],))
    return render_template("phishing.html", res=res, rows=rows)

# ---------- products ----------
@app.route("/products", methods=["GET","POST"])
@login_required
def products():
    u = g.user["id"]; f = request.form.get("form")
    if request.method == "POST":
        if f == "man":
            n = clean(request.form["name"], 100)
            if n and not q("SELECT 1 FROM manufacturers WHERE user_id=? AND name=?", (u, n)): ex("INSERT INTO manufacturers(user_id,name) VALUES(?,?)", (u, n)); flash("Manufacturer added", "green")
        elif f in ("prod", "csv"):
            rows = [request.form] if f == "prod" else list(csv.DictReader(io.StringIO(request.files["file"].read().decode("utf-8-sig", "ignore"))))[:500]
            ok = 0
            for r in rows:
                pid, nm, br, mn, bt = [clean(r.get(k), 100) for k in ("product_id", "name", "brand", "manufacturer", "batch")]
                if not pid or not nm or q("SELECT 1 FROM products WHERE user_id=? AND product_id=?", (u, pid)): continue
                m = q("SELECT id FROM manufacturers WHERE user_id=? AND name=?", (u, mn), one=True)
                mid = m["id"] if m else (ex("INSERT INTO manufacturers(user_id,name) VALUES(?,?)", (u, mn)) if mn else None)
                days = clean(r.get("days"), 5); pr = ex("INSERT INTO products(user_id,product_id,name,brand,manufacturer_id,batch) VALUES(?,?,?,?,?,?)", (u, pid, nm, br, mid, bt))
                make_qr(u, "product", pid, int(days) if days.isdigit() and int(days) > 0 else None, pr, {"name": nm, "brand": br, "batch": bt, "manufacturer": mn}); ok += 1
            flash("%d product(s) registered with signed QR" % ok, "green" if ok else "yellow"); log("product_register", str(ok))
        elif f == "revoke":
            p = q("SELECT * FROM products WHERE id=? AND user_id=?", (request.form["id"], u), one=True) or abort(404)
            ex("UPDATE products SET revoked=1 WHERE id=?", (p["id"],)); flash("Product revoked", "yellow")
        return redirect(url_for("products"))
    s = "%" + request.args.get("s", "") + "%"
    rows = q("""SELECT p.*, m.name mname, (SELECT qr_id FROM qr_codes WHERE product_row=p.id LIMIT 1) qid FROM products p LEFT JOIN manufacturers m ON m.id=p.manufacturer_id
                WHERE p.user_id=? AND (p.name LIKE ? OR p.product_id LIKE ? OR p.brand LIKE ?) ORDER BY p.id DESC""", (u, s, s, s))
    return render_template("products.html", rows=rows, mans=q("SELECT * FROM manufacturers WHERE user_id=?", (u,)))

# ---------- history, notifications, reports ----------
@app.route("/history")
@login_required
def history():
    u = g.user["id"]; s = "%" + request.args.get("s", "") + "%"
    return render_template("history.html",
        qv=q("SELECT * FROM qr_verifications WHERE user_id=? AND detail LIKE ? ORDER BY id DESC LIMIT 100", (u, s)),
        pv=q("SELECT * FROM product_verifications WHERE user_id=? AND (product_id LIKE ? OR detail LIKE ?) ORDER BY id DESC LIMIT 100", (u, s, s)),
        ph=q("SELECT * FROM phishing_analysis WHERE user_id=? AND url LIKE ? ORDER BY id DESC LIMIT 100", (u, s)),
        ai=q("SELECT * FROM ai_analyses WHERE user_id=? AND excerpt LIKE ? ORDER BY id DESC LIMIT 100", (u, s)),
        hr=q("SELECT id,strength,ai_before,ai_after,qr_id,created FROM humanizer_runs WHERE user_id=? ORDER BY id DESC LIMIT 100", (u,)))
@app.route("/notifications", methods=["GET","POST"])
@login_required
def notifications():
    if request.method == "POST": ex("UPDATE notifications SET seen=1 WHERE user_id=?", (g.user["id"],)); return redirect(url_for("notifications"))
    return render_template("notes.html", rows=q("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 200", (g.user["id"],)))
REPORTS = {"qr": ("SELECT qr_id,kind,sha256,key_version,expires,created FROM qr_codes WHERE user_id=?"),
           "phishing": ("SELECT url,host,score,verdict,created FROM phishing_analysis WHERE user_id=?"),
           "products": ("SELECT product_id,name,brand,batch,revoked,created FROM products WHERE user_id=?"),
           "verifications": ("SELECT qr_id,result,detail,created FROM qr_verifications WHERE user_id=?"),
           "ai": ("SELECT source,excerpt,words,ai_pct,human_pct,created FROM ai_analyses WHERE user_id=?"),
           "humanizer": ("SELECT id,strength,ai_before,ai_after,changes,qr_id,created FROM humanizer_runs WHERE user_id=?")}
@app.route("/report/<kind>.<fmt>")
@login_required
def report(kind, fmt):
    if kind not in REPORTS or fmt not in ("csv", "pdf"): abort(404)
    cur = db().execute(REPORTS[kind], (g.user["id"],)); head = [d[0] for d in cur.description]; rows = cur.fetchall()
    if fmt == "csv":
        o = io.StringIO(); w = csv.writer(o); w.writerow(head)
        for r in rows: w.writerow([("'" + str(v) if str(v)[:1] and str(v)[:1] in "=+-@" else v) for v in r])   # CSV-injection guard
        return Response(o.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=%s.csv" % kind})
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib import colors
    b = io.BytesIO(); data = [head] + [[str(v)[:40] for v in r] for r in rows]
    t = Table(data, repeatRows=1); t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1b3a")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), .25, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 7)]))
    SimpleDocTemplate(b, pagesize=landscape(A4)).build([Paragraph("SENTINEL report: %s (%s)" % (kind, g.user["username"]), getSampleStyleSheet()["Title"]), t]); b.seek(0)
    return send_file(b, mimetype="application/pdf", download_name=kind + ".pdf")

# ---------- AI text detection ----------
def save_ai(uid, text, a, source="manual"):
    ex("INSERT INTO ai_analyses(user_id,source,excerpt,sha256,words,ai_pct,human_pct) VALUES(?,?,?,?,?,?,?)",
       (uid, source, text[:160], pqc.sha256(text.encode()), a["words"], a["ai"], a["human"]))
def safe_next(default):
    n = request.form.get("next") or ""
    return n if n.startswith("/") and not n.startswith("//") else default
@app.route("/ai-text", methods=["GET","POST"])
@login_required
def ai_page():
    res, text = None, ""
    if request.method == "POST":
        text = (request.form.get("text") or "").strip()[:6000]; res = ai_text.analyze(text)
        if not res: flash("Please enter at least 15 words of text.", "yellow")
        else: save_ai(g.user["id"], text, res); log("ai_analyze", "%d%% AI" % res["ai"])
    return render_template("ai_text.html", res=res, text=text, recent=q("SELECT * FROM ai_analyses WHERE user_id=? ORDER BY id DESC LIMIT 8", (g.user["id"],)))

# ---------- humanizer (download + signed QR) ----------
def hrun(rid):
    r = q("SELECT * FROM humanizer_runs WHERE id=? AND (user_id=? OR ?='admin')", (rid, g.user["id"], g.user["role"]), one=True) or abort(404)
    if not pqc.hmac_ok("%d|%d|%s" % (r["id"], r["user_id"], pqc.sha256(r["rewritten"].encode())), r["hmac"]): abort(409, "Stored record failed the HMAC integrity check")
    return r
@app.route("/humanizer", methods=["GET","POST"])
@login_required
def humanizer_page():
    u = g.user["id"]
    if request.method == "POST":
        text = (request.form.get("text") or "").replace("\r\n", "\n")[:6000]; st = request.form.get("strength")
        st = st if st in ("light", "standard", "strong") else "standard"
        if len(text.split()) < 8: flash("Enter at least 8 words to humanize.", "yellow"); return redirect(url_for("humanizer_page"))
        try: a, b = int(request.form.get("sel_start", -1)), int(request.form.get("sel_end", -1))
        except ValueError: a = b = -1
        new, n = humanizer.humanize_part(text, a, b, st); new, orig = new.strip(), text.strip()
        ba, aa = ai_text.analyze(orig), ai_text.analyze(new)
        rid = ex("INSERT INTO humanizer_runs(user_id,original,rewritten,strength,ai_before,ai_after,changes,hmac) VALUES(?,?,?,?,?,?,?,'')",
                 (u, orig, new, st, ba["ai"] if ba else None, aa["ai"] if aa else None, n))
        ex("UPDATE humanizer_runs SET hmac=? WHERE id=?", (pqc.hmac_tag("%d|%d|%s" % (rid, u, pqc.sha256(new.encode()))), rid))
        log("humanize", "run %d (%s)" % (rid, st)); return redirect(url_for("humanizer_result", rid=rid))
    return render_template("humanizer.html", recent=q("SELECT id,strength,ai_before,ai_after,qr_id,created FROM humanizer_runs WHERE user_id=? ORDER BY id DESC LIMIT 8", (u,)))
@app.route("/humanizer/<int:rid>")
@login_required
def humanizer_result(rid):
    r = hrun(rid); after = ai_text.analyze(r["rewritten"])
    return render_template("humanizer_result.html", r=r, ops=humanizer.diff_ops(r["original"], r["rewritten"]), after=after)
@app.route("/humanizer/<int:rid>.<fmt>")
@login_required
def humanizer_download(rid, fmt):
    r = hrun(rid)
    if fmt == "txt":
        log("humanize_download", "txt %d" % rid)
        return Response(r["rewritten"], mimetype="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=humanized_%d.txt" % rid})
    if fmt != "pdf": abort(404)
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    st = getSampleStyleSheet(); b = io.BytesIO()
    body = [Paragraph("SENTINEL - Humanized Text", st["Title"]), Paragraph(xesc(r["rewritten"]).replace("\n", "<br/>"), st["BodyText"]), Spacer(1, 14),
            Paragraph("<font size=7>SHA-256: %s<br/>Generated: %s UTC | Mode: %s | AI estimate: %s%% -> %s%% (estimates only)</font>" % (pqc.sha256(r["rewritten"].encode()), r["created"], r["strength"], r["ai_before"], r["ai_after"]), st["BodyText"])]
    SimpleDocTemplate(b, pagesize=A4).build(body); b.seek(0); log("humanize_download", "pdf %d" % rid)
    return send_file(b, mimetype="application/pdf", download_name="humanized_%d.pdf" % rid)
@app.route("/humanizer/<int:rid>/qr", methods=["POST"])
@login_required
def humanizer_qr(rid):
    r = hrun(rid)
    if r["user_id"] != g.user["id"]: abort(403)
    if r["qr_id"]: flash("A QR already exists for this version.", "yellow")
    else:
        days = int(request.form["days"]) if request.form.get("days", "").isdigit() and int(request.form["days"]) > 0 else None
        qid = make_qr(g.user["id"], "text", r["rewritten"], days, extra={"source": "humanizer", "run": rid, "original_sha256": pqc.sha256(r["original"].encode())})
        ex("UPDATE humanizer_runs SET qr_id=? WHERE id=?", (qid, rid)); log("humanize_qr", qid)
        flash("New SHA-256 hash + ML-DSA-65 signature created for the humanized text. QR is ready.", "green")
    return redirect(url_for("humanizer_result", rid=rid))

# ---------- document verification ----------
@app.route("/documents", methods=["GET","POST"])
@login_required
def documents():
    u = g.user["id"]; res = None
    if request.method == "POST":
        f = request.files.get("file"); name = clean(f.filename if f else "", 120); form = request.form.get("form")
        if not f or not name.lower().endswith((".pdf", ".txt")): flash("Upload a PDF or TXT file.", "red")
        else:
            data = f.read(); h = pqc.sha256(data)
            if form == "sign":
                days = int(request.form["days"]) if request.form.get("days", "").isdigit() and int(request.form["days"]) > 0 else None
                make_qr(u, "document", h, days, extra={"filename": name, "size": len(data)}); log("doc_sign", name)
                flash("Document hash signed with %s and QR created." % pqc.ALG, "green"); return redirect(url_for("documents"))
            qin = clean(request.form.get("qr_id"), 40)
            r = q("SELECT * FROM qr_codes WHERE qr_id=? AND kind='document'", (qin,), one=True) if qin else \
                q("SELECT * FROM qr_codes WHERE kind='document' AND payload LIKE ? ORDER BY id DESC", ('%"data":"' + h + '"%',), one=True)
            if not r: color, title, det = "yellow", "UNKNOWN: no signed record matches this file", ["File SHA-256: " + h]
            elif json.loads(r["payload"])["data"] != h: color, title, det = "red", "MODIFIED: this file differs from the signed original", ["Signed hash: " + json.loads(r["payload"])["data"], "This file:   " + h]
            else:
                color, title, det, _ = verify_text("PQCQR1|%s|%s" % (r["qr_id"], r["sha256"]), u)
                if color == "green": title = "VERIFIED: document is unchanged since it was signed"
            rs = {"green": "authentic", "red": "invalid", "yellow": "unknown"}[color]
            ex("INSERT INTO qr_verifications(user_id,qr_id,result,detail) VALUES(?,?,?,?)", (u, r["qr_id"] if r else None, rs, "Document: " + title[:80]))
            if color == "red": notify(u, "red", "Document check failed: " + title)
            res = dict(color=color, title=title, det=det, name=name)
    docs = []
    for r in q("SELECT c.*, (SELECT 1 FROM revoked_qr v WHERE v.qr_id=c.qr_id) revoked FROM qr_codes c WHERE user_id=? AND kind='document' ORDER BY id DESC LIMIT 50", (u,)):
        p = json.loads(r["payload"]); docs.append(dict(qr_id=r["qr_id"], name=p["extra"].get("filename"), size=p["extra"].get("size"), sha=p["data"], created=r["created"], revoked=r["revoked"]))
    return render_template("documents.html", res=res, docs=docs)

# ---------- community: polls + feedback ----------
def poll_data(uid):
    out = []
    for p in q("SELECT * FROM polls ORDER BY closed, id DESC"):
        opts = q("SELECT o.id,o.label,(SELECT COUNT(*) FROM votes v WHERE v.option_id=o.id) n FROM poll_options o WHERE o.poll_id=? ORDER BY o.id", (p["id"],))
        tot = sum(o["n"] for o in opts); mine = q("SELECT option_id FROM votes WHERE poll_id=? AND user_id=?", (p["id"], uid), one=True)
        out.append(dict(p=p, total=tot, mine=mine["option_id"] if mine else None,
                        opts=[dict(id=o["id"], label=o["label"], n=o["n"], pct=round(100 * o["n"] / tot, 1) if tot else 0) for o in opts]))
    return out
@app.route("/community", methods=["GET","POST"])
@login_required
def community():
    u = g.user["id"]
    if request.method == "POST":
        f = request.form.get("form")
        if f == "vote":
            p = q("SELECT * FROM polls WHERE id=?", (request.form.get("poll_id", 0),), one=True) or abort(404)
            o = q("SELECT * FROM poll_options WHERE id=? AND poll_id=?", (request.form.get("option_id", 0), p["id"]), one=True)
            if p["closed"]: flash("This poll is closed.", "yellow")
            elif not o: flash("Please choose one of the options.", "red")
            elif q("SELECT 1 FROM votes WHERE poll_id=? AND user_id=?", (p["id"], u)): flash("You have already voted in this poll.", "yellow")
            else:
                try: ex("INSERT INTO votes(poll_id,option_id,user_id) VALUES(?,?,?)", (p["id"], o["id"], u)); log("vote", "poll %d" % p["id"]); flash("Vote recorded. Thank you!", "green")
                except sqlite3.IntegrityError: flash("You have already voted in this poll.", "yellow")
        elif f == "feedback":
            rt = request.form.get("rating", ""); ctx = request.form.get("context")
            if not (rt.isdigit() and 1 <= int(rt) <= 5): flash("Please pick a star rating (1-5).", "red")
            elif q("SELECT 1 FROM feedback WHERE user_id=? AND created > datetime('now','-1 minute')", (u,)): flash("Please wait a minute before sending more feedback.", "yellow")
            else:
                ex("INSERT INTO feedback(user_id,rating,comment,context) VALUES(?,?,?,?)", (u, int(rt), clean(request.form.get("comment"), 500), ctx if ctx in ("general", "humanizer", "ai_detector", "qr", "phishing", "products", "documents") else "general"))
                log("feedback", rt); flash("Thanks! Your feedback was saved.", "green")
        return redirect(safe_next(url_for("community")))
    dist = {r["rating"]: r["c"] for r in q("SELECT rating, COUNT(*) c FROM feedback WHERE hidden=0 GROUP BY rating")}
    st = dict(total=sum(dist.values()), avg=round(sum(k * v for k, v in dist.items()) / max(1, sum(dist.values())), 1), dist=[dist.get(i, 0) for i in range(1, 6)])
    return render_template("community.html", polls=poll_data(u), st=st, admin=g.user["role"] == "admin",
        reviews=q("SELECT f.*, u.username FROM feedback f JOIN users u ON u.id=f.user_id WHERE f.hidden=0 ORDER BY f.id DESC LIMIT 20"))

# ---------- admin ----------
@app.route("/admin", methods=["GET","POST"])
@admin_required
def admin():
    if request.method == "POST":
        f = request.form["form"]
        if f == "toggle":
            uid = int(request.form["id"])
            if uid != g.user["id"]: ex("UPDATE users SET active=1-active WHERE id=?", (uid,)); log("admin_toggle_user", str(uid))
        elif f == "role":
            uid = int(request.form["id"])
            if uid != g.user["id"]: ex("UPDATE users SET role=? WHERE id=?", ("admin" if request.form["role"] == "admin" else "user", uid)); log("admin_role", str(uid))
        elif f == "revoke":
            qid = clean(request.form["qr_id"], 40)
            if q("SELECT 1 FROM qr_codes WHERE qr_id=?", (qid,)):
                ex("INSERT OR REPLACE INTO revoked_qr(qr_id,reason,by_user) VALUES(?,?,?)", (qid, clean(request.form["reason"], 100) or "revoked by admin", g.user["id"])); log("admin_revoke_qr", qid)
        elif f == "poll_new":
            qn = clean(request.form["question"], 200); ops = []
            for l in request.form["options"].splitlines():
                l = clean(l, 80)
                if l and l not in ops: ops.append(l)
            if not qn or not 2 <= len(ops) <= 8: flash("A poll needs a question and 2 to 8 different options", "red"); return redirect(url_for("admin"))
            pid = ex("INSERT INTO polls(question,created_by) VALUES(?,?)", (qn, g.user["id"]))
            for l in ops: ex("INSERT INTO poll_options(poll_id,label) VALUES(?,?)", (pid, l))
            log("poll_create", qn[:60])
        elif f == "poll_toggle": ex("UPDATE polls SET closed=1-closed WHERE id=?", (int(request.form["id"]),)); log("poll_toggle", request.form["id"])
        elif f == "poll_delete": ex("DELETE FROM polls WHERE id=?", (int(request.form["id"]),)); log("poll_delete", request.form["id"])
        elif f == "fb_hide": ex("UPDATE feedback SET hidden=1-hidden WHERE id=?", (int(request.form["id"]),)); log("feedback_moderate", request.form["id"])
        elif f == "rotate":
            v = one("SELECT MAX(version) FROM key_versions") + 1
            ex("UPDATE key_versions SET active=0"); ex("INSERT INTO key_versions(version,alg,public_key) VALUES(?,?,?)", (v, pqc.ALG, pqc.new_key(v))); log("key_rotate", "v%d" % v)
        flash("Done", "green"); return redirect(url_for("admin"))
    st = dict(users=one("SELECT COUNT(*) FROM users"), qr=one("SELECT COUNT(*) FROM qr_codes"), prod=one("SELECT COUNT(*) FROM products"),
              man=one("SELECT COUNT(*) FROM manufacturers"), scans=one("SELECT COUNT(*) FROM qr_verifications"), bad=one("SELECT COUNT(*) FROM qr_verifications WHERE result='invalid'"),
              phish=one("SELECT COUNT(*) FROM phishing_analysis WHERE verdict!='safe'"), rev=one("SELECT COUNT(*) FROM revoked_qr"),
              ai=one("SELECT COUNT(*) FROM ai_analyses"), humanized=one("SELECT COUNT(*) FROM humanizer_runs"), polls=one("SELECT COUNT(*) FROM polls"),
              votes=one("SELECT COUNT(*) FROM votes"), feedback=one("SELECT COUNT(*) FROM feedback"))
    return render_template("admin.html", st=st, users=q("SELECT id,username,email,role,active,created FROM users"),
        qrs=q("SELECT qr_id,kind,user_id,key_version,expires,created,(SELECT 1 FROM revoked_qr r WHERE r.qr_id=c.qr_id) revoked FROM qr_codes c ORDER BY id DESC LIMIT 50"),
        keys=q("SELECT version,alg,active,created,substr(public_key,1,24) pk FROM key_versions"),
        alerts=q("SELECT * FROM notifications WHERE level!='green' ORDER BY id DESC LIMIT 30"),
        prods=q("SELECT p.*, m.name mname FROM products p LEFT JOIN manufacturers m ON m.id=p.manufacturer_id ORDER BY p.id DESC LIMIT 50"),
        logs=q("SELECT * FROM security_logs ORDER BY id DESC LIMIT 100"), polls=poll_data(g.user["id"]),
        fb=q("SELECT f.*, u.username FROM feedback f JOIN users u ON u.id=f.user_id ORDER BY f.id DESC LIMIT 50"))

if __name__ == "__main__":
    init_db(); app.run(debug=False, port=5000)
