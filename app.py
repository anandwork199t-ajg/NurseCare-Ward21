import os, secrets, hashlib, hmac, threading, time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from functools import wraps
from urllib.parse import quote
from flask import (
    Flask,
    request,
    session,
    redirect,
    url_for,
    render_template,
    flash,
    abort,
    send_from_directory,
)
from db import DB, PG, init

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("HTTPS") == "1",
)
TZ = ZoneInfo("Asia/Colombo")
SHIFTS = {
    "morning": (7, 13, 0),
    "double": (7, 19, 0),
    "evening": (13, 19, 0),
    "evening_night": (13, 7, 1),
}


def now():
    return datetime.now(TZ)


def stamp():
    return now().isoformat(timespec="seconds")


def today():
    return now().date().isoformat()


def window(d, k):
    a, b, n = SHIFTS[k]
    x = datetime.fromisoformat(d).replace(tzinfo=TZ)
    return x.replace(hour=a), (x + timedelta(days=n)).replace(hour=b)


def parsed(s):
    x = datetime.fromisoformat(s)
    return x.astimezone(TZ) if x.tzinfo else x.replace(tzinfo=TZ)


def hashpw(p, s=None):
    s = s or secrets.token_hex(16)
    return (
        s
        + "$"
        + hashlib.pbkdf2_hmac("sha256", p.encode(), bytes.fromhex(s), 200000).hex()
    )


def okpw(p, h):
    try:
        return hmac.compare_digest(hashpw(p, h.split("$")[0]), h)
    except Exception:
        return False


def user(c):
    return c.one(
        "SELECT id,name,employee_id,username,phone,role,active FROM users WHERE id=?",
        (session.get("uid"),),
    )


def require(*roles):
    def dec(fn):
        @wraps(fn)
        def wrap(*a, **kw):
            with DB() as c:
                u = user(c)
            if not u or not u["active"]:
                session.clear()
                return redirect(url_for("login"))
            if roles and u["role"] not in roles:
                abort(403)
            return fn(*a, **kw)

        return wrap

    return dec


@app.before_request
def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(24)
    if request.method == "POST" and not hmac.compare_digest(
        request.form.get("csrf", ""), session["csrf"]
    ):
        abort(403)


@app.after_request
def private_cache(response):
    if not request.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.context_processor
def globals_():
    with DB() as c:
        u = user(c) if session.get("uid") else None
    return dict(
        me=u,
        csrf=session["csrf"],
        today=today(),
        shift_names={
            "morning": "Morning · 07:00–13:00",
            "double": "Double · 07:00–19:00",
            "evening": "Evening · 13:00–19:00",
            "evening_night": "Evening Night · 13:00–07:00 next day",
        },
        clock=now().strftime("%d %b %Y · %H:%M"),
        pg=PG,
    )


def audit(c, a, d=""):
    c.execute(
        "INSERT INTO audit(actor,action,detail,created) VALUES(?,?,?,?)",
        (session.get("uid"), a, str(d)[:300], stamp()),
    )


def notify(c, uid, event, msg, sender=None):
    if sender is None:
        sender = (
            session.get("uid") if __import__("flask").has_request_context() else None
        )
    c.execute(
        "INSERT INTO notifications(recipient,event,message,created,sender) VALUES(?,?,?,?,?)",
        (uid, event, msg, stamp(), sender),
    )


def heads(c):
    return c.all("SELECT id FROM users WHERE role='head' AND active=1")


def template(message, sender, date=None):
    t = parsed(date) if date else now()
    return f'🏥 *Teaching Hospital Jaffna*\n💙 *Ward 21 | NurseCare App*\n\n🔔 *NEW NOTIFICATION*\n\n📩 {message}\n\n━━━━━━━━━━━━━━━━━━\n📅 *Date:* {t.strftime("%d %b %Y")}\n⏰ *Time:* {t.strftime("%I:%M %p")} (Sri Lanka)\n\n💙 *NurseCare - Ward 21*\n*Sender:* {sender}'


def wa(phone, msg, sender, created=None):
    return (
        "https://wa.me/"
        + "".join(ch for ch in (phone or "") if ch.isdigit())
        + "?text="
        + quote(template(msg, sender, created), safe="")
        if phone
        else ""
    )


app.jinja_env.globals["wa"] = wa


def bad(msg, where):
    flash(msg, "error")
    return redirect(url_for(where))


def good(msg, where):
    flash(msg, "success")
    return redirect(url_for(where))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        with DB() as c:
            u = c.one(
                "SELECT * FROM users WHERE username=?",
                (request.form.get("username", "").lower(),),
            )
        if u and u["active"] and okpw(request.form.get("password", ""), u["password"]):
            session.clear()
            session["uid"] = u["id"]
            session["csrf"] = secrets.token_hex(24)
            return redirect(url_for("attendance"))
        flash("Invalid login or account is awaiting approval.", "error")
    return render_template("auth.html", mode="login")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        n = f.get("name", "").strip()
        e = f.get("employee_id", "").strip()
        u = f.get("username", "").strip().lower()
        p = f.get("password", "")
        ph = f.get("phone", "").strip()
        r = f.get("role", "nurse")
        if (
            not n
            or not e
            or not u
            or len(p) < 10
            or not ph.startswith("+")
            or not ph[1:].isdigit()
            or r not in ("nurse", "senior")
        ):
            return bad(
                "Enter valid details and a password of at least 10 characters.",
                "register",
            )
        with DB() as c:
            c.lock()
            if c.one("SELECT id FROM users WHERE username=? OR employee_id=?", (u, e)):
                return bad("Username or employee ID already exists.", "register")
            c.insert(
                "INSERT INTO users(name,employee_id,username,phone,password,role,active) VALUES(?,?,?,?,?,?,0)",
                (n, e, u, ph, hashpw(p), r),
            )
            for h in heads(c):
                notify(
                    c,
                    h["id"],
                    "registration",
                    f"New registration: {n} ({e}), requested role {r}. Review identity and role before approval.",
                )
        return good("Registration submitted. Head Nurse approval required.", "login")
    return render_template("auth.html", mode="register")


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        with DB() as c:
            u = c.one(
                "SELECT * FROM users WHERE username=?",
                (request.form.get("username", "").lower(),),
            )
            if u:
                c.execute("UPDATE users SET reset_requested=1 WHERE id=?", (u["id"],))
                for h in heads(c):
                    notify(
                        c,
                        h["id"],
                        "password_reset",
                        f'Password reset requested for {u["name"]}. Verify identity before resetting.',
                    )
        return good(
            "If the account exists, the Head Nurse will review the request.", "login"
        )
    return render_template("auth.html", mode="forgot")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@require()
def attendance():
    with DB() as c:
        u = user(c)
        rows = c.all(
            "SELECT s.*,a.checkin,a.checkout FROM shifts s LEFT JOIN attendance a ON a.shift_id=s.id WHERE s.user_id=? AND s.day>=? ORDER BY s.day DESC",
            (u["id"], (now().date() - timedelta(days=7)).isoformat()),
        )
        active = []
        for r in c.all(
            "SELECT s.*,a.checkin,a.checkout,u.name FROM shifts s JOIN users u ON u.id=s.user_id LEFT JOIN attendance a ON a.shift_id=s.id WHERE s.day>=?",
            ((now().date() - timedelta(days=1)).isoformat(),),
        ):
            start, end = window(r["day"], r["kind"])
            if (
                start <= now() <= end
                or r["checkin"]
                and not r["checkout"]
                and now() <= end + timedelta(hours=3)
            ):
                active.append(r)
        for r in rows:
            start, end = window(r["day"], r["kind"])
            r["start"] = start
            r["end"] = end
            r["can_in"] = (
                start - timedelta(minutes=15) <= now() <= end and not r["checkin"]
            )
            r["late"] = (
                parsed(r["checkin"]) > start
                if r["checkin"]
                else now() > start and not r["checkout"]
            )
            r["early"] = now() < end
            r["req"] = c.one(
                "SELECT * FROM early_requests WHERE shift_id=? ORDER BY id DESC LIMIT 1",
                (r["id"],),
            )
            r["can_out"] = bool(
                r["checkin"]
                and not r["checkout"]
                and (now() >= end or r["req"] and r["req"]["status"] == "approved")
            )
        staff = [
            {"id": r["user_id"], "name": r["name"]}
            for r in active
            if r["checkin"]
            and not r["checkout"]
            and r["user_id"] != u["id"]
            and window(r["day"], r["kind"])[0] <= now() < window(r["day"], r["kind"])[1]
        ]
        approvals = (
            c.all(
                "SELECT e.*,u.name requester_name,v.name responsible_name,s.day,s.kind FROM early_requests e JOIN users u ON u.id=e.requester JOIN users v ON v.id=e.responsible JOIN shifts s ON s.id=e.shift_id WHERE e.status='pending' ORDER BY e.id DESC"
            )
            if u["role"] in ("head", "senior")
            else []
        )
    return render_template(
        "attendance.html", rows=rows, active=active, staff=staff, approvals=approvals
    )


@app.post("/attendance/<int:sid>/<action>")
@require()
def attend(sid, action):
    with DB() as c:
        c.lock()
        s = c.one(
            "SELECT * FROM shifts WHERE id=? AND user_id=?", (sid, session["uid"])
        )
        if not s:
            return bad("This is not your assigned duty.", "attendance")
        start, end = window(s["day"], s["kind"])
        a = c.one("SELECT * FROM attendance WHERE shift_id=?", (sid,))
        if action == "in":
            if a or not start - timedelta(minutes=15) <= now() <= end:
                return bad(
                    "Check-in is only available from 15 minutes before duty until duty ends.",
                    "attendance",
                )
            c.insert(
                "INSERT INTO attendance(shift_id,checkin) VALUES(?,?)", (sid, stamp())
            )
        elif action == "out":
            if not a or a["checkout"]:
                return bad("Check in first or already checked out.", "attendance")
            if now() < end:
                approval = c.one(
                    "SELECT * FROM early_requests WHERE shift_id=? AND status='approved' ORDER BY id DESC LIMIT 1",
                    (sid,),
                )
                if not approval:
                    return bad(
                        "Early checkout requires approved handover.", "attendance"
                    )
                cover = c.all(
                    "SELECT s.*,a.checkin,a.checkout FROM shifts s JOIN attendance a ON a.shift_id=s.id WHERE s.user_id=? AND a.checkout IS NULL AND a.checkin IS NOT NULL",
                    (approval["responsible"],),
                )
                if not any(
                    window(x["day"], x["kind"])[0]
                    <= now()
                    < window(x["day"], x["kind"])[1]
                    for x in cover
                ):
                    return bad(
                        "Responsible nurse is no longer on duty. Contact your Head Nurse.",
                        "attendance",
                    )
            c.execute(
                "UPDATE attendance SET checkout=? WHERE shift_id=?", (stamp(), sid)
            )
        else:
            abort(400)
        u = user(c)
        for h in heads(c):
            notify(
                c,
                h["id"],
                "attendance",
                f'{u["name"]} checked {action} for {s["kind"]} duty at {now().strftime("%I:%M %p")}.',
            )
        audit(c, "check_" + action, sid)
    return good("Attendance saved.", "attendance")


@app.post("/early/<int:sid>")
@require()
def early(sid):
    with DB() as c:
        c.lock()
        s = c.one(
            "SELECT * FROM shifts WHERE id=? AND user_id=?", (sid, session["uid"])
        )
        a = c.one("SELECT * FROM attendance WHERE shift_id=?", (sid,))
        responsible = request.form.get("responsible")
        reason = request.form.get("reason", "").strip()
        if (
            not s
            or not a
            or a["checkout"]
            or now() >= window(s["day"], s["kind"])[1]
            or not reason
        ):
            return bad("An active duty and reason are required.", "attendance")
        if not c.one(
            "SELECT id FROM users WHERE id=? AND active=1 AND id<>?",
            (responsible, session["uid"]),
        ):
            return bad("Choose another active responsible nurse.", "attendance")
        cover = c.all(
            "SELECT s.*,a.checkin,a.checkout FROM shifts s JOIN attendance a ON a.shift_id=s.id WHERE s.user_id=? AND a.checkout IS NULL AND a.checkin IS NOT NULL",
            (responsible,),
        )
        if not any(
            window(x["day"], x["kind"])[0] <= now() < window(x["day"], x["kind"])[1]
            for x in cover
        ):
            return bad(
                "Responsible nurse must be currently checked in and on duty.",
                "attendance",
            )
        if c.one(
            "SELECT id FROM early_requests WHERE shift_id=? AND status IN ('pending','approved')",
            (sid,),
        ):
            return bad("A request already exists.", "attendance")
        c.insert(
            "INSERT INTO early_requests(shift_id,requester,responsible,reason,created) VALUES(?,?,?,?,?)",
            (sid, session["uid"], responsible, reason, stamp()),
        )
        for h in c.all(
            "SELECT id FROM users WHERE role IN ('head','senior') AND active=1 AND id<>?",
            (session["uid"],),
        ):
            notify(
                c,
                h["id"],
                "early_checkout",
                f'{user(c)["name"]} requests early checkout. Review the responsible nurse and reason in NurseCare.',
            )
        audit(c, "early_requested", sid)
    return good("Early checkout request sent for approval.", "attendance")


@app.post("/early-review/<int:rid>")
@require("head", "senior")
def early_review(rid):
    status = request.form.get("status")
    if status not in ("approved", "rejected"):
        abort(400)
    with DB() as c:
        c.lock()
        r = c.one(
            "SELECT * FROM early_requests WHERE id=? AND status=?", (rid, "pending")
        )
        if not r or r["requester"] == session["uid"]:
            return bad(
                "Cannot review your own request or a closed request.", "attendance"
            )
        if status == "approved":
            cover = c.all(
                "SELECT s.*,a.checkin,a.checkout FROM shifts s JOIN attendance a ON a.shift_id=s.id WHERE s.user_id=? AND a.checkout IS NULL AND a.checkin IS NOT NULL",
                (r["responsible"],),
            )
            if not any(
                window(x["day"], x["kind"])[0] <= now() < window(x["day"], x["kind"])[1]
                for x in cover
            ):
                return bad(
                    "Responsible nurse must still be checked in and on duty.",
                    "attendance",
                )
        c.execute(
            "UPDATE early_requests SET status=?,approved_by=?,reviewed=? WHERE id=?",
            (status, session["uid"], stamp(), rid),
        )
        notify(
            c,
            r["requester"],
            "early_checkout",
            f"Your early checkout request was {status}.",
        )
        audit(c, "early_" + status, rid)
    return good("Request reviewed.", "attendance")


@app.route("/roster", methods=["GET", "POST"])
@require()
def roster():
    with DB() as c:
        if request.method == "POST":
            if user(c)["role"] != "head":
                abort(403)
            c.lock()
            f = request.form
            uid = f.get("uid")
            d = f.get("day")
            kind = f.get("kind")
            try:
                start, end = window(d, kind)
            except Exception:
                return bad("Invalid date or duty.", "roster")
            target = c.one("SELECT * FROM users WHERE id=? AND active=1", (uid,))
            if not target:
                return bad("Select an active staff member.", "roster")
            old = c.one("SELECT * FROM shifts WHERE user_id=? AND day=?", (uid, d))
            for r in c.all("SELECT * FROM shifts WHERE user_id=?", (uid,)):
                if old and r["id"] == old["id"]:
                    continue
                x, y = window(r["day"], r["kind"])
                if start < y and x < end:
                    return bad("Overlapping duty exists.", "roster")
            if c.one(
                "SELECT id FROM leaves WHERE user_id=? AND status='approved' AND start<=? AND end_date>=?",
                (uid, end.date().isoformat(), d),
            ):
                return bad("Approved leave overlaps duty.", "roster")
            if old:
                if c.one("SELECT id FROM attendance WHERE shift_id=?", (old["id"],)):
                    return bad("Cannot change attended duty.", "roster")
                c.execute("UPDATE shifts SET kind=? WHERE id=?", (kind, old["id"]))
                event = "updated"
            else:
                c.insert(
                    "INSERT INTO shifts(user_id,day,kind) VALUES(?,?,?)", (uid, d, kind)
                )
                event = "assigned"
            notify(
                c,
                uid,
                "roster_" + event,
                f'Hello {target["name"]}, your duty was {event}.\nDate: {d}\nShift: {kind.replace("_"," ").title()}\nTime: {start.strftime("%I:%M %p")} to {end.strftime("%I:%M %p")}'
                + (" next day" if end.date() != start.date() else "")
                + ". Please check in/out.",
            )
            audit(c, "roster_" + event, uid)
            return good("Duty saved. WhatsApp message is ready in Messages.", "roster")
        staff = c.all("SELECT id,name,role FROM users WHERE active=1 ORDER BY name")
        rows = c.all(
            "SELECT s.*,u.name,a.checkin,a.checkout FROM shifts s JOIN users u ON u.id=s.user_id LEFT JOIN attendance a ON a.shift_id=s.id WHERE s.day>=? ORDER BY s.day,s.id",
            ((now().date() - timedelta(days=7)).isoformat(),),
        )
    return render_template("roster.html", staff=staff, rows=rows)


@app.route("/leave", methods=["GET", "POST"])
@require()
def leave():
    with DB() as c:
        if request.method == "POST":
            f = request.form
            a = f.get("start")
            b = f.get("end")
            reason = f.get("reason", "").strip()
            kind = f.get("type")
            try:
                assert datetime.fromisoformat(a) <= datetime.fromisoformat(b) and reason
            except Exception:
                return bad("Valid dates and reason required.", "leave")
            c.insert(
                "INSERT INTO leaves(user_id,start,end_date,type,reason) VALUES(?,?,?,?,?)",
                (session["uid"], a, b, kind, reason),
            )
            u = user(c)
            for h in heads(c):
                notify(
                    c,
                    h["id"],
                    "leave_request",
                    f'Leave request: {u["name"]}\nEmployee ID: {u["employee_id"]}\nType: {kind}\nFrom: {a}\nTo: {b}\nReason available in NurseCare.',
                )
                audit(c, "leave_request", a)
            return good("Leave request saved.", "leave")
        rows = (
            c.all(
                "SELECT l.*,u.name FROM leaves l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC"
            )
            if user(c)["role"] == "head"
            else c.all(
                "SELECT l.*,u.name FROM leaves l JOIN users u ON u.id=l.user_id WHERE l.user_id=? ORDER BY l.id DESC",
                (session["uid"],),
            )
        )
    return render_template("leave.html", rows=rows)


@app.post("/leave/<int:lid>")
@require("head")
def leave_review(lid):
    status = request.form.get("status")
    if status not in ("approved", "rejected"):
        abort(400)
    with DB() as c:
        c.lock()
        l = c.one("SELECT * FROM leaves WHERE id=? AND status='pending'", (lid,))
        if not l:
            return bad("Request is closed.", "leave")
        if status == "approved" and c.one(
            "SELECT id FROM shifts WHERE user_id=? AND day BETWEEN ? AND ?",
            (l["user_id"], l["start"], l["end_date"]),
        ):
            return bad("Existing duties overlap this leave.", "leave")
        c.execute("UPDATE leaves SET status=? WHERE id=?", (status, lid))
        notify(
            c,
            l["user_id"],
            "leave_decision",
            f'Your leave {l["start"]} to {l["end_date"]} was {status}.',
        )
        audit(c, "leave_" + status, lid)
    return good("Leave reviewed.", "leave")


@app.route("/drugs", methods=["GET", "POST"])
@require()
def drugs():
    with DB() as c:
        if request.method == "POST":
            if user(c)["role"] not in ("head", "senior"):
                abort(403)
            c.lock()
            f = request.form
            action = f.get("action")
            try:
                qty = int(f.get("qty", ""))
                assert qty > 0
            except Exception:
                return bad("Enter a positive whole quantity.", "drugs")
            if action == "new":
                name = f.get("name", "").strip()
                unit = f.get("unit", "").strip()
                try:
                    minimum = int(f.get("minimum", ""))
                    assert minimum >= 0 and name and unit
                except Exception:
                    return bad("Enter valid drug name, unit and minimum.", "drugs")
                if c.one("SELECT id FROM drugs WHERE lower(name)=lower(?)", (name,)):
                    return bad(
                        "Drug already exists. Use Receive stock instead.", "drugs"
                    )
                did = c.insert(
                    "INSERT INTO drugs(name,unit,qty,minimum) VALUES(?,?,?,?)",
                    (name, unit, qty, minimum),
                )
                delta = qty
                reason = "Opening stock"
                balance = qty
            elif action in ("receive", "issue", "damaged", "expired"):
                d = c.one("SELECT * FROM drugs WHERE id=?", (f.get("drug_id"),))
                reason = f.get("reason", "").strip()
                if not d or not reason:
                    return bad("Select a drug and enter a reason.", "drugs")
                did = d["id"]
                name = d["name"]
                unit = d["unit"]
                delta = qty if action == "receive" else -qty
                balance = d["qty"] + delta
                if balance < 0:
                    return bad("Not enough stock. No change saved.", "drugs")
                c.execute("UPDATE drugs SET qty=? WHERE id=?", (balance, did))
                reason = action.upper() + ": " + reason
            else:
                abort(400)
            c.insert(
                "INSERT INTO movements(drug_id,delta,reason,actor,created) VALUES(?,?,?,?,?)",
                (did, delta, reason, session["uid"], stamp()),
            )
            for r in c.all(
                "SELECT id FROM users WHERE role IN ('head','senior') AND active=1"
            ):
                notify(
                    c,
                    r["id"],
                    "drug_stock",
                    f"{name}: {reason}. Quantity: {abs(delta)} {unit}. Available stock: {balance} {unit}.",
                )
            audit(c, "drug_" + action, did)
            return good("Stock transaction saved.", "drugs")
        rows = c.all("SELECT * FROM drugs ORDER BY name")
        moves = c.all(
            "SELECT m.*,d.name drug,u.name nurse FROM movements m JOIN drugs d ON d.id=m.drug_id JOIN users u ON u.id=m.actor ORDER BY m.id DESC LIMIT 30"
        )
    return render_template("drugs.html", rows=rows, moves=moves)


@app.route("/beds", methods=["GET", "POST"])
@require()
def beds():
    with DB() as c:
        if request.method == "POST":
            if user(c)["role"] not in ("head", "senior"):
                abort(403)
            c.lock()
            f = request.form
            act = f.get("action")
            if act == "count":
                if user(c)["role"] != "head":
                    abort(403)
                try:
                    target = int(f.get("count"))
                    assert 1 <= target <= 500
                except Exception:
                    return bad("Bed count must be 1 to 500.", "beds")
                rows = c.all("SELECT * FROM beds WHERE enabled=1 ORDER BY id DESC")
                diff = target - len(rows)
                if diff < 0:
                    free = [
                        b
                        for b in rows
                        if not c.one(
                            "SELECT id FROM patients WHERE bed_id=? AND active=1",
                            (b["id"],),
                        )
                    ]
                    if len(free) < -diff:
                        return bad("Cannot reduce occupied beds.", "beds")
                    for b in free[:-diff]:
                        c.execute("UPDATE beds SET enabled=0 WHERE id=?", (b["id"],))
                elif diff > 0:
                    disabled = c.all("SELECT * FROM beds WHERE enabled=0 ORDER BY id")
                    n = min(diff, len(disabled))
                    for b in disabled[:n]:
                        c.execute("UPDATE beds SET enabled=1 WHERE id=?", (b["id"],))
                    for _ in range(diff - n):
                        k = c.one("SELECT COALESCE(MAX(id),0) n FROM beds")["n"] + 1
                        c.insert(
                            "INSERT INTO beds(code,enabled) VALUES(?,1)",
                            (f"W22-{k:03d}",),
                        )
                audit(c, "bed_count", target)
                return good("Bed count updated.", "beds")
            bid = f.get("bed_id") or None
            if (
                act in ("admit", "move")
                and bid
                and (
                    not c.one("SELECT id FROM beds WHERE id=? AND enabled=1", (bid,))
                    or c.one(
                        "SELECT id FROM patients WHERE bed_id=? AND active=1", (bid,)
                    )
                )
            ):
                return bad("Bed is unavailable.", "beds")
            if act == "admit":
                name = f.get("name", "").strip()
                ref = f.get("ref", "").strip()
                if (
                    not name
                    or not ref
                    or c.one("SELECT id FROM patients WHERE ref=?", (ref,))
                ):
                    return bad("Name and unique hospital reference required.", "beds")
                c.insert(
                    "INSERT INTO patients(name,ref,history,emergency,bed_id,active) VALUES(?,?,?,?,?,1)",
                    (name, ref, f.get("history", ""), f.get("emergency", ""), bid),
                )
                audit(c, "patient_admitted", ref)
            elif act in ("move", "discharge"):
                p = c.one(
                    "SELECT p.*,b.code bed FROM patients p LEFT JOIN beds b ON b.id=p.bed_id WHERE p.id=? AND p.active=1",
                    (f.get("patient_id"),),
                )
                if not p:
                    return bad("Patient is discharged or not found.", "beds")
                if act == "move":
                    c.execute("UPDATE patients SET bed_id=? WHERE id=?", (bid, p["id"]))
                    audit(c, "bed_transfer", p["id"])
                else:
                    c.execute(
                        "UPDATE patients SET active=0,discharged_at=?,last_bed=?,bed_id=NULL WHERE id=?",
                        (stamp(), p["bed"], p["id"]),
                    )
                    audit(c, "patient_discharged", p["id"])
            else:
                abort(400)
            return good("Patient / bed saved.", "beds")
        rows = c.all(
            "SELECT b.*,p.name patient FROM beds b LEFT JOIN patients p ON p.bed_id=b.id AND p.active=1 WHERE b.enabled=1 ORDER BY b.id"
        )
        patients = c.all(
            "SELECT p.*,b.code bed FROM patients p LEFT JOIN beds b ON b.id=p.bed_id ORDER BY p.active DESC,p.id DESC"
        )
    return render_template(
        "beds.html",
        rows=rows,
        patients=patients,
        free=[r for r in rows if not r["patient"]],
    )


@app.route("/handover", methods=["GET", "POST"])
@require()
def handover():
    with DB() as c:
        if request.method == "POST":
            c.lock()
            f = request.form
            p = c.one(
                "SELECT * FROM patients WHERE id=? AND active=1", (f.get("patient_id"),)
            )
            r = c.one(
                "SELECT * FROM users WHERE id=? AND active=1 AND id<>?",
                (f.get("recipient"), session["uid"]),
            )
            body = f.get("body", "").strip()
            kind = f.get("kind")
            if not p or not r or not body or kind not in ("handover", "emergency"):
                return bad(
                    "Choose active patient, receiving nurse and note.", "handover"
                )
            c.insert(
                "INSERT INTO notes(patient_id,author,recipient,kind,body,created) VALUES(?,?,?,?,?,?)",
                (p["id"], session["uid"], r["id"], kind, body, stamp()),
            )
            notify(
                c,
                r["id"],
                "handover",
                ("URGENT: " if kind == "emergency" else "")
                + "A nursing handover has been assigned to you. Open NurseCare to read the note.",
            )
            audit(c, "handover_created", p["id"])
            return good("Handover submitted to " + r["name"] + ".", "handover")
        patients = c.all(
            "SELECT id,name,ref FROM patients WHERE active=1 ORDER BY name"
        )
        staff = c.all(
            "SELECT id,name FROM users WHERE active=1 AND id<>? ORDER BY name",
            (session["uid"],),
        )
        notes = c.all(
            "SELECT n.*,p.name patient,p.active,u.name author_name,v.name recipient_name FROM notes n JOIN patients p ON p.id=n.patient_id JOIN users u ON u.id=n.author LEFT JOIN users v ON v.id=n.recipient ORDER BY n.id DESC"
        )
    return render_template("handover.html", patients=patients, staff=staff, notes=notes)


@app.post("/ack/<int:nid>")
@require()
def ack(nid):
    with DB() as c:
        c.lock()
        n = c.one(
            "SELECT n.*,p.active FROM notes n JOIN patients p ON p.id=n.patient_id WHERE n.id=? AND n.recipient=?",
            (nid, session["uid"]),
        )
        if not n or not n["active"] or n["acknowledged"]:
            return bad("Note cannot be changed.", "handover")
        c.execute("UPDATE notes SET acknowledged=? WHERE id=?", (stamp(), nid))
        audit(c, "handover_ack", nid)
    return good("Handover acknowledged.", "handover")


@app.get("/messages")
@require()
def messages():
    with DB() as c:
        u = user(c)
        q = "SELECT n.*,r.name recipient_name,r.phone,s.name sender_name FROM notifications n JOIN users r ON r.id=n.recipient LEFT JOIN users s ON s.id=n.sender"
        rows = (
            c.all(q + " ORDER BY n.id DESC LIMIT 200")
            if u["role"] == "head"
            else c.all(
                q + " WHERE n.recipient=? OR n.sender=? ORDER BY n.id DESC LIMIT 200",
                (u["id"], u["id"]),
            )
        )
    return render_template("messages.html", rows=rows)


@app.route("/staff", methods=["GET", "POST"])
@require("head")
def staff():
    with DB() as c:
        if request.method == "POST":
            f = request.form
            uid = f.get("uid")
            act = f.get("action")
            u = c.one("SELECT * FROM users WHERE id=?", (uid,))
            if not u:
                return bad("Staff not found.", "staff")
            if act == "approve":
                role = f.get("role")
                if role not in ("nurse", "senior") or u["role"] == "head":
                    abort(400)
                c.execute("UPDATE users SET active=1,role=? WHERE id=?", (role, uid))
                notify(c, uid, "approved", "Your NurseCare account has been approved.")
            elif act == "disable" and u["role"] != "head":
                c.execute("UPDATE users SET active=0 WHERE id=?", (uid,))
            elif act == "phone":
                ph = f.get("phone", "")
                if not ph.startswith("+") or not ph[1:].isdigit():
                    return bad("Enter international number.", "staff")
                c.execute("UPDATE users SET phone=? WHERE id=?", (ph, uid))
            elif act == "reset":
                p = f.get("password", "")
                if len(p) < 10:
                    return bad("Minimum 10 characters.", "staff")
                c.execute(
                    "UPDATE users SET password=?,reset_requested=0 WHERE id=?",
                    (hashpw(p), uid),
                )
            else:
                abort(400)
            audit(c, "staff_" + act, uid)
            return good("Staff account updated.", "staff")
        rows = c.all(
            "SELECT id,name,employee_id,username,phone,role,active,reset_requested FROM users ORDER BY name"
        )
    return render_template("staff.html", rows=rows)


@app.get("/dashboard")
@require()
def dashboard():
    with DB() as c:
        data = dict(
            staff=c.one("SELECT COUNT(*) n FROM users WHERE active=1")["n"],
            beds=c.one("SELECT COUNT(*) n FROM beds WHERE enabled=1")["n"],
            occupied=c.one(
                "SELECT COUNT(*) n FROM patients WHERE active=1 AND bed_id IS NOT NULL"
            )["n"],
            low=c.one("SELECT COUNT(*) n FROM drugs WHERE qty<=minimum")["n"],
            leaves=c.one("SELECT COUNT(*) n FROM leaves WHERE status='pending'")["n"],
        )
    return render_template("dashboard.html", data=data)


def report():
    with DB() as c:
        c.lock()
        if now().hour < 18 or c.one("SELECT day FROM reports WHERE day=?", (today(),)):
            return
        rows = c.all("SELECT * FROM drugs WHERE qty<=minimum ORDER BY name")
        msg = "Daily 6 PM drug shortage report:\n" + (
            "\n".join(
                f'{d["name"]}: {d["qty"]} {d["unit"]} available; minimum {d["minimum"]}'
                for d in rows
            )
            if rows
            else "No low-stock items."
        )
        for h in heads(c):
            notify(c, h["id"], "daily_stock_report", msg)
        c.execute("INSERT INTO reports(day,created) VALUES(?,?)", (today(), stamp()))


def scheduler():
    while True:
        try:
            report()
        except Exception:
            app.logger.exception("Daily report generation failed")
        time.sleep(30)


@app.get("/sw.js")
def sw():
    return send_from_directory("static", "sw.js", mimetype="application/javascript")


init()
with DB() as c:
    if not c.one("SELECT id FROM users LIMIT 1"):
        for n, e, u, r in [
            ("Ward Head", "HEAD001", "head", "head"),
            ("Senior Nurse Demo", "SN001", "senior", "senior"),
            ("Nurse Demo", "N001", "nurse", "nurse"),
        ]:
            c.insert(
                "INSERT INTO users(name,employee_id,username,phone,password,role,active) VALUES(?,?,?,?,?,?,1)",
                (n, e, u, "", hashpw("Demo123!"), r),
            )
        for i in range(1, 13):
            c.insert("INSERT INTO beds(code,enabled) VALUES(?,1)", (f"W22-{i:03d}",))
if __name__ == "__main__":
    threading.Thread(target=scheduler, daemon=True).start()
    app.run(
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=False,
    )
