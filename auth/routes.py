import time
from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy import func
from extensions import db
from models import User
from services.audit import log_action
from services.validators import USERNAME_RE, EMAIL_RE, validate_password

bp = Blueprint("auth", __name__)
_failed = {}   # ip -> [timestamps]  (simple brute-force throttle)


def _locked(ip):
    now = time.time()
    _failed[ip] = [t for t in _failed.get(ip, []) if now - t < 300]
    return len(_failed[ip]) >= 5


def _safe_next(target):
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        pw, pw2 = request.form.get("password", ""), request.form.get("confirm", "")
        error = None
        if not USERNAME_RE.match(username):
            error = "Username must be 3-32 characters: letters, numbers, underscore."
        elif not EMAIL_RE.match(email) or len(email) > 120:
            error = "Enter a valid email address."
        elif validate_password(pw):
            error = validate_password(pw)
        elif pw != pw2:
            error = "Passwords do not match."
        elif User.query.filter(func.lower(User.username) == username.lower()).first() or \
                User.query.filter_by(email=email).first():
            error = "That username or email is already registered."
        if error:
            flash(error, "danger")
            return render_template("auth/register.html", username=username, email=email), 400
        first = User.query.count() == 0
        user = User(username=username, email=email, role="admin" if first else "analyst")
        user.set_password(pw)
        db.session.add(user)
        db.session.commit()
        log_action("register", f"role={user.role}", username=username)
        flash("Account created." + (" You are the first user, so you are the administrator." if first else "") +
              " Please sign in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("auth/register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        ip = request.remote_addr
        if _locked(ip):
            flash("Too many failed attempts. Try again in 5 minutes.", "danger")
            return render_template("auth/login.html"), 429
        ident = request.form.get("username", "").strip()
        user = User.query.filter((func.lower(User.username) == ident.lower()) | (User.email == ident.lower())).first()
        if user and user.check_password(request.form.get("password", "")):
            login_user(user)
            _failed.pop(ip, None)
            log_action("login", "")
            return redirect(_safe_next(request.args.get("next")) or url_for("dashboard.index"))
        _failed.setdefault(ip, []).append(time.time())
        log_action("login_failed", f"identifier={ident[:40]}", username=ident[:32])
        flash("Invalid username or password.", "danger")
        return render_template("auth/login.html"), 401
    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    log_action("logout", "")
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))
