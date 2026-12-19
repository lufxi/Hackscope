import threading
from datetime import datetime, timedelta
from flask import (Blueprint, render_template, request, redirect, url_for, flash, abort,
                   jsonify, current_app, send_file)
from flask_login import login_required, current_user
from auth.decorators import role_required
from extensions import db
from models import Scan, SEVERITIES
from modules import MODULES
from scans.runner import run_scan
from services.audit import log_action
from services.report import build_report
from services.risk import ORDER
from services.validators import validate_target, ValidationError

bp = Blueprint("scans", __name__, url_prefix="/scans")


def _get_scan(scan_id):
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        abort(404)
    if not current_user.is_admin and scan.user_id != current_user.id:
        abort(403)
    return scan


@bp.route("/new", methods=["GET", "POST"])
@login_required
def new():
    mods = [{"key": k, "label": m.label, "desc": m.description} for k, m in MODULES.items()]
    if request.method == "POST":
        selected = [m for m in request.form.getlist("modules") if m in MODULES]
        target = request.form.get("target", "")
        if not request.form.get("authorized"):
            flash("You must confirm that you have permission to test this target.", "danger")
        elif not selected:
            flash("Select at least one assessment module.", "danger")
        else:
            cfg = current_app.config
            hour_ago = datetime.utcnow() - timedelta(hours=1)
            recent = Scan.query.filter(Scan.user_id == current_user.id, Scan.started_at >= hour_ago).count()
            running = Scan.query.filter_by(status="running").count()
            if recent >= cfg["SCAN_LIMIT_PER_HOUR"]:
                flash(f"Rate limit reached: {cfg['SCAN_LIMIT_PER_HOUR']} scans per hour.", "warning")
            elif running >= cfg["MAX_RUNNING_SCANS"]:
                flash("The server is busy with other scans. Try again in a minute.", "warning")
            else:
                try:
                    host = validate_target(target, allow_private=cfg["LAB_MODE"] and current_user.is_admin)
                except ValidationError as e:
                    flash(str(e), "danger")
                    return render_template("scans/new.html", modules=mods, target=target, selected=selected), 400
                order = [k for k in MODULES if k in selected]
                scan = Scan(user_id=current_user.id, target=host, modules=",".join(order))
                db.session.add(scan)
                db.session.commit()
                log_action("scan_started", f"scan={scan.id} target={host} authorization_confirmed=yes")
                threading.Thread(target=run_scan, args=(current_app._get_current_object(), scan.id, order),
                                 daemon=True).start()
                return redirect(url_for("scans.detail", scan_id=scan.id))
        return render_template("scans/new.html", modules=mods, target=target, selected=selected), 400
    return render_template("scans/new.html", modules=mods, target="", selected=list(MODULES))


@bp.route("/<int:scan_id>")
@login_required
def detail(scan_id):
    scan = _get_scan(scan_id)
    findings = sorted(scan.findings, key=lambda f: (ORDER.get(f.severity, 9), f.module, f.title))
    labels = {k: m.label for k, m in MODULES.items()}
    return render_template("scans/detail.html", scan=scan, findings=findings, counts=scan.severity_counts(),
                           labels=labels, SEVERITIES=SEVERITIES)


@bp.route("/<int:scan_id>/status")
@login_required
def status(scan_id):
    scan = _get_scan(scan_id)
    return jsonify(status=scan.status, progress=scan.progress or 0)


@bp.route("/history")
@login_required
def history():
    q = Scan.query
    if not current_user.is_admin:
        q = q.filter_by(user_id=current_user.id)
    term = request.args.get("q", "").strip()[:100]
    level = request.args.get("level", "")
    if term:
        q = q.filter(Scan.target.like(f"%{term}%"))
    if level in SEVERITIES:
        q = q.filter_by(risk_level=level)
    page = db.paginate(q.order_by(Scan.started_at.desc()), page=request.args.get("page", 1, type=int),
                       per_page=10, error_out=False)
    return render_template("scans/history.html", page=page, term=term, level=level, SEVERITIES=SEVERITIES)


@bp.route("/compare")
@login_required
def compare():
    ids = request.args.getlist("ids", type=int)
    if len(set(ids)) != 2:
        flash("Select exactly two scans to compare.", "warning")
        return redirect(url_for("scans.history"))
    a, b = sorted((_get_scan(i) for i in set(ids)), key=lambda s: s.started_at)
    if a.target != b.target:
        flash("Only scans of the same target can be compared.", "warning")
        return redirect(url_for("scans.history"))
    if a.status != "completed" or b.status != "completed":
        flash("Both scans must be completed.", "warning")
        return redirect(url_for("scans.history"))
    ka = {(f.module, f.title): f for f in a.findings}
    kb = {(f.module, f.title): f for f in b.findings}
    srt = lambda items: sorted(items, key=lambda f: (ORDER.get(f.severity, 9), f.title))
    return render_template("scans/compare.html", a=a, b=b,
                           new=srt(kb[k] for k in kb.keys() - ka.keys()),
                           resolved=srt(ka[k] for k in ka.keys() - kb.keys()),
                           unchanged=srt(kb[k] for k in kb.keys() & ka.keys()),
                           delta=b.risk_score - a.risk_score)


@bp.route("/<int:scan_id>/report.pdf")
@login_required
def report(scan_id):
    scan = _get_scan(scan_id)
    if scan.status != "completed":
        flash("The report is available once the scan has completed.", "warning")
        return redirect(url_for("scans.detail", scan_id=scan.id))
    log_action("report_downloaded", f"scan={scan.id}")
    return send_file(build_report(scan), mimetype="application/pdf", as_attachment=True,
                     download_name=f"hackscope_{scan.target}_{scan.id}.pdf")


@bp.route("/<int:scan_id>/delete", methods=["POST"])
@role_required("admin")
def delete(scan_id):
    scan = _get_scan(scan_id)
    log_action("scan_deleted", f"scan={scan.id} target={scan.target}")
    db.session.delete(scan)
    db.session.commit()
    flash("Scan deleted.", "info")
    return redirect(url_for("scans.history"))
