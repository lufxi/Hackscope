from flask import Blueprint, render_template, jsonify
from flask_login import login_required, current_user
from models import Scan, SEVERITIES
from modules import MODULES

bp = Blueprint("dashboard", __name__)


def _scans():
    q = Scan.query
    if not current_user.is_admin:
        q = q.filter_by(user_id=current_user.id)
    return q


def _latest_per_target(scans):
    latest = {}
    for s in sorted(scans, key=lambda s: s.started_at):      # oldest -> newest, newest wins
        latest[s.target] = s
    return list(latest.values())


@bp.route("/")
@login_required
def index():
    completed = _scans().filter_by(status="completed").all()
    latest = _latest_per_target(completed)
    sev = {s: 0 for s in SEVERITIES}
    for s in latest:
        for k, v in s.severity_counts().items():
            sev[k] += v
    stats = {
        "total": _scans().count(),
        "targets": len(latest),
        "avg": round(sum(s.risk_score for s in completed) / len(completed)) if completed else 0,
        "critical": sev["Critical"],
    }
    recent = _scans().order_by(Scan.started_at.desc()).limit(6).all()
    return render_template("dashboard/index.html", stats=stats, recent=recent)


@bp.route("/dashboard/data")
@login_required
def data():
    completed = _scans().filter_by(status="completed").order_by(Scan.started_at).all()
    latest = _latest_per_target(completed)
    sev = {s: 0 for s in SEVERITIES}
    mod = {}
    for s in latest:
        for k, v in s.severity_counts().items():
            sev[k] += v
        for f in s.findings:
            label = MODULES[f.module].label if f.module in MODULES else f.module
            mod[label] = mod.get(label, 0) + 1
    trend = completed[-15:]
    return jsonify(severity=sev,
                   trend={"labels": [f"#{s.id} {s.target}"[:24] for s in trend],
                          "scores": [s.risk_score for s in trend]},
                   modules={"labels": list(mod), "values": list(mod.values())})
