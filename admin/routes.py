from flask import Blueprint, render_template, request, redirect, url_for, flash, abort
from flask_login import current_user
from auth.decorators import role_required
from extensions import db
from models import User, Scan, AuditLog
from services.audit import log_action

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/users")
@role_required("admin")
def users():
    rows = [(u, u.scans.count()) for u in User.query.order_by(User.created_at).all()]
    return render_template("admin/users.html", rows=rows)


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@role_required("admin")
def set_role(user_id):
    user = db.session.get(User, user_id) or abort(404)
    role = request.form.get("role")
    if role not in ("admin", "analyst"):
        abort(400)
    if user.id == current_user.id:
        flash("You cannot change your own role.", "warning")
    else:
        user.role = role
        db.session.commit()
        log_action("role_changed", f"user={user.username} role={role}")
        flash(f"{user.username} is now {role}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/delete", methods=["POST"])
@role_required("admin")
def delete_user(user_id):
    user = db.session.get(User, user_id) or abort(404)
    if user.id == current_user.id:
        flash("You cannot delete your own account.", "warning")
    else:
        log_action("user_deleted", f"user={user.username}")
        db.session.delete(user)
        db.session.commit()
        flash("User and their scans were deleted.", "info")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@role_required("admin")
def audit():
    page = db.paginate(AuditLog.query.order_by(AuditLog.created_at.desc()),
                       page=request.args.get("page", 1, type=int), per_page=25, error_out=False)
    return render_template("admin/audit.html", page=page)
