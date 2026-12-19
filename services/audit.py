from flask import request, current_app
from flask_login import current_user
from extensions import db
from models import AuditLog


def log_action(action, detail="", username=None):
    """Write an audit record (DB + log file). Never raises."""
    try:
        uid = current_user.id if getattr(current_user, "is_authenticated", False) else None
        name = username or (current_user.username if uid else None)
        db.session.add(AuditLog(user_id=uid, username=name, action=action,
                                detail=(detail or "")[:500], ip=request.remote_addr))
        db.session.commit()
        current_app.logger.info("AUDIT user=%s action=%s detail=%s", name, action, detail)
    except Exception:
        db.session.rollback()
