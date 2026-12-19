from functools import wraps
from flask import abort
from flask_login import current_user, login_required


def role_required(role):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapper(*a, **kw):
            if current_user.role != role:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco
