import os
import logging
from logging.handlers import RotatingFileHandler
from flask import Flask, render_template
from config import Config, BASE_DIR
from extensions import db, login_manager, csrf

CSP = ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
       "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; "
       "font-src 'self' https://cdn.jsdelivr.net data:; frame-ancestors 'none'; form-action 'self'")


def create_app(config_object=Config):
    app = Flask(__name__)
    app.config.from_object(config_object)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "warning"

    from models import User, Scan

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    from auth.routes import bp as auth_bp
    from dashboard.routes import bp as dash_bp
    from scans.routes import bp as scans_bp
    from admin.routes import bp as admin_bp
    for bp in (auth_bp, dash_bp, scans_bp, admin_bp):
        app.register_blueprint(bp)

    # logging to file
    if not app.testing:
        os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)
        fh = RotatingFileHandler(os.path.join(BASE_DIR, "logs", "hackscope.log"), maxBytes=1_000_000, backupCount=3)
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        fh.setLevel(logging.INFO)
        app.logger.addHandler(fh)
        app.logger.setLevel(logging.INFO)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Content-Security-Policy"] = CSP
        return resp

    for code, title in ((403, "Access denied"), (404, "Page not found"), (500, "Something went wrong")):
        def handler(e, code=code, title=title):
            if code == 500:
                db.session.rollback()
            return render_template("errors/error.html", code=code, title=title), code
        app.register_error_handler(code, handler)

    with app.app_context():
        db.create_all()
        # scans interrupted by a restart can never finish
        stale = Scan.query.filter_by(status="running").all()
        for s in stale:
            s.status, s.notes = "failed", "Interrupted by server restart."
        if stale:
            db.session.commit()
    return app


if __name__ == "__main__":
    create_app().run(debug=os.environ.get("FLASK_DEBUG") == "1")
