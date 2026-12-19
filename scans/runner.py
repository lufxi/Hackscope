from datetime import datetime
from extensions import db
from models import Scan, Finding
from modules import MODULES
from services.risk import risk_score


def run_scan(app, scan_id, module_keys):
    """Executed in a background thread. Runs each module independently and stores results."""
    with app.app_context():
        try:
            scan = db.session.get(Scan, scan_id)
            target, errors, seen = scan.target, [], set()
            for i, key in enumerate(module_keys, 1):
                module = MODULES[key](timeout=app.config["REQUEST_TIMEOUT"])
                found, err = module.safe_run(target)
                if err:
                    errors.append(err)
                for f in found:
                    if (f.module, f.title) in seen:
                        continue
                    seen.add((f.module, f.title))
                    db.session.add(Finding(scan_id=scan.id, module=f.module, title=f.title, severity=f.severity,
                                           description=f.description, recommendation=f.recommendation,
                                           evidence=f.evidence))
                scan.progress = int(i / len(module_keys) * 100)
                db.session.commit()
            db.session.refresh(scan)
            scan.risk_score, scan.risk_level = risk_score(scan.findings)
            scan.status = "completed"
            scan.notes = "\n".join(errors) or None
        except Exception as exc:  # noqa
            db.session.rollback()
            scan = db.session.get(Scan, scan_id)
            scan.status, scan.notes = "failed", f"Scan failed: {str(exc)[:300]}"
        finally:
            scan.finished_at = datetime.utcnow()
            db.session.commit()
            db.session.remove()
