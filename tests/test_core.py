import unittest
from app import create_app
from config import TestConfig
from extensions import db
from models import User, Scan, Finding
from modules.base import Finding as F
from services.risk import risk_score
from services.validators import validate_target, ValidationError, normalize_target


class RiskTests(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(risk_score([]), (0, "Low"))
        self.assertEqual(risk_score([F("m", "t", "Critical", "", "")] * 4)[1], "Critical")
        self.assertEqual(risk_score([F("m", "t", "Low", "", "")] * 100)[0], 100)


class ValidatorTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_target("HTTPS://Example.com:8080/path?x=1"), "example.com")

    def test_blocks_private(self):
        for bad in ("127.0.0.1", "192.168.1.1", "10.0.0.5", "169.254.169.254", "localhost"):
            with self.assertRaises(ValidationError):
                validate_target(bad)

    def test_rejects_injection(self):
        for bad in ("example.com; rm -rf /", "exa mple.com", "", "a" * 300, "$(id).com"):
            with self.assertRaises(ValidationError):
                validate_target(bad)


class AppTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(TestConfig)
        self.c = self.app.test_client()

    def reg(self, name, client=None):
        return (client or self.c).post("/register", data={"username": name, "email": f"{name}@x.com",
                                                          "password": "Passw0rd!", "confirm": "Passw0rd!"})

    def login(self, name, client=None):
        return (client or self.c).post("/login", data={"username": name, "password": "Passw0rd!"})

    def test_roles_and_access(self):
        self.reg("admin1"); self.reg("bob")
        with self.app.app_context():
            self.assertEqual(User.query.filter_by(username="admin1").first().role, "admin")
            self.assertEqual(User.query.filter_by(username="bob").first().role, "analyst")
        self.login("bob")
        self.assertEqual(self.c.get("/admin/users").status_code, 403)
        self.assertEqual(self.c.get("/scans/999").status_code, 404)

    def test_login_required_and_bad_login(self):
        self.assertEqual(self.c.get("/").status_code, 302)
        self.reg("alice")
        self.assertEqual(self.c.post("/login", data={"username": "alice", "password": "wrong"}).status_code, 401)

    def test_weak_password_rejected(self):
        r = self.c.post("/register", data={"username": "u1", "email": "u@x.com", "password": "abc", "confirm": "abc"})
        self.assertEqual(r.status_code, 400)

    def test_compare_and_report(self):
        self.reg("admin1"); self.login("admin1")
        with self.app.app_context():
            uid = User.query.first().id
            a = Scan(user_id=uid, target="example.com", status="completed", risk_score=20, risk_level="Low")
            b = Scan(user_id=uid, target="example.com", status="completed", risk_score=8, risk_level="Low")
            db.session.add_all([a, b]); db.session.flush()
            db.session.add_all([Finding(scan_id=a.id, module="headers", title="Old", severity="High"),
                                Finding(scan_id=b.id, module="headers", title="New", severity="Low")])
            db.session.commit(); ia, ib = a.id, b.id
        r = self.c.get(f"/scans/compare?ids={ia}&ids={ib}")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Resolved since baseline (1)", r.data)
        pdf = self.c.get(f"/scans/{ib}/report.pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF"))
        self.assertEqual(self.c.get("/dashboard/data").status_code, 200)


if __name__ == "__main__":
    unittest.main()
