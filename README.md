# HackScope - All-in-One Ethical Hacking Toolkit

A Flask web application that runs **non-intrusive security assessments** against domains you own or are authorised to test,
classifies findings, scores risk, tracks history and produces PDF reports.

## Features
- Registration / login (Flask-Login, Werkzeug password hashing), roles: **admin** and **analyst**
- 7 independent modules: HTTP headers, SSL/TLS, port scanner, DNS analyzer, sensitive files, cookies, subdomain finder
- Automated background scanning with live progress
- Severity classification (Critical / High / Medium / Low) and 0-100 risk score
- Scan history with filters, and **comparison** of two scans (new / resolved / unchanged)
- Chart.js dashboard (severity doughnut, risk trend, findings per module)
- ReportLab PDF report
- Secure design: SQLAlchemy ORM (parameterised queries), CSRF protection, input validation, SSRF guard,
  permission checkbox + audit log, rate limiting, login throttling, security headers, error pages, file logging

## Run locally (Windows / VS Code)
```bash
python -m venv venv
venv\Scripts\activate            # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
copy .env.example .env           # macOS/Linux: cp .env.example .env
python app.py
```
Open **http://127.0.0.1:5000** in Microsoft Edge. The first account you register becomes the **admin**.
With no `DATABASE_URL` set the app uses a local SQLite file; to use MySQL see below.

## MySQL setup
```sql
CREATE DATABASE hackscope CHARACTER SET utf8mb4;
CREATE USER 'hackscope_user'@'localhost' IDENTIFIED BY 'StrongPassword';
GRANT ALL ON hackscope.* TO 'hackscope_user'@'localhost';
```
Then set in `.env`: `DATABASE_URL=mysql+pymysql://hackscope_user:StrongPassword@localhost:3306/hackscope?charset=utf8mb4`
Tables are created automatically on first start.

## Upload to GitHub
```bash
git init
git add .
git commit -m "HackScope initial commit"
git branch -M main
git remote add origin https://github.com/<your-username>/hackscope.git
git push -u origin main
```
`.env` and the database file are in `.gitignore`, so no secrets are uploaded.

## Free hosting (to open it from any browser, including Edge)
**PythonAnywhere (free, includes a MySQL database)** - recommended for this project:
1. Create a free account, open a *Bash console*, then `git clone` your GitHub repo.
2. `python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt`
3. *Databases* tab: create a MySQL database; put its details in a `.env` file as `DATABASE_URL`, plus a random `SECRET_KEY`.
4. *Web* tab: add a new Flask app (manual config), point the WSGI file to `from app import create_app; application = create_app()`.
   Set the virtualenv path and reload.

Note: free PythonAnywhere accounts can only make outbound connections to an allow-listed set of sites, so scans of
arbitrary domains may be blocked there. Run scans from your own PC for full functionality. Render and Azure App
Service (F1) free tiers also work (start command: `gunicorn wsgi:app --workers 1 --threads 8`) using SQLite or an external MySQL.

## Tests
```bash
python -m unittest discover -s tests -t .
```

## Legal
Only scan systems you own or have written permission to test. Unauthorised scanning may be illegal.
Private/localhost targets are blocked unless `LAB_MODE=true` and the user is an admin.
