from contextlib import closing

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
)
import re
import sqlite3

app = Flask(__name__)

app.secret_key = "prototype-secret-key"

DATABASE = "phishing_reports.db"
ADMIN_PASSWORD = "admin123"
ALLOWED_STATUSES = {"New", "Under Review", "Resolved"}

EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


def initialize_database():
    with closing(sqlite3.connect(DATABASE)) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL,
                subject TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'New'
            )
            """
        )
        connection.commit()
    

initialize_database()


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/training")
def training():
    return render_template("training.html")


@app.route("/report", methods=["GET", "POST"])
def report():
    if request.method == "POST":
        sender = request.form.get("sender", "").strip()
        subject = request.form.get("subject", "").strip()
        description = request.form.get("description", "").strip()

        if not re.fullmatch(EMAIL_PATTERN, sender):
            return render_template(
                "report.html",
                success=False,
                error="Please enter a valid sender email address.",
                sender=sender,
                subject=subject,
                description=description,
            )

        if not subject or not description:
            return render_template(
                "report.html",
                success=False,
                error="Please complete every field.",
                sender=sender,
                subject=subject,
                description=description,
            )

        with closing(sqlite3.connect(DATABASE)) as connection:
            connection.execute(
                """
                INSERT INTO reports (sender, subject, description)
                VALUES (?, ?, ?)
                """,
                (sender, subject, description),
            )
            connection.commit()

        return render_template(
            "report.html",
            success=True,
            error=None,
        )

    return render_template(
        "report.html",
        success=False,
        error=None,
    )


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    error = False

    if request.method == "POST":
        password = request.form.get("password", "")

        if password == ADMIN_PASSWORD:
            session["admin_logged_in"] = True
            return redirect(url_for("admin"))

        error = True

    return render_template("admin_login.html", error=error)


@app.route("/admin")
def admin():
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    with closing(sqlite3.connect(DATABASE)) as connection:
        reports = connection.execute(
            """
            SELECT id, sender, subject, description, status
            FROM reports
            ORDER BY id DESC
            """
        ).fetchall()

    updated = request.args.get("updated") == "1"

    return render_template(
        "admin.html",
        reports=reports,
        updated=updated,
    )


@app.route("/admin/update/<int:report_id>", methods=["POST"])
def update_status(report_id):
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin_login"))

    status = request.form.get("status", "")

    if status not in ALLOWED_STATUSES:
        return "Invalid status", 400

    with closing(sqlite3.connect(DATABASE)) as connection:
        connection.execute(
            """
            UPDATE reports
            SET status = ?
            WHERE id = ?
            """,
            (status, report_id),
        )
        connection.commit()

    return redirect(url_for("admin", updated=1))


@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_logged_in", None)
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True) 