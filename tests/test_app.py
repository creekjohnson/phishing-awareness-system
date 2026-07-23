from contextlib import closing
import sqlite3

import app as app_module
from app import app


def test_home_page_loads():
    app.config["TESTING"] = True
    client = app.test_client()

    response = client.get("/")

    assert response.status_code == 200


def test_admin_requires_login():
    app.config["TESTING"] = True
    client = app.test_client()

    response = client.get("/admin", follow_redirects=False)

    assert response.status_code == 302
    assert "/admin/login" in response.headers["Location"]


def test_admin_login_with_correct_password():
    app.config["TESTING"] = True
    client = app.test_client()

    response = client.post(
        "/admin/login",
        data={"password": "admin123"},
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert "/admin" in response.headers["Location"]


def test_report_rejects_invalid_email():
    app.config["TESTING"] = True
    client = app.test_client()

    response = client.post(
        "/report",
        data={
            "sender": "not-an-email",
            "subject": "Suspicious message",
            "description": "The message requested my password.",
        },
    )

    assert response.status_code == 200
    assert b"Please enter a valid sender email address." in response.data


def test_report_rejects_missing_fields():
    app.config["TESTING"] = True
    client = app.test_client()

    response = client.post(
        "/report",
        data={
            "sender": "sender@example.com",
            "subject": "",
            "description": "",
        },
    )

    assert response.status_code == 200
    assert b"Please complete every field." in response.data


def test_admin_login_rejects_wrong_password():
    app.config["TESTING"] = True
    client = app.test_client()

    client.post(
        "/admin/login",
        data={"password": "wrong-password"},
    )

    response = client.get("/admin", follow_redirects=False)

    assert response.status_code == 302
    assert "/admin/login" in response.headers["Location"]


def test_update_status_rejects_invalid_status():
    app.config["TESTING"] = True
    client = app.test_client()

    with client.session_transaction() as session_data:
        session_data["admin_logged_in"] = True

    response = client.post(
        "/admin/update/1",
        data={"status": "Deleted"},
    )

    assert response.status_code == 400
    assert b"Invalid status" in response.data


def test_valid_report_is_saved(tmp_path, monkeypatch):
    test_database = tmp_path / "test_reports.db"

    monkeypatch.setattr(
        app_module,
        "DATABASE",
        str(test_database),
    )

    app_module.initialize_database()

    app.config["TESTING"] = True
    client = app.test_client()

    response = client.post(
        "/report",
        data={
            "sender": "suspicious@example.com",
            "subject": "Password reset request",
            "description": "The message requested my login details.",
        },
    )

    assert response.status_code == 200

    with closing(sqlite3.connect(test_database)) as connection:
        report = connection.execute(
            """
            SELECT sender, subject, description, status
            FROM reports
            """
        ).fetchone()

    assert report == (
        "suspicious@example.com",
        "Password reset request",
        "The message requested my login details.",
        "New",
    )


def test_logged_in_admin_can_view_reports(tmp_path, monkeypatch):
    test_database = tmp_path / "test_reports.db"

    monkeypatch.setattr(
        app_module,
        "DATABASE",
        str(test_database),
    )

    app_module.initialize_database()

    with closing(sqlite3.connect(test_database)) as connection:
        connection.execute(
            """
            INSERT INTO reports (sender, subject, description)
            VALUES (?, ?, ?)
            """,
            (
                "attacker@example.com",
                "Urgent account warning",
                "The email requested login credentials.",
            ),
        )
        connection.commit()

    app.config["TESTING"] = True
    client = app.test_client()

    with client.session_transaction() as session_data:
        session_data["admin_logged_in"] = True

    response = client.get("/admin")

    assert response.status_code == 200
    assert b"Urgent account warning" in response.data


def test_admin_can_update_report_status(tmp_path, monkeypatch):
    test_database = tmp_path / "test_reports.db"

    monkeypatch.setattr(
        app_module,
        "DATABASE",
        str(test_database),
    )

    app_module.initialize_database()

    with closing(sqlite3.connect(test_database)) as connection:
        cursor = connection.execute(
            """
            INSERT INTO reports (sender, subject, description)
            VALUES (?, ?, ?)
            """,
            (
                "attacker@example.com",
                "Suspicious link",
                "The message contained an unknown login link.",
            ),
        )
        report_id = cursor.lastrowid
        connection.commit()

    app.config["TESTING"] = True
    client = app.test_client()

    with client.session_transaction() as session_data:
        session_data["admin_logged_in"] = True

    response = client.post(
        f"/admin/update/{report_id}",
        data={"status": "Under Review"},
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert "updated=1" in response.headers["Location"]

    with closing(sqlite3.connect(test_database)) as connection:
        status = connection.execute(
            "SELECT status FROM reports WHERE id = ?",
            (report_id,),
        ).fetchone()[0]

    assert status == "Under Review"