"""Smoke tests untuk Cyber Security Recruitment Workspace.

Jalankan dengan:
    SOCKETIO_ASYNC_MODE=threading .venv/bin/python -m unittest discover -s tests -v

Docker tidak diperlukan untuk test ini. Test terminal memakai mode lokal
(ALLOW_INSECURE_LOCAL_TERMINAL=1) hanya untuk pengujian fungsional.
"""

import os
import re
import tempfile
import time
import unittest
from unittest.mock import patch

TMP_DIR = tempfile.mkdtemp(prefix="cyber-recruit-test-")
os.environ["DATABASE_PATH"] = os.path.join(TMP_DIR, "test.db")
os.environ["SECRET_KEY"] = "test-secret-key"
os.environ["SOCKETIO_ASYNC_MODE"] = "threading"
os.environ["ALLOW_INSECURE_LOCAL_TERMINAL"] = "1"
os.environ["ADMIN_EMAIL"] = "admin@test.local"
os.environ["ADMIN_PASSWORD"] = "AdminPass123!"

import app  # noqa: E402
import database  # noqa: E402
import terminal_manager  # noqa: E402


class WorkspaceTestCase(unittest.TestCase):
    counter = 0

    def setUp(self):
        app.app.config.update(TESTING=True)
        self.client = app.app.test_client()

    # -------------------------------------------------------------- helpers
    def csrf(self):
        with self.client.session_transaction() as sess:
            return sess.get("_csrf_token")

    def flash_text(self, response):
        return " ".join(
            re.sub(r"\s+", " ", item).strip()
            for item in re.findall(
                r'class="flash[^"]*">(.*?)</div>', response.get_data(as_text=True), re.S
            )
        )

    def register(self, email=None, password="Passw0rd!"):
        WorkspaceTestCase.counter += 1
        email = email or f"peserta{WorkspaceTestCase.counter}@test.local"
        self.client.get("/register")
        token = self.csrf()
        response = self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "name": f"Peserta {WorkspaceTestCase.counter}",
                "email": email,
                "phone": "0812345678",
                "github": "peserta",
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )
        self.assertIn("Registrasi berhasil", self.flash_text(response))
        return email, password

    def login(self, email, password):
        self.client.get("/login")
        token = self.csrf()
        return self.client.post(
            "/login",
            data={"csrf_token": token, "email": email, "password": password},
            follow_redirects=True,
        )

    def login_admin(self):
        return self.login(os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"])

    # ---------------------------------------------------------------- tests
    def test_initial_admin_requires_explicit_credentials(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(database, "DB_PATH", os.path.join(temp_dir, "test.db")):
                with patch.dict(os.environ):
                    os.environ.pop("ADMIN_EMAIL", None)
                    os.environ.pop("ADMIN_PASSWORD", None)
                    with self.assertRaisesRegex(RuntimeError, "ADMIN_EMAIL and ADMIN_PASSWORD"):
                        database.init_db()

    def test_public_pages(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/register").status_code, 200)
        self.assertEqual(self.client.get("/admin").status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_registration_login_and_quiz_scoring(self):
        email, password = self.register()
        response = self.login(email, password)
        self.assertIn("Halo,", response.get_data(as_text=True))

        quiz_page = self.client.get("/quiz")
        self.assertEqual(quiz_page.status_code, 200)
        self.assertNotIn("answer_index", quiz_page.get_data(as_text=True))

        answers = {"csrf_token": self.csrf()}
        for question in app.QUESTIONS:
            answers[f"q_{question['id']}"] = str(question["answer_index"])

        response = self.client.post("/quiz/submit", data=answers, follow_redirects=True)
        self.assertIn("100/100", response.get_data(as_text=True))

        # Pengiriman ulang tidak mengubah nilai dan tidak menduplikasi attempt.
        self.client.post("/quiz/submit", data=answers, follow_redirects=True)
        candidate = database.get_candidate_by_email(email)
        attempt = database.get_quiz_attempt(candidate["id"])
        self.assertEqual(attempt["score"], app.MAX_QUIZ_SCORE)
        answers_count = database.get_db().execute(
            "SELECT COUNT(*) FROM quiz_answers WHERE attempt_id = ?", (attempt["id"],)
        ).fetchone()[0]
        self.assertEqual(answers_count, len(app.QUESTIONS))

    def test_wrong_answers_score_zero_and_admin_forbidden(self):
        email, password = self.register()
        self.login(email, password)
        answers = {"csrf_token": self.csrf()}
        for question in app.QUESTIONS:
            correct = question["answer_index"]
            answers[f"q_{question['id']}"] = str((correct + 1) % 4)
        self.client.post("/quiz/submit", data=answers)
        candidate = database.get_candidate_by_email(email)
        self.assertEqual(database.get_quiz_attempt(candidate["id"])["score"], 0)
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_admin_dashboard_manual_grade_and_csv(self):
        email, password = self.register()
        self.login(email, password)
        self.client.get("/logout")

        response = self.login_admin()
        self.assertIn("Dashboard Admin", response.get_data(as_text=True))
        self.assertIn("Peserta", response.get_data(as_text=True))

        candidate = database.get_candidate_by_email(email)
        token = self.csrf()
        response = self.client.post(
            f"/admin/candidate/{candidate['id']}/grade",
            data={"csrf_token": token, "grade": "88", "notes": "Baik"},
            follow_redirects=True,
        )
        self.assertIn("Nilai manual berhasil disimpan", self.flash_text(response))
        self.assertEqual(database.get_manual_grade(candidate["id"])["grade"], 88)

        csv_response = self.client.get("/admin/export.csv")
        self.assertEqual(csv_response.status_code, 200)
        self.assertIn("text/csv", csv_response.headers["Content-Type"])
        self.assertIn(email, csv_response.get_data(as_text=True))

        detail = self.client.get(f"/admin/candidate/{candidate['id']}")
        self.assertEqual(detail.status_code, 200)

    def test_validation_rejects_short_password(self):
        self.client.get("/register")
        response = self.client.post(
            "/register",
            data={
                "csrf_token": self.csrf(),
                "name": "Test User",
                "email": "short@test.local",
                "password": "123",
                "confirm_password": "123",
            },
            follow_redirects=True,
        )
        self.assertIn("Password minimal 8 karakter", self.flash_text(response))

    def test_csrf_is_required(self):
        response = self.client.post("/login", data={"email": "a@b.c", "password": "x"})
        self.assertEqual(response.status_code, 302)

    def test_twenty_terminal_tasks_local_mode(self):
        if terminal_manager.SANDBOX_MODE != "local":
            self.skipTest("Mode terminal lokal tidak aktif; uji Docker belum dilakukan.")

        email, password = self.register()
        self.login(email, password)
        candidate = database.get_candidate_by_email(email)
        session = terminal_manager.get_or_create_session(candidate["id"])
        try:
            def drain(timeout=1.0):
                end = time.time() + timeout
                while time.time() < end:
                    chunk = session.read()
                    if chunk:
                        session.append_output(chunk)
                        end = time.time() + 0.15
                    else:
                        time.sleep(0.02)

            drain(0.8)
            commands = [
                "pwd",
                "whoami",
                "hostname",
                "uname -a",
                "date",
                "cal",
                "ls",
                "ls -la",
                "cd ~",
                "cd /",
                "cd ~",
                "mkdir latihan-cyber",
                "cd latihan-cyber",
                "touch catatan.txt",
                "echo 'Belajar Linux' > catatan.txt",
                "cat catatan.txt",
                "cp catatan.txt salinan.txt",
                "mv salinan.txt hasil-salinan.txt",
                "head -n 5 /etc/os-release",
                "ip addr",
                "ping -c 4 127.0.0.1",
            ]
            for command in commands:
                start = len(session.output_history)
                session.feed_input(command + "\r")
                time.sleep(0.5)
                drain(0.4)
                terminal_manager.evaluate_tasks(
                    candidate["id"], app.TASKS, command, session.output_since(start)
                )

            statuses = database.get_task_statuses(candidate["id"])
            passed = [task_id for task_id, info in statuses.items() if info["status"] == "passed"]
            self.assertEqual(len(passed), 20, f"Tugas lulus: {sorted(passed)}")
        finally:
            session.close()


    def test_socket_terminal_flow(self):
        if terminal_manager.SANDBOX_MODE != "local":
            self.skipTest("Mode terminal lokal tidak aktif; uji Docker belum dilakukan.")

        email, password = self.register()
        self.login(email, password)
        candidate = database.get_candidate_by_email(email)

        socket_client = app.socketio.test_client(app.app, flask_test_client=self.client)
        try:
            self.assertTrue(socket_client.is_connected())
            socket_client.emit("terminal_start")
            time.sleep(0.8)
            event_names = [event["name"] for event in socket_client.get_received()]
            self.assertIn("terminal_ready", event_names)

            socket_client.emit("terminal_input", {"data": "pwd\r"})
            time.sleep(1.2)
            socket_client.get_received()
            statuses = database.get_task_statuses(candidate["id"])
            self.assertEqual(statuses.get(1, {}).get("status"), "passed")
            # Kondisi direktori awal tidak boleh otomatis meluluskan tugas 'cd ~'.
            self.assertNotEqual(statuses.get(9, {}).get("status"), "passed")
        finally:
            terminal_manager.stop_session(candidate["id"])
            socket_client.disconnect()


if __name__ == "__main__":
    unittest.main()
