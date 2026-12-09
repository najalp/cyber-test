"""SQLite data layer for the Cyber Security Recruitment Workspace.

Semua akses database dipusatkan di modul ini agar app.py dan terminal_manager.py
menggunakan query yang konsisten. Foreign key selalu diaktifkan dan skema lama
dapat dimigrasikan otomatis lewat ``init_db``.
"""

import os
import shutil
import sqlite3
import time

from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "database.db"))

# Status pengerjaan tugas praktik
STATUS_NOT_STARTED = "not_started"
STATUS_ATTEMPTED = "attempted"
STATUS_PASSED = "passed"
STATUS_FAILED = "failed"
STATUS_MANUAL = "manual"

SCHEMA_VERSION = 1


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _create_schema(conn):
    c = conn.cursor()

    c.execute(
        """CREATE TABLE IF NOT EXISTS candidates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT,
            github_username TEXT,
            password_hash TEXT,
            is_admin BOOLEAN NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS quiz_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
            quiz_type TEXT NOT NULL DEFAULT 'mcq',
            score INTEGER DEFAULT 0,
            total_questions INTEGER DEFAULT 20,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMP,
            status TEXT DEFAULT 'in_progress',
            UNIQUE(candidate_id, quiz_type)
        )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS quiz_answers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attempt_id INTEGER NOT NULL REFERENCES quiz_attempts(id) ON DELETE CASCADE,
            question_id INTEGER NOT NULL,
            selected_answer INTEGER NOT NULL,
            is_correct BOOLEAN DEFAULT 0,
            answered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(attempt_id, question_id)
        )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS practical_submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attempt_id INTEGER REFERENCES quiz_attempts(id) ON DELETE SET NULL,
            candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
            task_id INTEGER NOT NULL,
            command_log TEXT,
            passed BOOLEAN DEFAULT 0,
            status TEXT DEFAULT 'not_started',
            score INTEGER DEFAULT 0,
            submission_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(candidate_id, task_id)
        )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS terminal_scores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
            task_id INTEGER NOT NULL,
            score INTEGER DEFAULT 0,
            status TEXT DEFAULT 'not_started',
            completed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(candidate_id, task_id)
        )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS terminal_command_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
            command TEXT NOT NULL,
            output TEXT,
            exit_code INTEGER DEFAULT 0,
            executed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS manual_grades (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
            component TEXT NOT NULL,
            grade INTEGER DEFAULT 0,
            max_grade INTEGER DEFAULT 100,
            notes TEXT,
            graded_by TEXT,
            graded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(candidate_id, component)
        )"""
    )

    c.execute("CREATE INDEX IF NOT EXISTS idx_quiz_answers_attempt ON quiz_answers(attempt_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_scores_candidate ON terminal_scores(candidate_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_logs_candidate ON terminal_command_logs(candidate_id)")

    conn.commit()


def _is_legacy_schema(conn):
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(candidates)")}
    except sqlite3.DatabaseError:
        return False
    return bool(cols) and "password_hash" not in cols


def _migrate_legacy_db(conn):
    """Rebuild skema lama yang tidak kompatibel tanpa membuang data peserta.

    Database lama hanya menyimpan data dasar peserta (tanpa password). File lama
    tetap disalin menjadi ``database.db.legacy-<timestamp>.bak`` agar dapat
    diperiksa kembali oleh panitia.
    """
    rows = []
    try:
        rows = conn.execute(
            "SELECT name, email, phone, github_username, created_at FROM candidates"
        ).fetchall()
    except sqlite3.DatabaseError:
        rows = []
    conn.close()

    backup = f"{DB_PATH}.legacy-{int(time.time())}.bak"
    try:
        shutil.copy2(DB_PATH, backup)
    except OSError:
        backup = None
    try:
        os.remove(DB_PATH)
    except OSError:
        pass

    conn = get_db()
    _create_schema(conn)
    for row in rows:
        # Password tidak dapat dipulihkan dari skema lama; akun dibuat ulang
        # dengan password acak dan harus di-reset oleh admin.
        import secrets

        random_password = secrets.token_urlsafe(24)
        try:
            conn.execute(
                """INSERT INTO candidates
                   (name, email, phone, github_username, password_hash, is_admin)
                   VALUES (?, ?, ?, ?, ?, 0)""",
                (
                    row["name"],
                    row["email"],
                    row["phone"],
                    row["github_username"],
                    generate_password_hash(random_password),
                ),
            )
        except sqlite3.IntegrityError:
            pass
    conn.commit()
    return conn, backup


def init_db():
    conn = get_db()
    if _is_legacy_schema(conn):
        conn, _backup = _migrate_legacy_db(conn)
    else:
        _create_schema(conn)

    # Create the initial admin only when explicit credentials are configured.
    admin = conn.execute("SELECT id FROM candidates WHERE is_admin = 1 LIMIT 1").fetchone()
    if not admin:
        default_email = os.environ.get("ADMIN_EMAIL")
        default_password = os.environ.get("ADMIN_PASSWORD")
        if not default_email or not default_password:
            conn.close()
            raise RuntimeError(
                "ADMIN_EMAIL and ADMIN_PASSWORD must be set to create the initial admin account"
            )
        existing = conn.execute(
            "SELECT id FROM candidates WHERE email = ?", (default_email,)
        ).fetchone()
        if existing:
            conn.execute("UPDATE candidates SET is_admin = 1 WHERE id = ?", (existing["id"],))
        else:
            conn.execute(
                """INSERT INTO candidates
                   (name, email, phone, github_username, password_hash, is_admin)
                   VALUES (?, ?, ?, ?, ?, 1)""",
                (
                    "Admin Panitia",
                    default_email,
                    "08123456789",
                    "admin-cyber",
                    generate_password_hash(default_password),
                ),
            )
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Candidates
# ---------------------------------------------------------------------------
def create_candidate(name, email, phone, github_username, password):
    conn = get_db()
    try:
        cur = conn.execute(
            """INSERT INTO candidates
               (name, email, phone, github_username, password_hash, is_admin)
               VALUES (?, ?, ?, ?, ?, 0)""",
            (name, email, phone, github_username, generate_password_hash(password)),
        )
        conn.commit()
        return cur.lastrowid, None
    except sqlite3.IntegrityError:
        return None, "Email sudah terdaftar"
    finally:
        conn.close()


def authenticate_candidate(email, password):
    conn = get_db()
    candidate = conn.execute("SELECT * FROM candidates WHERE email = ?", (email,)).fetchone()
    conn.close()
    if candidate and candidate["password_hash"] and check_password_hash(
        candidate["password_hash"], password
    ):
        return candidate
    return None


def get_candidate_by_id(candidate_id):
    conn = get_db()
    candidate = conn.execute("SELECT * FROM candidates WHERE id = ?", (candidate_id,)).fetchone()
    conn.close()
    return candidate


def get_candidate_by_email(email):
    conn = get_db()
    row = conn.execute("SELECT * FROM candidates WHERE email = ?", (email,)).fetchone()
    conn.close()
    return row


# ---------------------------------------------------------------------------
# Quiz
# ---------------------------------------------------------------------------
def save_quiz_result(candidate_id, answers, questions):
    """Menilai MCQ di server dan menyimpan hasil secara idempoten.

    ``answers`` adalah mapping ``{question_id: selected_index}``. Nilai
    dikembalikan sebagai ``(score, total_weight, attempt_id)``.
    """
    conn = get_db()
    c = conn.cursor()

    score = 0
    total_weight = sum(q.get("weight", 5) for q in questions)

    attempt = c.execute(
        "SELECT * FROM quiz_attempts WHERE candidate_id = ? AND quiz_type = 'mcq'",
        (candidate_id,),
    ).fetchone()

    if attempt:
        attempt_id = attempt["id"]
        if attempt["status"] == "completed":
            # Jangan menilai ulang attempt yang sudah selesai.
            conn.close()
            return attempt["score"], total_weight, attempt_id
        c.execute(
            """UPDATE quiz_attempts
               SET status = 'completed', completed_at = CURRENT_TIMESTAMP,
                   total_questions = ?
               WHERE id = ?""",
            (len(questions), attempt_id),
        )
    else:
        c.execute(
            """INSERT INTO quiz_attempts
               (candidate_id, quiz_type, total_questions, status, completed_at)
               VALUES (?, 'mcq', ?, 'completed', CURRENT_TIMESTAMP)""",
            (candidate_id, len(questions)),
        )
        attempt_id = c.lastrowid

    for q in questions:
        q_id = q["id"]
        raw = answers.get(str(q_id), answers.get(q_id))
        selected = None
        try:
            if raw is not None and str(raw) != "":
                selected = int(raw)
        except (TypeError, ValueError):
            selected = None
        is_correct = selected is not None and selected == q["answer_index"]
        if is_correct:
            score += q.get("weight", 5)

        c.execute(
            """INSERT INTO quiz_answers
               (attempt_id, question_id, selected_answer, is_correct)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(attempt_id, question_id) DO UPDATE SET
                 selected_answer = excluded.selected_answer,
                 is_correct = excluded.is_correct,
                 answered_at = CURRENT_TIMESTAMP""",
            (attempt_id, q_id, selected if selected is not None else -1, is_correct),
        )

    c.execute("UPDATE quiz_attempts SET score = ? WHERE id = ?", (score, attempt_id))
    conn.commit()
    conn.close()
    return score, total_weight, attempt_id


def get_quiz_attempt(candidate_id):
    conn = get_db()
    attempt = conn.execute(
        """SELECT * FROM quiz_attempts
           WHERE candidate_id = ? AND quiz_type = 'mcq'
           ORDER BY id DESC LIMIT 1""",
        (candidate_id,),
    ).fetchone()
    conn.close()
    return attempt


def get_quiz_answers(attempt_id):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM quiz_answers WHERE attempt_id = ? ORDER BY question_id",
        (attempt_id,),
    ).fetchall()
    conn.close()
    return {row["question_id"]: row for row in rows}


# ---------------------------------------------------------------------------
# Practical / terminal
# ---------------------------------------------------------------------------
def get_task_statuses(candidate_id):
    conn = get_db()
    rows = conn.execute(
        "SELECT task_id, status, score FROM terminal_scores WHERE candidate_id = ?",
        (candidate_id,),
    ).fetchall()
    conn.close()
    return {r["task_id"]: {"status": r["status"], "score": r["score"]} for r in rows}


def update_task_status(candidate_id, task_id, status, score, command_log=""):
    conn = get_db()
    c = conn.cursor()

    # Status 'passed' bersifat sticky: hasil yang sudah lulus tidak diturunkan
    # hanya karena percobaan berikutnya gagal.
    c.execute(
        """INSERT INTO terminal_scores (candidate_id, task_id, status, score)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(candidate_id, task_id) DO UPDATE SET
             status = CASE
               WHEN terminal_scores.status = 'passed' AND excluded.status != 'passed'
                 THEN terminal_scores.status
               ELSE excluded.status END,
             score = CASE
               WHEN terminal_scores.status = 'passed' AND excluded.status != 'passed'
                 THEN terminal_scores.score
               ELSE excluded.score END,
             completed_at = CURRENT_TIMESTAMP""",
        (candidate_id, task_id, status, score),
    )

    c.execute(
        """INSERT INTO practical_submissions
           (candidate_id, task_id, status, passed, score, command_log)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(candidate_id, task_id) DO UPDATE SET
             status = CASE
               WHEN practical_submissions.passed = 1 AND excluded.passed != 1
                 THEN practical_submissions.status
               ELSE excluded.status END,
             passed = CASE
               WHEN practical_submissions.passed = 1 THEN 1
               ELSE excluded.passed END,
             score = CASE
               WHEN practical_submissions.passed = 1 THEN practical_submissions.score
               ELSE excluded.score END,
             command_log = excluded.command_log,
             submission_time = CURRENT_TIMESTAMP""",
        (
            candidate_id,
            task_id,
            status,
            status == STATUS_PASSED,
            score,
            command_log,
        ),
    )

    conn.commit()
    conn.close()


def log_terminal_command(candidate_id, command, output="", exit_code=0):
    conn = get_db()
    cur = conn.execute(
        """INSERT INTO terminal_command_logs (candidate_id, command, output, exit_code)
           VALUES (?, ?, ?, ?)""",
        (candidate_id, command, output, exit_code),
    )
    conn.commit()
    log_id = cur.lastrowid
    conn.close()
    return log_id


def update_command_log(log_id, output, exit_code=0):
    conn = get_db()
    conn.execute(
        "UPDATE terminal_command_logs SET output = ?, exit_code = ? WHERE id = ?",
        (output, exit_code, log_id),
    )
    conn.commit()
    conn.close()


def get_command_history(candidate_id):
    conn = get_db()
    logs = conn.execute(
        """SELECT command, executed_at FROM terminal_command_logs
           WHERE candidate_id = ? ORDER BY id ASC""",
        (candidate_id,),
    ).fetchall()
    conn.close()
    return [row["command"] for row in logs]


def get_command_logs(candidate_id, limit=50):
    conn = get_db()
    rows = conn.execute(
        """SELECT command, output, exit_code, executed_at
           FROM terminal_command_logs WHERE candidate_id = ?
           ORDER BY id DESC LIMIT ?""",
        (candidate_id, limit),
    ).fetchall()
    conn.close()
    return rows


# ---------------------------------------------------------------------------
# Manual grades & reporting
# ---------------------------------------------------------------------------
def save_manual_grade(candidate_id, grade, notes, admin_name):
    conn = get_db()
    conn.execute(
        """INSERT INTO manual_grades
           (candidate_id, component, grade, max_grade, notes, graded_by)
           VALUES (?, 'overall', ?, 100, ?, ?)
           ON CONFLICT(candidate_id, component) DO UPDATE SET
             grade = excluded.grade,
             notes = excluded.notes,
             graded_by = excluded.graded_by,
             graded_at = CURRENT_TIMESTAMP""",
        (candidate_id, grade, notes, admin_name),
    )
    conn.commit()
    conn.close()


def get_manual_grade(candidate_id):
    conn = get_db()
    row = conn.execute(
        """SELECT * FROM manual_grades
           WHERE candidate_id = ? AND component = 'overall'""",
        (candidate_id,),
    ).fetchone()
    conn.close()
    return row


def get_all_candidates_summary(max_quiz=100, max_practical=100, max_manual=100):
    conn = get_db()
    candidates = conn.execute(
        "SELECT * FROM candidates WHERE is_admin = 0 ORDER BY created_at ASC"
    ).fetchall()
    results = []
    for cand in candidates:
        cand_id = cand["id"]

        quiz_attempt = conn.execute(
            """SELECT score, total_questions, completed_at
               FROM quiz_attempts
               WHERE candidate_id = ? AND quiz_type = 'mcq'""",
            (cand_id,),
        ).fetchone()
        quiz_score = quiz_attempt["score"] if quiz_attempt else 0

        term_row = conn.execute(
            """SELECT COALESCE(SUM(score), 0) AS total_score,
                      COALESCE(SUM(CASE WHEN status = 'passed' THEN 1 ELSE 0 END), 0) AS passed_count,
                      MAX(completed_at) AS last_attempt
               FROM terminal_scores WHERE candidate_id = ?""",
            (cand_id,),
        ).fetchone()

        manual_row = conn.execute(
            """SELECT grade FROM manual_grades
               WHERE candidate_id = ? AND component = 'overall'""",
            (cand_id,),
        ).fetchone()
        manual_grade = manual_row["grade"] if manual_row else 0

        total = quiz_score + term_row["total_score"] + manual_grade
        max_total = max_quiz + max_practical + max_manual
        results.append(
            {
                "id": cand_id,
                "name": cand["name"],
                "email": cand["email"],
                "phone": cand["phone"],
                "github": cand["github_username"],
                "quiz_score": quiz_score,
                "quiz_completed": bool(quiz_attempt and quiz_attempt["completed_at"]),
                "term_score": term_row["total_score"],
                "passed_tasks": term_row["passed_count"],
                "manual_grade": manual_grade,
                "total_score": total,
                "max_total": max_total,
                "percent": round((total / max_total) * 100, 1) if max_total else 0,
                "last_activity": term_row["last_attempt"] or cand["created_at"],
                "created_at": cand["created_at"],
            }
        )
    conn.close()
    results.sort(key=lambda item: item["total_score"], reverse=True)
    return results


def get_candidate_detail(candidate_id):
    conn = get_db()
    candidate = conn.execute(
        "SELECT * FROM candidates WHERE id = ?", (candidate_id,)
    ).fetchone()
    conn.close()
    return candidate
