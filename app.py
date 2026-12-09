"""Cyber Security Recruitment Workspace.

Aplikasi Flask + Flask-SocketIO untuk seleksi anggota komunitas cyber security:
kuis pilihan ganda, 20 tugas praktik Linux, terminal browser terisolasi, dan
dashboard admin.
"""

import csv
import io
import json
import os
import re
import secrets
import time

_ASYNC_PREF = os.environ.get("SOCKETIO_ASYNC_MODE", "eventlet").lower()
if _ASYNC_PREF == "eventlet":
    try:
        import eventlet

        eventlet.monkey_patch()
        ASYNC_MODE = "eventlet"
    except Exception:  # pragma: no cover - fallback untuk lingkungan tanpa eventlet
        ASYNC_MODE = "threading"
else:
    ASYNC_MODE = _ASYNC_PREF

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_socketio import SocketIO, emit, join_room

import database
import terminal_manager

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
GITHUB_RE = re.compile(r"^[A-Za-z0-9-]{1,39}$")
PHONE_RE = re.compile(r"^[0-9+()\-\s]{6,20}$")


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------
def load_json(filename):
    with open(os.path.join(DATA_DIR, filename), "r", encoding="utf-8") as handle:
        return json.load(handle)


def _load_secret_key():
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    key_path = os.path.join(BASE_DIR, ".secret_key")
    try:
        with open(key_path, "r", encoding="utf-8") as handle:
            value = handle.read().strip()
            if value:
                return value
    except OSError:
        pass
    value = secrets.token_hex(32)
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value)
    except OSError:
        pass
    return value


TASKS = load_json("cli_tasks.json")
QUESTIONS = load_json("quiz_questions.json")

# Pastikan field yang dipakai template selalu ada (menghindari KeyError).
for _task in TASKS:
    _task.setdefault("instruction", _task.get("expected_command", ""))
    _task.setdefault("weight", 5)
for _question in QUESTIONS:
    _question.setdefault("weight", 5)

TASKS_BY_ID = {task["id"]: task for task in TASKS}
QUESTIONS_BY_ID = {question["id"]: question for question in QUESTIONS}
MAX_QUIZ_SCORE = sum(q.get("weight", 5) for q in QUESTIONS)
MAX_PRACTICAL_SCORE = sum(t.get("weight", 5) for t in TASKS)
MAX_MANUAL_SCORE = 100

app = Flask(__name__)
app.config.update(
    SECRET_KEY=_load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=8 * 60 * 60,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)
socketio = SocketIO(app, async_mode=ASYNC_MODE, cors_allowed_origins=None)

if os.environ.get("TRUST_PROXY", "0") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix

    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

database.init_db()


# ---------------------------------------------------------------------------
# Authentication helpers
# ---------------------------------------------------------------------------
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_ATTEMPTS = 10
_login_attempts = {}


def _rate_limit_key():
    return request.remote_addr or "unknown"


def _is_rate_limited():
    now = time.time()
    bucket = [stamp for stamp in _login_attempts.get(_rate_limit_key(), []) if now - stamp < LOGIN_WINDOW_SECONDS]
    _login_attempts[_rate_limit_key()] = bucket
    return len(bucket) >= LOGIN_MAX_ATTEMPTS


def _record_login_failure():
    _login_attempts.setdefault(_rate_limit_key(), []).append(time.time())


def _clear_login_failures():
    _login_attempts.pop(_rate_limit_key(), None)


def get_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


def validate_csrf():
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        sent = sent or payload.get("csrf_token")
    expected = session.get("_csrf_token")
    return bool(sent and expected and secrets.compare_digest(str(sent), str(expected)))


app.jinja_env.globals["csrf_token"] = get_csrf_token


@app.before_request
def load_current_user():
    g.candidate = None
    candidate_id = session.get("candidate_id")
    if candidate_id:
        candidate = database.get_candidate_by_id(candidate_id)
        if candidate is None:
            session.clear()
        else:
            g.candidate = candidate


def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.candidate:
            flash("Silakan login terlebih dahulu.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.candidate:
            flash("Silakan login sebagai admin.", "warning")
            return redirect(url_for("login"))
        if not g.candidate["is_admin"]:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


@app.context_processor
def inject_globals():
    return {
        "current_user": g.get("candidate"),
        "sandbox_mode": terminal_manager.SANDBOX_MODE,
        "total_tasks": len(TASKS),
    }


# ---------------------------------------------------------------------------
# Public / auth routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    if g.candidate:
        if g.candidate["is_admin"]:
            return redirect(url_for("admin_dashboard"))
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.candidate:
        return redirect(url_for("index"))
    if request.method == "POST":
        if not validate_csrf():
            flash("Sesi form kedaluwarsa. Silakan coba lagi.", "danger")
            return redirect(url_for("register"))

        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        phone = (request.form.get("phone") or "").strip()
        github = (request.form.get("github") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        errors = []
        if not 2 <= len(name) <= 100:
            errors.append("Nama harus 2-100 karakter.")
        if not EMAIL_RE.match(email):
            errors.append("Format email tidak valid.")
        if phone and not PHONE_RE.match(phone):
            errors.append("Format nomor telepon tidak valid.")
        if github and not GITHUB_RE.match(github):
            errors.append("Username GitHub tidak valid.")
        if len(password) < 8:
            errors.append("Password minimal 8 karakter.")
        if password != confirm:
            errors.append("Konfirmasi password tidak sama.")

        if errors:
            for message in errors:
                flash(message, "danger")
            return render_template("register.html", form=request.form)

        candidate_id, error = database.create_candidate(name, email, phone, github, password)
        if error:
            flash(error, "danger")
            return render_template("register.html", form=request.form)

        flash("Registrasi berhasil. Silakan login.", "success")
        return redirect(url_for("login"))
    return render_template("register.html", form={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.candidate:
        return redirect(url_for("index"))
    if request.method == "POST":
        if not validate_csrf():
            flash("Sesi form kedaluwarsa. Silakan coba lagi.", "danger")
            return redirect(url_for("login"))
        if _is_rate_limited():
            flash("Terlalu banyak percobaan login. Coba beberapa menit lagi.", "danger")
            return redirect(url_for("login"))

        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        candidate = database.authenticate_candidate(email, password)
        if not candidate:
            _record_login_failure()
            flash("Email atau password salah.", "danger")
            return redirect(url_for("login"))

        _clear_login_failures()
        session.clear()
        session.permanent = True
        session["candidate_id"] = candidate["id"]
        session["_csrf_token"] = secrets.token_hex(32)

        target = request.args.get("next")
        if target and target.startswith("/") and not target.startswith("//"):
            return redirect(target)
        if candidate["is_admin"]:
            return redirect(url_for("admin_dashboard"))
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Anda telah logout.", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Candidate routes
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    if g.candidate["is_admin"]:
        return redirect(url_for("admin_dashboard"))

    candidate_id = g.candidate["id"]
    attempt = database.get_quiz_attempt(candidate_id)
    statuses = database.get_task_statuses(candidate_id)
    manual = database.get_manual_grade(candidate_id)

    quiz_score = attempt["score"] if attempt and attempt["status"] == "completed" else 0
    practical_score = sum(item["score"] for item in statuses.values())
    passed_tasks = sum(1 for item in statuses.values() if item["status"] == database.STATUS_PASSED)
    manual_score = manual["grade"] if manual else 0

    return render_template(
        "dashboard.html",
        attempt=attempt,
        statuses=statuses,
        tasks=TASKS,
        quiz_score=quiz_score,
        max_quiz=MAX_QUIZ_SCORE,
        practical_score=practical_score,
        max_practical=MAX_PRACTICAL_SCORE,
        passed_tasks=passed_tasks,
        manual=manual,
        manual_score=manual_score,
        max_manual=MAX_MANUAL_SCORE,
    )


@app.route("/quiz")
@login_required
def quiz():
    if g.candidate["is_admin"]:
        return redirect(url_for("admin_dashboard"))

    candidate_id = g.candidate["id"]
    attempt = database.get_quiz_attempt(candidate_id)
    if attempt and attempt["status"] == "completed":
        answers = database.get_quiz_answers(attempt["id"])
        review = []
        for question in QUESTIONS:
            answer = answers.get(question["id"])
            selected = answer["selected_answer"] if answer else None
            review.append(
                {
                    "question": question,
                    "selected": selected,
                    "is_correct": bool(answer and answer["is_correct"]),
                }
            )
        return render_template(
            "quiz_result.html",
            attempt=attempt,
            review=review,
            max_quiz=MAX_QUIZ_SCORE,
        )

    return render_template("quiz.html", questions=QUESTIONS, max_quiz=MAX_QUIZ_SCORE)


@app.route("/quiz/submit", methods=["POST"])
@login_required
def quiz_submit():
    if g.candidate["is_admin"]:
        abort(403)
    if not validate_csrf():
        flash("Sesi kuis kedaluwarsa. Silakan muat ulang halaman.", "danger")
        return redirect(url_for("quiz"))

    candidate_id = g.candidate["id"]
    attempt = database.get_quiz_attempt(candidate_id)
    if attempt and attempt["status"] == "completed":
        flash("Kuis sudah pernah diselesaikan.", "warning")
        return redirect(url_for("quiz"))

    answers = {}
    for question in QUESTIONS:
        value = request.form.get(f"q_{question['id']}")
        if value is not None:
            answers[str(question["id"])] = value

    database.save_quiz_result(candidate_id, answers, QUESTIONS)
    flash("Jawaban berhasil disimpan dan dinilai.", "success")
    return redirect(url_for("quiz"))


@app.route("/terminal")
@login_required
def terminal():
    if g.candidate["is_admin"]:
        abort(403)
    return render_template("terminal.html", tasks=TASKS)


@app.route("/api/tasks")
@login_required
def api_tasks():
    statuses = database.get_task_statuses(g.candidate["id"])
    payload = []
    for task in TASKS:
        payload.append(
            {
                "id": task["id"],
                "name": task["name"],
                "instruction": task["instruction"],
                "expected_command": task.get("expected_command", ""),
                "weight": task.get("weight", 5),
                "status": statuses.get(task["id"], {}).get(
                    "status", database.STATUS_NOT_STARTED
                ),
                "score": statuses.get(task["id"], {}).get("score", 0),
            }
        )
    return jsonify({"tasks": payload, "sandbox_mode": terminal_manager.SANDBOX_MODE})


@app.route("/api/check_tasks", methods=["POST"])
@login_required
def api_check_tasks():
    if not validate_csrf():
        return jsonify({"ok": False, "error": "CSRF token tidak valid"}), 400
    if g.candidate["is_admin"]:
        return jsonify({"ok": False, "error": "Admin tidak memiliki sesi terminal"}), 403
    statuses = terminal_manager.evaluate_tasks(
        g.candidate["id"], TASKS, executed_command="", output="", force=True
    )
    return jsonify({"ok": True, "tasks": statuses})


# ---------------------------------------------------------------------------
# Admin routes
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    candidates = database.get_all_candidates_summary(
        max_quiz=MAX_QUIZ_SCORE,
        max_practical=MAX_PRACTICAL_SCORE,
        max_manual=MAX_MANUAL_SCORE,
    )
    stats = {
        "total_candidates": len(candidates),
        "quiz_completed": sum(1 for item in candidates if item["quiz_completed"]),
        "total_passed_tasks": sum(item["passed_tasks"] for item in candidates),
        "average_percent": round(
            sum(item["percent"] for item in candidates) / len(candidates), 1
        )
        if candidates
        else 0,
    }
    return render_template(
        "admin.html",
        candidates=candidates,
        stats=stats,
        max_quiz=MAX_QUIZ_SCORE,
        max_practical=MAX_PRACTICAL_SCORE,
        max_manual=MAX_MANUAL_SCORE,
    )


@app.route("/admin/candidate/<int:candidate_id>")
@admin_required
def admin_candidate(candidate_id):
    candidate = database.get_candidate_detail(candidate_id)
    if not candidate:
        abort(404)
    attempt = database.get_quiz_attempt(candidate_id)
    answers = database.get_quiz_answers(attempt["id"]) if attempt else {}
    statuses = database.get_task_statuses(candidate_id)
    manual = database.get_manual_grade(candidate_id)
    logs = database.get_command_logs(candidate_id, limit=50)

    review = []
    for question in QUESTIONS:
        answer = answers.get(question["id"])
        review.append(
            {
                "question": question,
                "selected": answer["selected_answer"] if answer else None,
                "is_correct": bool(answer and answer["is_correct"]),
            }
        )

    return render_template(
        "admin_candidate.html",
        candidate=candidate,
        attempt=attempt,
        review=review,
        statuses=statuses,
        tasks=TASKS,
        manual=manual,
        logs=logs,
        max_quiz=MAX_QUIZ_SCORE,
        max_practical=MAX_PRACTICAL_SCORE,
    )


@app.route("/admin/candidate/<int:candidate_id>/grade", methods=["POST"])
@admin_required
def admin_grade(candidate_id):
    if not validate_csrf():
        flash("Sesi form kedaluwarsa.", "danger")
        return redirect(url_for("admin_candidate", candidate_id=candidate_id))
    candidate = database.get_candidate_detail(candidate_id)
    if not candidate:
        abort(404)
    if candidate["is_admin"]:
        abort(400)

    raw_grade = (request.form.get("grade") or "").strip()
    notes = (request.form.get("notes") or "").strip()[:1000]
    try:
        grade = int(raw_grade)
    except ValueError:
        flash("Nilai manual harus berupa angka.", "danger")
        return redirect(url_for("admin_candidate", candidate_id=candidate_id))
    if not 0 <= grade <= MAX_MANUAL_SCORE:
        flash(f"Nilai manual harus berada di antara 0 dan {MAX_MANUAL_SCORE}.", "danger")
        return redirect(url_for("admin_candidate", candidate_id=candidate_id))

    database.save_manual_grade(candidate_id, grade, notes, g.candidate["name"])
    flash("Nilai manual berhasil disimpan.", "success")
    return redirect(url_for("admin_candidate", candidate_id=candidate_id))


@app.route("/admin/candidate/<int:candidate_id>/reset-terminal", methods=["POST"])
@admin_required
def admin_reset_terminal(candidate_id):
    if not validate_csrf():
        flash("Sesi form kedaluwarsa.", "danger")
        return redirect(url_for("admin_candidate", candidate_id=candidate_id))
    terminal_manager.stop_session(candidate_id)
    flash(f"Sesi terminal peserta #{candidate_id} telah dihentikan dan direset.", "success")
    return redirect(url_for("admin_candidate", candidate_id=candidate_id))


@app.route("/admin/export.csv")
@admin_required
def admin_export_csv():
    candidates = database.get_all_candidates_summary(
        max_quiz=MAX_QUIZ_SCORE,
        max_practical=MAX_PRACTICAL_SCORE,
        max_manual=MAX_MANUAL_SCORE,
    )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "nama",
            "email",
            "telepon",
            "github",
            "nilai_kuis",
            "nilai_praktik",
            "tugas_lulus",
            "nilai_manual",
            "total",
            "persen",
            "kuis_selesai",
            "aktivitas_terakhir",
            "terdaftar",
        ]
    )
    for item in candidates:
        writer.writerow(
            [
                item["id"],
                item["name"],
                item["email"],
                item["phone"] or "",
                item["github"] or "",
                item["quiz_score"],
                item["term_score"],
                item["passed_tasks"],
                item["manual_grade"],
                item["total_score"],
                item["percent"],
                "ya" if item["quiz_completed"] else "belum",
                item["last_activity"],
                item["created_at"],
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=hasil-seleksi-{time.strftime('%Y%m%d-%H%M%S')}.csv"
        },
    )


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="Anda tidak memiliki akses ke halaman ini."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message="Halaman tidak ditemukan."), 404


@app.errorhandler(413)
def too_large(_error):
    return render_template("error.html", code=413, message="Ukuran permintaan terlalu besar."), 413


@app.errorhandler(500)
def server_error(_error):  # pragma: no cover
    return render_template("error.html", code=500, message="Terjadi kesalahan pada server."), 500


# ---------------------------------------------------------------------------
# Socket.IO terminal
# ---------------------------------------------------------------------------
def _term_room(candidate_id):
    return f"term_{candidate_id}"


def _reader_loop(candidate_id, sess, room):
    while not sess.closed:
        chunk = sess.read()
        if chunk:
            sess.append_output(chunk)
            socketio.emit("terminal_output", {"data": chunk}, room=room)
            continue
        socketio.sleep(0.03)
        if sess.proc and sess.proc.poll() is not None:
            # Drain sisa output sebelum menutup.
            while True:
                chunk = sess.read()
                if not chunk:
                    break
                sess.append_output(chunk)
                socketio.emit("terminal_output", {"data": chunk}, room=room)
            socketio.emit(
                "terminal_exit",
                {"message": "Sesi terminal berakhir. Klik Reset untuk memulai lagi."},
                room=room,
            )
            break


def _start_reader(sess, candidate_id):
    if sess.reader_started:
        return
    sess.reader_started = True
    room = _term_room(candidate_id)
    socketio.start_background_task(_reader_loop, candidate_id, sess, room)


def _grade_command(candidate_id, sess, command, output_start, log_id, room):
    # Dua tahap: cepat untuk perintah biasa, lalu lebih lambat untuk perintah
    # yang outputnya butuh waktu (mis. `ping -c 4`).
    delays = (0.9, 3.2)
    for index, delay in enumerate(delays):
        socketio.sleep(delay)
        output = sess.output_since(output_start)
        database.update_command_log(log_id, output, 0)
        statuses = terminal_manager.evaluate_tasks(
            candidate_id, TASKS, executed_command=command, output=output
        )
        socketio.emit("task_update", {"tasks": statuses}, room=room)
        if index == 0 and command.strip().split(" ")[0] not in ("ping", "ip", "uname", "head"):
            # Perintah umum sudah selesai pada tahap pertama.
            break


@socketio.on("connect")
def socket_connect():
    candidate_id = session.get("candidate_id")
    if not candidate_id:
        return False
    candidate = database.get_candidate_by_id(candidate_id)
    if not candidate or candidate["is_admin"]:
        return False
    return True


@socketio.on("terminal_start")
def socket_terminal_start():
    candidate_id = session.get("candidate_id")
    if not candidate_id:
        emit("terminal_error", {"message": "Sesi login tidak valid."})
        return

    room = _term_room(candidate_id)
    join_room(room)

    try:
        sess = terminal_manager.get_or_create_session(candidate_id)
    except terminal_manager.SandboxUnavailable as exc:
        emit("terminal_error", {"message": str(exc)})
        return
    except Exception as exc:  # pragma: no cover - kegagalan runtime Docker
        app.logger.exception("Gagal membuat sesi terminal")
        emit("terminal_error", {"message": f"Gagal membuat sesi terminal: {exc}"})
        return

    _start_reader(sess, candidate_id)
    emit("terminal_ready", {"mode": sess.mode})
    emit("task_update", {"tasks": database.get_task_statuses(candidate_id)})


@socketio.on("terminal_input")
def socket_terminal_input(data):
    candidate_id = session.get("candidate_id")
    if not candidate_id:
        return
    payload = (data or {}).get("data", "")
    if not isinstance(payload, str) or len(payload) > 8192:
        return

    sess = terminal_manager.ACTIVE_SESSIONS.get(candidate_id)
    if sess is None or sess.closed:
        emit("terminal_error", {"message": "Sesi terminal tidak aktif. Klik Reset."})
        return

    room = _term_room(candidate_id)
    for item in sess.feed_input(payload):
        command = item["command"]
        log_id = database.log_terminal_command(candidate_id, command)
        socketio.start_background_task(
            _grade_command,
            candidate_id,
            sess,
            command,
            item["output_start"],
            log_id,
            room,
        )


@socketio.on("terminal_resize")
def socket_terminal_resize(data):
    candidate_id = session.get("candidate_id")
    if not candidate_id:
        return
    sess = terminal_manager.ACTIVE_SESSIONS.get(candidate_id)
    if sess is None:
        return
    try:
        rows = int((data or {}).get("rows", 24))
        cols = int((data or {}).get("cols", 80))
    except (TypeError, ValueError):
        return
    rows = max(5, min(rows, 200))
    cols = max(20, min(cols, 400))
    sess.resize(rows, cols)


@socketio.on("terminal_reset")
def socket_terminal_reset():
    candidate_id = session.get("candidate_id")
    if not candidate_id:
        return
    room = _term_room(candidate_id)
    try:
        sess = terminal_manager.reset_session(candidate_id)
    except terminal_manager.SandboxUnavailable as exc:
        emit("terminal_error", {"message": str(exc)})
        return
    except Exception as exc:  # pragma: no cover
        app.logger.exception("Gagal reset terminal")
        emit("terminal_error", {"message": f"Gagal reset terminal: {exc}"})
        return
    _start_reader(sess, candidate_id)
    emit("terminal_reset_ok", {"mode": sess.mode})


@socketio.on("terminal_stop")
def socket_terminal_stop():
    candidate_id = session.get("candidate_id")
    if not candidate_id:
        return
    terminal_manager.stop_session(candidate_id)
    emit("terminal_stopped", {})


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    socketio.run(app, host=host, port=port, debug=debug)
