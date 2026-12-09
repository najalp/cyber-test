"""Manajemen terminal praktik peserta.

Secara default perintah peserta dijalankan di dalam container Docker yang
terisolasi. Bila Docker tidak tersedia, terminal dinonaktifkan (fail-closed).
Mode ``local`` hanya boleh diaktifkan secara eksplisit untuk pengembangan dan
TIDAK aman untuk produksi.
"""

import fcntl
import os
import re
import select
import shlex
import shutil
import struct
import subprocess
import termios
import time

import database

TERMINAL_IMAGE = os.environ.get("TERMINAL_IMAGE", "cyber-terminal:latest")
ALLOW_INSECURE_LOCAL = os.environ.get("ALLOW_INSECURE_LOCAL_TERMINAL", "0") == "1"
HOME_IN_CONTAINER = "/home/participant"
MAX_OUTPUT_BUFFER = 200_000


def _docker_available():
    try:
        res = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return res.returncode == 0
    except Exception:
        return False


DOCKER_AVAILABLE = _docker_available()
if DOCKER_AVAILABLE:
    SANDBOX_MODE = "docker"
elif ALLOW_INSECURE_LOCAL:
    SANDBOX_MODE = "local"
else:
    SANDBOX_MODE = "disabled"

# Active participant sessions: { candidate_id: TerminalSession }
ACTIVE_SESSIONS = {}

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
PROMPT_RE = re.compile(r"^[\w.-]+@[\w.-]+:[^$#]*[$#]\s*")


class SandboxUnavailable(RuntimeError):
    pass


def _normalize_command(command):
    try:
        return " ".join(shlex.split(command))
    except ValueError:
        return " ".join(command.strip().split())


def _normalize_cwd(path):
    if not path:
        return HOME_IN_CONTAINER
    if path == "/":
        return "/"
    return path.rstrip("/") or "/"


def _clean_output(output):
    text = ANSI_RE.sub("", output or "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


class TerminalSession:
    def __init__(self, candidate_id):
        self.candidate_id = candidate_id
        self.mode = SANDBOX_MODE
        if self.mode == "disabled":
            raise SandboxUnavailable("Docker tidak tersedia dan mode terminal lokal tidak diaktifkan.")

        self.master_fd = None
        self.proc = None
        self.cwd = os.path.join("/tmp", f"participant_{candidate_id}")
        self.container_name = f"cyber_term_{candidate_id}"
        self.virtual_cwd = HOME_IN_CONTAINER
        self.input_buffer = ""
        self.output_history = ""
        self.reader_started = False
        self.closed = False
        self.created_at = time.time()
        self.use_docker = self.mode == "docker"
        self.setup_environment()

    # ------------------------------------------------------------------
    # Environment lifecycle
    # ------------------------------------------------------------------
    def setup_environment(self):
        if self.use_docker:
            self._setup_docker()
        else:
            self._setup_local()

    def _setup_docker(self):
        subprocess.run(
            ["docker", "rm", "-f", self.container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        cmd = [
            "docker",
            "run",
            "-it",
            "--rm",
            "--name",
            self.container_name,
            "--network",
            "none",
            "--memory",
            "256m",
            "--memory-swap",
            "256m",
            "--cpus",
            "0.5",
            "--pids-limit",
            "64",
            "--security-opt",
            "no-new-privileges",
            "--cap-drop",
            "ALL",
            # Hanya CAP_NET_RAW agar ping ke loopback tetap bisa dijalankan.
            "--cap-add",
            "NET_RAW",
            "--read-only",
            "--tmpfs",
            f"{HOME_IN_CONTAINER}:rw,exec,size=32m,mode=0700,uid=1000,gid=1000",
            "--tmpfs",
            "/tmp:rw,exec,size=16m,uid=1000,gid=1000",
            "--tmpfs",
            "/run:rw,noexec,nosuid,size=8m",
            "--workdir",
            HOME_IN_CONTAINER,
            "--user",
            "participant",
            "--init",
            "--hostname",
            "cyber-sandbox",
            TERMINAL_IMAGE,
            "/bin/bash",
            "--noprofile",
            "--norc",
            "-i",
        ]
        master, slave = os.openpty()
        self.master_fd = master
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        self.proc = subprocess.Popen(
            cmd,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=env,
            preexec_fn=os.setsid,
        )
        os.close(slave)

    def _setup_local(self):
        os.makedirs(self.cwd, exist_ok=True)
        master, slave = os.openpty()
        self.master_fd = master
        env = os.environ.copy()
        env["HOME"] = self.cwd
        env["USER"] = "participant"
        env["LOGNAME"] = "participant"
        env["PS1"] = "participant@cyber-workspace:\\w$ "
        env["TERM"] = "xterm-256color"
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
        self.proc = subprocess.Popen(
            ["/bin/bash", "--noprofile", "--norc", "-i"],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=self.cwd,
            env=env,
            preexec_fn=os.setsid,
        )
        os.close(slave)

    # ------------------------------------------------------------------
    # PTY IO
    # ------------------------------------------------------------------
    def read(self, max_bytes=4096):
        if self.master_fd is None:
            return None
        try:
            r, _, _ = select.select([self.master_fd], [], [], 0.05)
            if r:
                return os.read(self.master_fd, max_bytes).decode("utf-8", errors="ignore")
        except OSError:
            return None
        return None

    def write(self, data):
        if self.master_fd is not None:
            try:
                os.write(self.master_fd, data.encode("utf-8", errors="ignore"))
            except OSError:
                pass

    def resize(self, rows, cols):
        if self.master_fd is not None:
            try:
                s = struct.pack("HHHH", rows, cols, 0, 0)
                fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, s)
            except Exception:
                pass

    def append_output(self, chunk):
        self.output_history = (self.output_history + chunk)[-MAX_OUTPUT_BUFFER:]

    def output_since(self, index):
        index = max(0, min(index, len(self.output_history)))
        return self.output_history[index:]

    def feed_input(self, data):
        """Meneruskan input ke PTY dan mengembalikan perintah yang selesai.

        Return value: list of dicts ``{"command": str, "output_start": int}``.
        """
        start = len(self.output_history)
        self.write(data)
        commands = []
        for ch in data:
            if ch in ("\r", "\n"):
                command = self.input_buffer.strip()
                self.input_buffer = ""
                if command:
                    self.virtual_cwd = self._apply_cd(self.virtual_cwd, command)
                    commands.append({"command": command, "output_start": start})
            elif ch in ("\x7f", "\b"):
                self.input_buffer = self.input_buffer[:-1]
            elif ch == "\x03":  # Ctrl-C
                self.input_buffer = ""
            elif ch == "\x15":  # Ctrl-U
                self.input_buffer = ""
            elif ch == "\t":
                pass
            elif ord(ch) >= 32:
                self.input_buffer += ch
        return commands

    def _apply_cd(self, cwd, command):
        try:
            parts = shlex.split(command)
        except ValueError:
            return cwd
        if not parts or parts[0] != "cd":
            return cwd
        target = parts[1] if len(parts) > 1 else "~"
        if target == "~" or target.startswith("~/"):
            target = HOME_IN_CONTAINER + target[1:]
        if target.startswith("/"):
            return _normalize_cwd(target)
        return _normalize_cwd(os.path.normpath(os.path.join(cwd, target)))

    # ------------------------------------------------------------------
    # State inspection helpers
    # ------------------------------------------------------------------
    def _map_path(self, container_path):
        relative = container_path.replace(HOME_IN_CONTAINER, "").lstrip("/")
        return os.path.join(self.cwd, relative)

    def _docker_exec(self, args, timeout=5):
        try:
            return subprocess.run(
                ["docker", "exec", self.container_name] + args,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except Exception:
            return None

    def path_is_dir(self, path):
        if self.use_docker:
            res = self._docker_exec(["test", "-d", path])
            return bool(res and res.returncode == 0)
        return os.path.isdir(self._map_path(path))

    def path_is_file(self, path):
        if self.use_docker:
            res = self._docker_exec(["test", "-f", path])
            return bool(res and res.returncode == 0)
        return os.path.isfile(self._map_path(path))

    def read_file(self, path):
        if self.use_docker:
            res = self._docker_exec(["cat", path])
            return res.stdout if res and res.returncode == 0 else None
        local_path = self._map_path(path)
        try:
            with open(local_path, "r", encoding="utf-8", errors="ignore") as handle:
                return handle.read()
        except OSError:
            return None

    def close(self):
        self.closed = True
        if self.proc:
            try:
                os.killpg(os.getpgid(self.proc.pid), 9)
            except Exception:
                pass
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
        if self.master_fd is not None:
            try:
                os.close(self.master_fd)
            except Exception:
                pass
            self.master_fd = None
        if self.use_docker:
            subprocess.run(
                ["docker", "rm", "-f", self.container_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif os.path.exists(self.cwd):
            shutil.rmtree(self.cwd, ignore_errors=True)


def get_or_create_session(candidate_id):
    if candidate_id not in ACTIVE_SESSIONS:
        ACTIVE_SESSIONS[candidate_id] = TerminalSession(candidate_id)
    return ACTIVE_SESSIONS[candidate_id]


def reset_session(candidate_id):
    stop_session(candidate_id)
    return get_or_create_session(candidate_id)


def stop_session(candidate_id):
    sess = ACTIVE_SESSIONS.pop(candidate_id, None)
    if sess:
        sess.close()
    return None


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------
def _output_matches(task, output):
    cleaned = _clean_output(output)
    lowered = cleaned.lower()
    if "command not found" in lowered or "no such file or directory" in lowered:
        return False
    if "permission denied" in lowered:
        return False

    contains = task.get("output_contains") or []
    if contains:
        return any(str(item).lower() in lowered for item in contains)

    regex = task.get("output_regex")
    if regex:
        return re.search(regex, cleaned, re.IGNORECASE | re.MULTILINE) is not None

    if task.get("allow_empty"):
        return True

    # Buang baris prompt dan baris echo perintah sebelum menilai output.
    command = _normalize_command(task.get("expected_command", ""))
    meaningful = []
    for line in cleaned.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if PROMPT_RE.match(stripped):
            continue
        if stripped == command or stripped.endswith("$ " + command):
            continue
        meaningful.append(stripped)
    return bool(meaningful)


def check_task_completion(candidate_id, task, executed_command="", output=""):
    """Memeriksa satu tugas berdasarkan kondisi nyata, bukan hanya history.

    Return ``(passed, status, score)``; ``status`` bernilai ``None`` jika tugas
    tidak relevan dengan perintah yang baru dijalankan sehingga tidak diubah.
    """
    check_type = task.get("check_type")
    check_value = str(task.get("check_value", ""))
    expected = _normalize_command(task.get("expected_command", ""))
    run = _normalize_command(executed_command)
    weight = int(task.get("weight", 5))

    sess = ACTIVE_SESSIONS.get(candidate_id)
    matched_command = bool(run) and (
        run == expected or run == _normalize_command(check_value) or (expected and expected in run)
    )

    passed = False
    status = None

    if check_type == "command_log":
        if not matched_command:
            return False, None, 0
        passed = _output_matches(task, output)
        status = database.STATUS_PASSED if passed else database.STATUS_FAILED

    elif check_type == "pwd_check":
        if not sess:
            return False, None, 0
        # Butuh perintah cd yang benar-benar dijalankan; kondisi direktori awal
        # tidak boleh otomatis dianggap lulus.
        is_cd = run == "cd" or run.startswith("cd ")
        if not is_cd:
            return False, None, 0
        current = _normalize_cwd(sess.virtual_cwd)
        target = _normalize_cwd(check_value)
        passed = current == target
        if passed:
            status = database.STATUS_PASSED
        else:
            status = database.STATUS_FAILED

    elif check_type in ("dir_exists", "file_exists", "file_content"):
        if not sess:
            return False, None, 0
        if check_type == "dir_exists":
            passed = sess.path_is_dir(check_value)
        elif check_type == "file_exists":
            passed = sess.path_is_file(check_value)
        else:
            path, _, expected_content = check_value.partition(":")
            content = sess.read_file(path)
            passed = content is not None and expected_content.strip().lower() in content.lower()

        if passed:
            status = database.STATUS_PASSED
        elif matched_command:
            status = database.STATUS_FAILED

    if status is None:
        return False, None, 0

    score = weight if passed else 0
    database.update_task_status(
        candidate_id, task["id"], status, score, command_log=executed_command
    )
    return passed, status, score


def evaluate_tasks(candidate_id, tasks, executed_command="", output="", force=False):
    """Evaluasi semua tugas yang relevan dan kembalikan status terbaru."""
    sess = ACTIVE_SESSIONS.get(candidate_id)
    if not sess:
        return {}

    current = database.get_task_statuses(candidate_id)
    changed = {}
    for task in tasks:
        task_id = task["id"]
        already_passed = current.get(task_id, {}).get("status") == database.STATUS_PASSED
        if already_passed and not force:
            continue
        _passed, status, score = check_task_completion(
            candidate_id, task, executed_command=executed_command, output=output
        )
        if status is not None:
            changed[task_id] = {"status": status, "score": score}

    return database.get_task_statuses(candidate_id)
