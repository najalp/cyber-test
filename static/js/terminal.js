(function () {
  "use strict";

  const container = document.getElementById("terminal");
  if (!container) return;

  const statusEl = document.getElementById("terminal-status");
  const buttonCheck = document.getElementById("btn-check");
  const buttonReset = document.getElementById("btn-reset");
  const buttonStop = document.getElementById("btn-stop");
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  function setStatus(text, online) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.classList.toggle("online", Boolean(online));
  }

  if (typeof window.io === "undefined" || typeof window.Terminal === "undefined") {
    setStatus("Aset terminal gagal dimuat", false);
    container.innerHTML =
      '<p style="padding:1rem;color:#fca5a5">Komponen terminal tidak tersedia. ' +
      "Pastikan file static/vendor/xterm.js dan socket.io.min.js dapat diakses.</p>";
    return;
  }

  const term = new Terminal({
    cursorBlink: true,
    convertEol: true,
    fontFamily: '"JetBrains Mono", "Fira Code", monospace',
    fontSize: 13,
    lineHeight: 1.2,
    scrollback: 5000,
    theme: {
      background: "#05080f",
      foreground: "#d7e3f4",
      cursor: "#22d3ee",
      selectionBackground: "#1e3a5f",
      black: "#0b1220",
      red: "#ef4444",
      green: "#22c55e",
      yellow: "#f59e0b",
      blue: "#38bdf8",
      magenta: "#a78bfa",
      cyan: "#22d3ee",
      white: "#e6edf9"
    }
  });

  let fitAddon = null;
  if (window.FitAddon && window.FitAddon.FitAddon) {
    fitAddon = new window.FitAddon.FitAddon();
    term.loadAddon(fitAddon);
  }
  term.open(container);

  function fit() {
    if (!fitAddon) return;
    try {
      fitAddon.fit();
    } catch (error) {
      /* diabaikan saat container belum terlihat */
    }
  }

  window.addEventListener("resize", fit);
  if (typeof ResizeObserver !== "undefined") {
    new ResizeObserver(function () { fit(); }).observe(container);
  }
  setTimeout(fit, 60);

  term.writeln("\x1b[36mCyber Security Recruitment Workspace\x1b[0m");
  term.writeln("Menyiapkan sesi terminal…\r\n");

  const socket = window.io({
    transports: ["websocket", "polling"],
    reconnection: true,
    reconnectionDelay: 1000
  });

  const STATUS_LABEL = {
    not_started: "Belum",
    attempted: "Dijalankan",
    passed: "Lulus",
    failed: "Gagal",
    manual: "Manual"
  };

  function applyTaskStatuses(tasks) {
    if (!tasks) return;
    let passed = 0;
    Object.keys(tasks).forEach(function (id) {
      const info = tasks[id] || {};
      const status = info.status || "not_started";
      if (status === "passed") passed += 1;

      const badge = document.querySelector('[data-status="' + id + '"]');
      if (badge) {
        badge.textContent = STATUS_LABEL[status] || status;
        badge.className = "badge badge-" + status;
      }
      const score = document.querySelector('[data-score="' + id + '"]');
      if (score) {
        const max = score.getAttribute("data-max") || score.textContent.split("/")[1] || "5";
        score.textContent = (info.score || 0) + "/" + max;
      }
    });

    const summary = document.getElementById("task-summary");
    if (summary) {
      const total = document.querySelectorAll("[data-status]").length;
      summary.textContent = passed + "/" + total;
    }
  }

  function refreshTasks() {
    fetch("/api/tasks", { credentials: "same-origin" })
      .then(function (response) { return response.json(); })
      .then(function (payload) {
        const mapped = {};
        (payload.tasks || []).forEach(function (task) {
          mapped[task.id] = { status: task.status, score: task.score };
        });
        applyTaskStatuses(mapped);
      })
      .catch(function () { /* diamkan */ });
  }

  socket.on("connect", function () {
    setStatus("Menghubungkan…", false);
    socket.emit("terminal_start");
  });

  socket.on("terminal_ready", function (payload) {
    setStatus("Terhubung · " + (payload.mode || "sandbox"), true);
    fit();
    socket.emit("terminal_resize", { rows: term.rows, cols: term.cols });
  });

  socket.on("terminal_output", function (payload) {
    if (payload && typeof payload.data === "string") {
      term.write(payload.data);
    }
  });

  socket.on("terminal_error", function (payload) {
    setStatus("Terminal tidak tersedia", false);
    term.writeln("\r\n\x1b[31m[ERROR] " + (payload.message || "Terjadi kesalahan.") + "\x1b[0m");
  });

  socket.on("terminal_exit", function (payload) {
    setStatus("Sesi berakhir", false);
    term.writeln("\r\n\x1b[33m" + (payload.message || "Sesi terminal berakhir.") + "\x1b[0m");
  });

  socket.on("terminal_reset_ok", function (payload) {
    term.clear();
    term.writeln("\x1b[36mContainer baru siap (" + (payload.mode || "sandbox") + ").\x1b[0m\r\n");
    setStatus("Terhubung · " + (payload.mode || "sandbox"), true);
    fit();
    socket.emit("terminal_resize", { rows: term.rows, cols: term.cols });
  });

  socket.on("terminal_stopped", function () {
    setStatus("Sesi dihentikan", false);
    term.writeln("\r\n\x1b[33mSesi terminal dihentikan. Klik Reset untuk memulai lagi.\x1b[0m");
  });

  socket.on("task_update", function (payload) {
    if (payload && payload.tasks) applyTaskStatuses(payload.tasks);
  });

  socket.on("disconnect", function () {
    setStatus("Terputus", false);
  });

  term.onData(function (data) {
    socket.emit("terminal_input", { data: data });
  });

  term.onResize(function (size) {
    socket.emit("terminal_resize", { rows: size.rows, cols: size.cols });
  });

  if (buttonCheck) {
    buttonCheck.addEventListener("click", function () {
      buttonCheck.disabled = true;
      fetch("/api/check_tasks", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": csrfToken }
      })
        .then(function (response) { return response.json(); })
        .then(function (payload) {
          if (payload.ok) {
            applyTaskStatuses(payload.tasks);
            term.writeln("\r\n\x1b[36m[INFO] Pemeriksaan tugas dijalankan.\x1b[0m");
          } else {
            term.writeln("\r\n\x1b[31m[ERROR] " + (payload.error || "Gagal memeriksa tugas.") + "\x1b[0m");
          }
        })
        .catch(function () {
          term.writeln("\r\n\x1b[31m[ERROR] Gagal menghubungi server.\x1b[0m");
        })
        .finally(function () { buttonCheck.disabled = false; });
    });
  }

  if (buttonReset) {
    buttonReset.addEventListener("click", function () {
      if (window.confirm("Reset container? Semua file di dalam sandbox akan dihapus.")) {
        socket.emit("terminal_reset");
      }
    });
  }

  if (buttonStop) {
    buttonStop.addEventListener("click", function () {
      if (window.confirm("Akhiri sesi terminal? Progres tugas yang sudah lulus tetap tersimpan.")) {
        socket.emit("terminal_stop");
      }
    });
  }

  refreshTasks();
})();
