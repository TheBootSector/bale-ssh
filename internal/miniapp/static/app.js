(() => {
  "use strict";

  const statusDot = document.getElementById("status-dot");
  const targetEl = document.getElementById("session-target");
  const bannerEl = document.getElementById("banner");
  const liveStatusEl = document.getElementById("live-status");
  const sessionSelect = document.getElementById("session-select");
  const reconnectBtn = document.getElementById("reconnect-btn");
  const ctrlBtn = document.getElementById("ctrl-btn");
  const appShell = document.getElementById("app");
  const terminalHost = document.getElementById("terminal");

  const webApp = window.Bale && window.Bale.WebApp ? window.Bale.WebApp : null;
  if (webApp) {
    try {
      webApp.ready();
      if (typeof webApp.expand === "function") {
        webApp.expand();
      }
    } catch (_) {
      // Non-fatal if WebView does not expose optional methods.
    }
  }

  const urlParams = new URLSearchParams(window.location.search);
  let activeSessionID = urlParams.get("sid") || "";
  let ctrlArmed = false;
  let socket = null;
  let resizeTimer = null;
  const encoder = new TextEncoder();

  const term = new window.Terminal({
    cursorBlink: true,
    convertEol: false,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
    fontSize: 13,
    scrollback: 5000,
    theme: {
      background: "#0d1117",
      foreground: "#e6edf3",
      cursor: "#10b981",
      cursorAccent: "#0d1117",
      selectionBackground: "rgba(16, 185, 129, 0.30)",
      black: "#0d1117",
      red: "#f87171",
      green: "#10b981",
      yellow: "#f59e0b",
      blue: "#60a5fa",
      magenta: "#c084fc",
      cyan: "#22d3ee",
      white: "#e6edf3",
      brightBlack: "#6e7681",
      brightRed: "#fca5a5",
      brightGreen: "#34d399",
      brightYellow: "#fcd34d",
      brightBlue: "#93c5fd",
      brightMagenta: "#d8b4fe",
      brightCyan: "#67e8f9",
      brightWhite: "#ffffff",
    },
  });

  const fitAddon = new window.FitAddon.FitAddon();
  term.loadAddon(fitAddon);
  term.open(terminalHost);

  function setStatus(state, label, announce) {
    statusDot.classList.remove("connected", "error");
    if (state === "connected" || state === "error") {
      statusDot.classList.add(state);
    }
    targetEl.textContent = label;
    if (announce) {
      liveStatusEl.textContent = label;
    }
  }

  function showBanner(msg) {
    if (!msg) {
      bannerEl.hidden = true;
      bannerEl.textContent = "";
      return;
    }
    bannerEl.textContent = msg;
    bannerEl.hidden = false;
  }

  function setCtrlArmed(on) {
    ctrlArmed = on;
    ctrlBtn.setAttribute("aria-pressed", on ? "true" : "false");
  }

  function sendBytes(bytes) {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(bytes);
    }
  }

  function sendJSON(obj) {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify(obj));
    }
  }

  function sendTextInput(data) {
    if (!data) {
      return;
    }
    if (ctrlArmed && data.length === 1) {
      const code = data.toUpperCase().charCodeAt(0);
      setCtrlArmed(false);
      if (code >= 64 && code <= 95) {
        sendBytes(new Uint8Array([code - 64]));
        return;
      }
    }
    sendBytes(encoder.encode(data));
  }

  function fitAndResize() {
    try {
      fitAddon.fit();
      if (term.cols > 0 && term.rows > 0) {
        sendJSON({ type: "resize", cols: term.cols, rows: term.rows });
      }
    } catch (_) {
      // Ignore transient layout measurements before mount.
    }
  }

  function scheduleResize() {
    if (resizeTimer) {
      clearTimeout(resizeTimer);
    }
    resizeTimer = setTimeout(fitAndResize, 80);
  }

  function syncVisualViewport() {
    if (!window.visualViewport) {
      return;
    }
    appShell.style.height = `${window.visualViewport.height}px`;
    scheduleResize();
  }

  function populateSessions(sessions, currentID) {
    while (sessionSelect.firstChild) {
      sessionSelect.removeChild(sessionSelect.firstChild);
    }
    if (!Array.isArray(sessions) || sessions.length <= 1) {
      sessionSelect.hidden = true;
      return;
    }
    for (const s of sessions) {
      const opt = document.createElement("option");
      opt.value = s.id;
      opt.textContent = `#${s.id} ${s.target}`;
      if (s.id === currentID) {
        opt.selected = true;
      }
      sessionSelect.appendChild(opt);
    }
    sessionSelect.hidden = false;
  }

  function buildWSURL() {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    let pathname = window.location.pathname;
    if (!pathname.endsWith("/")) {
      pathname += "/";
    }
    return `${proto}//${window.location.host}${pathname}ws`;
  }

  function connect() {
    showBanner("");
    if (socket) {
      try {
        socket.close(1000, "reconnect");
      } catch (_) {}
      socket = null;
    }

    const initData = webApp && typeof webApp.initData === "string" ? webApp.initData : "";
    if (!initData) {
      setStatus("error", "Missing Bale auth", true);
      showBanner("Open this terminal from inside Bale Messenger using /terminal or the Files menu.");
      return;
    }

    fitAndResize();
    setStatus("connecting", "Connecting…", false);

    const ws = new WebSocket(buildWSURL());
    ws.binaryType = "arraybuffer";
    socket = ws;

    ws.addEventListener("open", () => {
      sendJSON({
        type: "auth",
        init_data: initData,
        session_id: activeSessionID,
        term: "xterm-256color",
        cols: term.cols || 80,
        rows: term.rows || 24,
      });
    });

    ws.addEventListener("message", (event) => {
      if (event.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(event.data));
        return;
      }
      if (typeof event.data !== "string") {
        return;
      }
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch (_) {
        return;
      }
      switch (msg.type) {
        case "ready":
          activeSessionID = msg.session_id || activeSessionID;
          populateSessions(msg.sessions, activeSessionID);
          setStatus("connected", msg.target || `Session #${activeSessionID}`, true);
          showBanner("");
          fitAndResize();
          term.focus();
          break;
        case "exit":
          setStatus("error", "Session closed", true);
          showBanner(msg.message || "Remote shell exited.");
          break;
        case "error":
          setStatus("error", "Error", true);
          showBanner(msg.message || "Terminal error.");
          break;
        default:
          break;
      }
    });

    ws.addEventListener("close", () => {
      if (socket !== ws) {
        return;
      }
      socket = null;
      if (statusDot.classList.contains("connected")) {
        setStatus("error", "Disconnected", true);
        showBanner("Connection closed. Tap Reconnect to resume.");
      }
    });

    ws.addEventListener("error", () => {
      if (socket !== ws) {
        return;
      }
      setStatus("error", "Connection error", true);
      showBanner("WebSocket connection failed. Check TLS/proxy settings and retry.");
    });
  }

  term.onData((data) => {
    sendTextInput(data);
  });

  ctrlBtn.addEventListener("click", () => {
    setCtrlArmed(!ctrlArmed);
    term.focus();
  });

  for (const btn of document.querySelectorAll(".key-btn[data-seq]")) {
    btn.addEventListener("click", () => {
      const seq = btn.getAttribute("data-seq");
      if (seq) {
        sendBytes(encoder.encode(seq));
      }
      term.focus();
    });
  }

  reconnectBtn.addEventListener("click", () => {
    connect();
  });

  sessionSelect.addEventListener("change", () => {
    activeSessionID = sessionSelect.value;
    term.reset();
    connect();
  });

  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver(() => scheduleResize());
    ro.observe(terminalHost);
  }
  window.addEventListener("resize", scheduleResize);
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", syncVisualViewport);
    window.visualViewport.addEventListener("scroll", syncVisualViewport);
  }

  fitAndResize();
  connect();
})();
