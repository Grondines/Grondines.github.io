(function () {
  var API_BASE = "https://grondines-hen-relay.1404hen.workers.dev";
  var SESSION_KEY = "grondines_1405_session";
  var RUN_KEY = "grondines_1405_running";
  var session = "";
  try { session = sessionStorage.getItem(SESSION_KEY) || ""; } catch (e) {}
  if (!session) {
    session = (+new Date()).toString(36) + "-" + Math.random().toString(36).slice(2)
      + Math.random().toString(36).slice(2);
    try { sessionStorage.setItem(SESSION_KEY, session); } catch (e) {}
  }

  function apiUrl(path) {
    var value = String(path || "");
    value += value.indexOf("?") < 0 ? "?" : "&";
    return API_BASE + value + "session=" + encodeURIComponent(session);
  }
  function request(path, method, body, callback) {
    var xhr = new XMLHttpRequest();
    xhr.open(method || "GET", apiUrl(path), true);
    if (body !== null && body !== undefined) {
      xhr.setRequestHeader("Content-Type", "text/plain;charset=utf-8");
    }
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) return;
      var data = null;
      try { data = JSON.parse(xhr.responseText); } catch (e) {}
      if (callback) callback(xhr.status, data);
    };
    xhr.onerror = function () { if (callback) callback(0, null); };
    try { xhr.send(body == null ? null : body); }
    catch (e) { if (callback) callback(0, null); }
  }
  window.__GRONDINES_SESSION = session;
  window.__GRONDINES_API_URL = apiUrl;

  var button = document.getElementById("b");
  var status = document.getElementById("hdr-st");
  var oldGo = window.__go;
  var relayReady = false;
  var relayVersionOk = false;
  var fontReady = false;
  var runActive = false;
  var runFinished = false;
  var queue = [];
  var logTimer = null;
  var progressTimer = null;

  function setStatus(text, kind) {
    if (!status) return;
    status.textContent = text;
    status.className = "st" + (kind ? " " + kind : "");
  }
  function flushLogs() {
    if (logTimer) { clearTimeout(logTimer); logTimer = null; }
    if (!queue.length) return;
    var items = queue.splice(0, 100);
    request("/logbatch", "POST", JSON.stringify({ items: items }));
    if (queue.length) logTimer = setTimeout(flushLogs, 250);
  }
  function log(tag, detail) {
    queue.push({
      tag: String(tag == null ? "" : tag).slice(0, 24),
      detail: String(detail == null ? "" : detail).slice(0, 1200)
    });
    if (queue.length >= 80) flushLogs();
    else if (!logTimer) logTimer = setTimeout(flushLogs, 300);
  }
  function report(state, step, phase, err) {
    var payload = { state: state, step: step, phase: phase || "" };
    if (err) payload.err = String(err).slice(0, 500);
    request("/jbprogress", "POST", JSON.stringify(payload));
  }
  function fontCheck() {
    var xhr = new XMLHttpRequest();
    xhr.open("GET", "f.ttf?check=" + (+new Date()), true);
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) return;
      fontReady = xhr.status === 200 && xhr.responseText && xhr.responseText.length > 1000;
      updateReady();
    };
    xhr.onerror = function () { fontReady = false; updateReady(); };
    try { xhr.send(null); } catch (e) { fontReady = false; updateReady(); }
  }
  function updateReady() {
    if (!button) return;
    if (runActive || runFinished) {
      button.disabled = true;
      if (runActive && picker) picker.disabled = true;
      return;
    }
    button.disabled = !(relayReady && fontReady);
    if (relayReady && fontReady) setStatus("RELAIS CONNECTÉ", "ok");
    else if (!relayVersionOk) setStatus("RELAIS 14.05 À DÉPLOYER", "bad");
    else if (!fontReady && relayReady) setStatus("FICHIER EXPLOIT MANQUANT", "bad");
    else if (!relayReady) setStatus("RELAIS INDISPONIBLE", "bad");
  }
  function heartbeat() {
    request("/health", "GET", null, function (http, data) {
      relayVersionOk = !!(http >= 200 && http < 300 && data && data.version === "relay-4-fw1405");
      if (!relayVersionOk) {
        relayReady = false;
        updateReady();
        return;
      }
      request("/hb?fw=14.05", "GET", null, function (hbStatus, hbData) {
        relayReady = !!(hbStatus >= 200 && hbStatus < 300 && hbData && hbData.ok);
        updateReady();
      });
    });
  }
  function startExploit() {
    if (typeof oldGo === "function") oldGo();
    else setStatus("CHARGEMENT IMPOSSIBLE", "bad");
  }

  if (button) {
    button.onclick = function () {
      if (button.disabled) return;
      if (sessionStorage.getItem(RUN_KEY) === "1") {
        startExploit();
        return;
      }
      button.disabled = true;
      if (picker) picker.disabled = true;
      setStatus("DÉMARRAGE DU RELAIS", "run");
      request("/jb?mode=goldhen&fw=14.05", "GET", null, function (http, data) {
        if (http < 200 || http >= 300 || !data || !data.ok) {
          button.disabled = false;
          if (picker) picker.disabled = false;
          setStatus((data && data.why) || "RELAIS INDISPONIBLE", "bad");
          log("FW14.05-START-FAILED", (data && data.why) || "HTTP " + http);
          return;
        }
        runActive = true;
        try { sessionStorage.setItem(RUN_KEY, "1"); } catch (e) {}
        log("FW14.05-START", "GoldHEN 2.4b19.2");
        report("running", 1, "Démarrage GoldHEN 14.05");
        startExploit();
      });
    };
  }

  var picker = document.getElementById("firmware");
  if (picker) picker.onchange = function () {
    if (picker.value === "14.05") return;
    location.href = "/?fw=" + encodeURIComponent(picker.value);
  };

  var originalLog = window.plog;
  window.plog = function (tag, detail) {
    if (originalLog) originalLog(tag, detail);
    var name = String(tag || "");
    var text = detail == null ? "" : String(detail);
    log(name, text);
    if (name === "X1408S-DONE") {
      runActive = false;
      runFinished = true;
      if (picker) picker.disabled = false;
      report("done", 100, "GoldHEN 14.05 chargé");
      try { sessionStorage.removeItem(RUN_KEY); sessionStorage.removeItem("x1408s_try"); } catch (e) {}
      return;
    }
    if (name === "X1408S-RETRY") {
      var match = /attempt=(\d+)/.exec(text);
      if (match && +match[1] >= 5) {
        runActive = false;
        runFinished = true;
        if (picker) picker.disabled = false;
        report("failed", 0, "Échec après 5 tentatives", text);
        try { sessionStorage.removeItem(RUN_KEY); } catch (e) {}
      } else {
        report("running", 0, "Nouvelle tentative 14.05", text);
      }
      return;
    }
    var pct = window.__PMAP && Number(window.__PMAP[name]);
    if (pct > 0) report("running", pct, name + (text ? " " + text : ""));
    if (/^(X1408S-ERR|X1408S-RWERR|X1408S-WORKER-ERR)$/.test(name)) {
      runActive = false;
      runFinished = true;
      if (picker) picker.disabled = false;
      report("failed", 0, name, text);
      try { sessionStorage.removeItem(RUN_KEY); } catch (e) {}
    }
  };

  window.__GRONDINES_SEND_TAIL = function (reason, text) {
    var detail = String(text || "").slice(-1200);
    var payload = JSON.stringify({ items: [{ tag: "FW14.05-" + String(reason || "LOG"), detail: detail }] });
    if (navigator.sendBeacon) {
      try { navigator.sendBeacon(apiUrl("/logbatch"), payload); return; } catch (e) {}
    }
    log("FW14.05-" + String(reason || "LOG"), detail);
  };

  window.addEventListener("error", function (event) {
    var detail = event && event.message ? event.message : "JavaScript error";
    runActive = false;
    runFinished = true;
    if (picker) picker.disabled = false;
    log("FW14.05-JS-ERR", detail);
    report("failed", 0, "Erreur JavaScript", detail);
    try { sessionStorage.removeItem(RUN_KEY); } catch (e) {}
  });
  window.addEventListener("pagehide", function () {
    flushLogs();
  });

  heartbeat();
  progressTimer = setInterval(heartbeat, 5000);
  fontCheck();
  try {
    if (sessionStorage.getItem(RUN_KEY) === "1") {
      runActive = true;
      setTimeout(function () {
        if (relayReady && fontReady) {
          setStatus("NOUVELLE TENTATIVE", "run");
          startExploit();
        }
      }, 900);
    }
  } catch (e) {}
})();
