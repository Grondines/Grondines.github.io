const FEED_LIMIT = 1000;
const COMMAND_TTL_MS = 300000;
const COMMAND_WAIT_MS = 25000;
const FEED_WAIT_MS = 20000;
const AFTERGLOW_TOTAL = 5;
const AFTERGLOW_MODES = new Set(["ps4hen", "goldhen", "nexhen"]);
const KEX_TOTAL = 100;
const KEX_MODES = new Set(["goldhen"]);

function firmwareValue(raw) {
  return raw === "14.02" || raw === "14.05" ? raw : "14.04";
}

const STAGES = {
  ps4hen: [
    ["kernel chain + .text patches", "stages/01_fire_bh.js", null,
      ["\"JLE\":true", "\"bad\":0,\"sy_call\":true"]],
    ["safe-exit gate", null,
      "(function(){return JSON.stringify({safe:window.__SR_SAFE===true,verdict:(window.__SR&&window.__SR.VERDICT)||null});})()",
      "\"verdict\":\"SAFE-TO-DIE\""] ,
    ["HEN loader", "stages/02_hen_def.js", null, "H4 ready"],
    ["payload allowlist", null, "H4.load()", "\"passed\":true"],
    ["map RWX + copy", null, "H4.mapit()", "\"spotBad\":0"],
    ["byte read-back", null, "H4.check()", "\"ready\":true"],
    ["launch", null, "H4.go('LAUNCH')", "\"started\":true"]
  ],
  goldhen: [
    ["kernel chain + .text patches", "stages/01_fire_bh.js", null,
      ["\"JLE\":true", "\"bad\":0,\"sy_call\":true"]],
    ["safe-exit gate", null,
      "(function(){return JSON.stringify({safe:window.__SR_SAFE===true,verdict:(window.__SR&&window.__SR.VERDICT)||null});})()",
      "\"verdict\":\"SAFE-TO-DIE\""] ,
    ["GoldHEN loader", "stages/02_goldhen_def.js", null, "G4 ready"],
    ["GoldHEN payload check", null, "G4.load()", "\"passed\":true"],
    ["GoldHEN map + copy", null, "G4.mapit()", "\"spotBad\":0"],
    ["GoldHEN read-back", null, "G4.check()", "\"ready\":true"],
    ["GoldHEN launch", null, "G4.go('LAUNCH')", "\"started\":true"]
  ],
  nexhen: [
    ["kernel chain + .text patches", "stages/01_fire_bh.js", null,
      ["\"JLE\":true", "\"bad\":0,\"sy_call\":true"]],
    ["safe-exit gate", null,
      "(function(){return JSON.stringify({safe:window.__SR_SAFE===true,verdict:(window.__SR&&window.__SR.VERDICT)||null});})()",
      "\"verdict\":\"SAFE-TO-DIE\""] ,
    ["NexHEN loader", "stages/02_nexhen_def.js", null, "N4 ready"],
    ["NexHEN payload check", null, "N4.load()", "\"passed\":true"],
    ["NexHEN map + copy", null, "N4.mapit()", "\"spotBad\":0"],
    ["NexHEN read-back", null, "N4.check()", "\"ready\":true"],
    ["NexHEN launch", null, "N4.go('LAUNCH')", "\"started\":true"]
  ]
};

function freshState() {
  return {
    feed: [], nextId: 0, queue: [], inflight: null, lastPoll: 0,
    jb: { state: "idle", step: 0, total: 7, phase: "", ok: null,
      err: null, steps: [], started: null, session: null, mode: null,
      fw: null, current: null }
  };
}

function jsonResponse(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function textResponse(value, status = 200) {
  return new Response(value, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }
  });
}

function cors(response) {
  const headers = new Headers(response.headers);
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  headers.set("Access-Control-Allow-Headers", "Content-Type");
  headers.set("Access-Control-Max-Age", "86400");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function gateCandidates(raw) {
  const out = [String(raw)];
  let value = String(raw);
  for (let i = 0; i < 4; i++) {
    const trimmed = value.trim();
    if (trimmed.length < 2 || trimmed[0] !== "\"" || trimmed[trimmed.length - 1] !== "\"") break;
    try { value = JSON.parse(trimmed); } catch (_) { break; }
    if (typeof value !== "string") break;
    out.push(value);
  }
  return out;
}

function gatePass(raw, gate) {
  const candidates = gateCandidates(raw);
  const gates = Array.isArray(gate) ? gate : [gate];
  return gates.every((needle) => candidates.some((candidate) => candidate.includes(needle)));
}

function safeRoute(request) {
  const url = new URL(request.url);
  return url.pathname.replace(/\/$/, "") || "/";
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return cors(new Response(null, { status: 204 }));
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return cors(jsonResponse({ ok: true, service: "grondines-hen-relay",
        transport: "durable-object", version: "relay-4-fw1405" }));
    }
    if (request.method === "GET" && safeRoute(request) === "/sessions") {
      try {
        const registry = env.RELAY.get(env.RELAY.idFromName("__registry__"));
        return cors(await registry.fetch("https://registry/sessions"));
      } catch (error) {
        return cors(jsonResponse({ ok: false, why: String(error) }, 500));
      }
    }
    const session = url.searchParams.get("session");
    if (!session || session.length > 128) {
      return cors(jsonResponse({ ok: false, why: "missing or invalid session" }, 400));
    }
    try {
      if (request.method === "GET" && safeRoute(request) === "/jb") {
        try {
          const mode = (url.searchParams.get("mode") || "").slice(0, 32);
          const ua = (request.headers.get("User-Agent") || "").slice(0, 300);
          const fw = firmwareValue(url.searchParams.get("fw"));
          const target = "https://registry/record?session=" + encodeURIComponent(session)
            + "&mode=" + encodeURIComponent(mode) + "&fw=" + encodeURIComponent(fw)
            + "&ua=" + encodeURIComponent(ua);
          ctx.waitUntil(env.RELAY.get(env.RELAY.idFromName("__registry__"))
            .fetch(target).then(() => {}).catch(() => {}));
        } catch (_) { }
      }
      const id = env.RELAY.idFromName(session);
      const stub = env.RELAY.get(id);
      return cors(await stub.fetch(request));
    } catch (error) {
      return cors(jsonResponse({ ok: false, why: String(error) }, 500));
    }
  }
};

export class Relay {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.cmdWaiters = [];
    this.feedWaiters = [];
    this.lock = Promise.resolve();
    this.ready = ctx.blockConcurrencyWhile(async () => {
      this.data = await ctx.storage.get("state") || freshState();
      this.lastPollPersisted = this.data.lastPoll || 0;
      this.lastLogPersisted = 0;
    });
  }

  async exclusive(action) {
    const previous = this.lock;
    let release;
    this.lock = new Promise((resolve) => { release = resolve; });
    await previous;
    try { return await action(); }
    finally { release(); }
  }

  async persist() {
    await this.ctx.storage.put("state", this.data);
    this.lastPollPersisted = this.data.lastPoll || 0;
  }

  append(kind, message) {
    this.data.feed.push({ i: this.data.nextId++, k: kind, t: String(message).slice(0, 4096), ts: Date.now() });
    if (this.data.feed.length > FEED_LIMIT) this.data.feed.splice(0, this.data.feed.length - FEED_LIMIT);
    this.notifyFeedWaiters();
  }

  outValue(since) {
    if (since > this.data.nextId) since = 0;
    const items = this.data.feed.filter((entry) => entry.i >= since);
    return { n: items.length ? items[items.length - 1].i + 1 : since,
      items, pending: this.data.queue.length };
  }

  notifyFeedWaiters() {
    const ready = this.feedWaiters.filter((waiter) => waiter.active && this.data.nextId > waiter.since);
    for (const waiter of ready) {
      waiter.finish(jsonResponse(this.outValue(waiter.since)));
    }
    this.feedWaiters = this.feedWaiters.filter((waiter) => waiter.active);
  }

  async loadStage(path) {
    const base = String(this.env.ASSET_BASE || "https://grondines.github.io").replace(/\/$/, "");
    const url = base + "/" + path.replace(/^\//, "") + "?relay=" + Date.now();
    const response = await fetch(url, { cache: "no-store" });
    if (!response.ok) throw new Error("HTTP " + response.status + " loading " + path);
    return await response.text();
  }

  async startStage(index, mode) {
    const stage = STAGES[mode][index];
    let command;
    try {
      command = stage[1] ? await this.loadStage(stage[1]) : stage[2];
      if (typeof command !== "string" || command.length === 0) throw new Error("empty command for " + stage[0]);
    } catch (error) {
      await this.exclusive(async () => {
        this.data.jb.state = "failed";
        this.data.jb.ok = false;
        this.data.jb.err = String(error);
        this.append("err", this.data.jb.err);
        await this.persist();
      });
      return;
    }
    await this.exclusive(async () => {
      if (this.data.jb.state !== "running" || this.data.jb.mode !== mode) return;
      const current = { index, label: stage[0], gate: stage[3] };
      this.data.jb.current = current;
      this.data.jb.step = index + 1;
      this.data.jb.phase = stage[0];
      this.append("log", "JB" + (index + 1) + "-SEND  " + stage[0] + "  (" + command.length + " B)");
      this.data.queue.push(command);
      await this.persist();
      await this.dispatchCommandWaiter();
    });
  }

  async dispatchCommandWaiter() {
    if (this.data.inflight || !this.data.queue.length) return;
    while (this.cmdWaiters.length) {
      const waiter = this.cmdWaiters.shift();
      if (!waiter.active) continue;
      const command = this.data.queue.shift();
      this.data.inflight = { command, at: Date.now(), tries: 1 };
      await this.persist();
      waiter.finish(textResponse(command));
      return;
    }
  }

  async commandPoll() {
    let resolveWait;
    const waiting = new Promise((resolve) => { resolveWait = resolve; });
    const waiter = {
      active: true,
      finish: (response) => {
        if (!waiter.active) return;
        waiter.active = false;
        clearTimeout(waiter.timer);
        resolveWait(response);
      }
    };
    waiter.timer = setTimeout(() => {
      waiter.finish(new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } }));
      this.cmdWaiters = this.cmdWaiters.filter((item) => item !== waiter);
    }, COMMAND_WAIT_MS);

    const immediate = await this.exclusive(async () => {
      const polledAt = Date.now();
      this.data.lastPoll = polledAt;
      let mustPersist = false;
      if (this.data.inflight && Date.now() - this.data.inflight.at > COMMAND_TTL_MS) {
        this.append("log", "CMD-DROPPED  no result after " + COMMAND_TTL_MS / 1000 + "s");
        this.data.inflight = null;
        mustPersist = true;
      }
      if (this.data.inflight) {
        return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
      }
      if (this.data.queue.length) {
        const command = this.data.queue.shift();
        this.data.inflight = { command, at: Date.now(), tries: 1 };
        await this.persist();
        return textResponse(command);
      }
      this.cmdWaiters.push(waiter);
      if (mustPersist || !this.lastPollPersisted || polledAt - this.lastPollPersisted > 10000) {
        await this.persist();
      }
      return null;
    });
    if (immediate) {
      waiter.active = false;
      clearTimeout(waiter.timer);
      return immediate;
    }
    return waiting;
  }

  async outPoll(since) {
    let resolveWait;
    const waiting = new Promise((resolve) => { resolveWait = resolve; });
    const waiter = {
      active: true,
      since,
      finish: (response) => {
        if (!waiter.active) return;
        waiter.active = false;
        clearTimeout(waiter.timer);
        resolveWait(response);
      }
    };
    waiter.timer = setTimeout(() => {
      waiter.finish(jsonResponse(this.outValue(since)));
      this.feedWaiters = this.feedWaiters.filter((item) => item !== waiter);
    }, FEED_WAIT_MS);
    const immediate = await this.exclusive(async () => {
      if (since > this.data.nextId || this.data.feed.some((entry) => entry.i >= since)) {
        return jsonResponse(this.outValue(since));
      }
      this.feedWaiters.push(waiter);
      return null;
    });
    if (immediate) {
      waiter.active = false;
      clearTimeout(waiter.timer);
      return immediate;
    }
    return waiting;
  }

  async begin(mode, session, fw) {
    const firmware = firmwareValue(fw);
    if (firmware === "14.02") {
      if (!AFTERGLOW_MODES.has(mode)) {
        return jsonResponse({ ok: false, why: "unknown or unavailable HEN mode" });
      }
      const start = await this.exclusive(async () => {
        const alive = this.data.lastPoll && Date.now() - this.data.lastPoll < 32000;
        if (!alive) return { error: "PS4 page is not connected; reload it and wait for the buttons" };
        if (this.data.jb.state === "running") return { error: "already running" };
        if (this.data.jb.state === "done" && this.data.jb.session === session) return { error: "already done" };
        if (this.data.jb.state === "failed" || this.data.jb.state === "done") {
          this.append("log", "JB-RESET  new run after previous " + this.data.jb.state);
        }
        this.data.jb = {
          state: "running", step: 0, total: AFTERGLOW_TOTAL,
          phase: "démarrage Afterglow " + firmware + " (" + mode + ")", ok: null,
          err: null, steps: [], started: new Date().toISOString(),
          session, mode, fw: firmware, current: null
        };
        await this.persist();
        return { ok: true };
      });
      if (!start.ok) return jsonResponse({ ok: false, why: start.error });
      return jsonResponse({ ok: true, state: "running", fw: firmware, mode,
        total: AFTERGLOW_TOTAL, from: 1 });
    }
    if (firmware === "14.05") {
      if (!KEX_MODES.has(mode)) {
        return jsonResponse({ ok: false, why: "unknown or unavailable HEN mode" });
      }
      const start = await this.exclusive(async () => {
        const alive = this.data.lastPoll && Date.now() - this.data.lastPoll < 32000;
        if (!alive) return { error: "PS4 page is not connected; reload it and wait for the button" };
        if (this.data.jb.state === "running") return { error: "already running" };
        if (this.data.jb.state === "done" && this.data.jb.session === session) return { error: "already done" };
        if (this.data.jb.state === "failed" || this.data.jb.state === "done") {
          this.append("log", "JB-RESET  new run after previous " + this.data.jb.state);
        }
        this.data.jb = {
          state: "running", step: 0, total: KEX_TOTAL,
          phase: "démarrage GoldHEN 14.05", ok: null, err: null, steps: [],
          started: new Date().toISOString(), session, mode, fw: firmware, current: null
        };
        await this.persist();
        return { ok: true };
      });
      if (!start.ok) return jsonResponse({ ok: false, why: start.error });
      return jsonResponse({ ok: true, state: "running", fw: firmware, mode,
        total: KEX_TOTAL, from: 1 });
    }
    if (!STAGES[mode]) return jsonResponse({ ok: false, why: "unknown or unavailable HEN mode" });
    const start = await this.exclusive(async () => {
      const alive = this.data.lastPoll && Date.now() - this.data.lastPoll < 32000;
      if (!alive) return { error: "PS4 page is not connected; reload it and wait for the buttons" };
      if (this.data.jb.state === "running") return { error: "already running" };
      if (this.data.jb.state === "done" && this.data.jb.session === session) return { error: "already done" };
      if (this.data.jb.state === "failed" || this.data.jb.state === "done") {
        this.append("log", "JB-RESET  new run after previous " + this.data.jb.state);
      }
      this.data.jb = {
        state: "running", step: 0, total: STAGES[mode].length,
        phase: "starting " + mode, ok: null, err: null, steps: [],
        started: new Date().toISOString(), session, mode, fw: firmware, current: null
      };
      await this.persist();
      return { ok: true };
    });
    if (!start.ok) return jsonResponse({ ok: false, why: start.error });
    await this.startStage(0, mode);
    return jsonResponse({ ok: true, state: "running", from: 1, mode,
      fw: firmware, total: STAGES[mode].length });
  }

  async receiveResult(raw) {
    let next = null;
    await this.exclusive(async () => {
      this.data.inflight = null;
      this.append("res", raw);
      const jb = this.data.jb;
      const current = jb.current;
      if (jb.state === "running" && current) {
        const good = gatePass(raw, current.gate);
        jb.steps.push({ n: current.index + 1, label: current.label, ok: good,
          gate: current.gate, res: String(raw).slice(0, 400) });
        this.append("log", "JB" + (current.index + 1) + "-" + (good ? "OK" : "GATE-FAILED")
          + "  " + current.label + "  gate " + JSON.stringify(current.gate)
          + (good ? " present" : " absent"));
        if (!good) {
          jb.state = "failed";
          jb.ok = false;
          jb.err = "step " + (current.index + 1) + " (" + current.label
            + "): the console's answer does not contain the required gate; stopping before the next step";
          this.append("err", jb.err);
        } else if (current.index + 1 >= STAGES[jb.mode].length) {
          jb.state = "done";
          jb.ok = true;
          jb.phase = jb.mode + " launched";
          jb.current = null;
          this.append("log", "JB-DONE  " + jb.mode + ": all " + jb.steps.length + " gates passed; payload thread started");
        } else {
          next = { index: current.index + 1, mode: jb.mode };
          jb.current = null;
        }
      }
      await this.persist();
    });
    if (next) await this.startStage(next.index, next.mode);
  }

  async handle(request) {
    const url = new URL(request.url);
    const route = safeRoute(request);
    if (request.method === "GET" && route === "/record") {
      const registrySession = (url.searchParams.get("session") || "").slice(0, 128);
      if (!registrySession) return textResponse("no session");
      const entry = {
        session: registrySession,
        mode: (url.searchParams.get("mode") || "").slice(0, 32),
        fw: firmwareValue(url.searchParams.get("fw")),
        ua: (url.searchParams.get("ua") || "").slice(0, 300),
        ts: Date.now()
      };
      return this.exclusive(async () => {
        const recent = Array.isArray(this.data.recent) ? this.data.recent : [];
        const kept = recent.filter((item) => item && item.session !== entry.session);
        kept.push(entry);
        this.data.recent = kept.slice(-100);
        await this.persist();
        return textResponse("ok");
      });
    }
    if (request.method === "GET" && route === "/sessions") {
      return this.exclusive(async () => jsonResponse({
        ok: true,
        recent: (Array.isArray(this.data.recent) ? this.data.recent : []).slice().reverse()
      }));
    }
    if (request.method === "GET" && route === "/cmd") return this.commandPoll();
    if (request.method === "GET" && route === "/hb") {
      return this.exclusive(async () => {
        const now = Date.now();
        this.data.lastPoll = now;
        if (now - this.lastPollPersisted > 10000) await this.persist();
        return jsonResponse({ ok: true, page_alive: true, ts: now });
      });
    }
    if (request.method === "GET" && route === "/out") {
      const since = Math.max(0, parseInt(url.searchParams.get("since") || "0", 10) || 0);
      return this.outPoll(since);
    }
    if (request.method === "GET" && route === "/jb") {
      const mode = (url.searchParams.get("mode") || "ps4hen").toLowerCase();
      const session = (url.searchParams.get("session") || "").slice(0, 128);
      const fw = firmwareValue(url.searchParams.get("fw"));
      return this.begin(mode, session, fw);
    }
    if (request.method === "GET" && route === "/jbstat") {
      return this.exclusive(async () => {
        const jb = { ...this.data.jb, steps: [...this.data.jb.steps] };
        jb.page_alive = !!(this.data.lastPoll && Date.now() - this.data.lastPoll < 32000);
        jb.tail = this.data.feed.filter((entry) => entry.k === "log").slice(-14).map((entry) => entry.t);
        return jsonResponse(jb);
      });
    }
    if (request.method === "GET" && route === "/stat") {
      return this.exclusive(async () => jsonResponse({ ok: true,
        last_poll_age: this.data.lastPoll ? (Date.now() - this.data.lastPoll) / 1000 : null,
        page_alive: !!(this.data.lastPoll && Date.now() - this.data.lastPoll < 32000),
        queued: this.data.queue.length,
        inflight: this.data.inflight ? String(this.data.inflight.command).slice(0, 120) : null,
        inflight_tries: this.data.inflight ? this.data.inflight.tries : 0,
        feed_len: this.data.nextId }));
    }
    if (request.method === "GET" && route === "/flush") {
      return this.exclusive(async () => {
        const dropped = this.data.queue.length;
        const had = !!this.data.inflight;
        this.data.queue = [];
        this.data.inflight = null;
        this.append("log", "CMD-FLUSHED  " + dropped + " queued dropped, inflight " + (had ? "dropped" : "none"));
        await this.persist();
        return jsonResponse({ ok: true, dropped, inflight_cleared: had });
      });
    }
    if (request.method === "POST" && route === "/result") {
      await this.receiveResult(await request.text());
      return textResponse("ok");
    }
    if (request.method === "POST" && route === "/send") {
      const command = (await request.text()).trim();
      return this.exclusive(async () => {
        if (command) {
          this.data.queue.push(command);
          this.append("cmd", command);
          await this.persist();
          await this.dispatchCommandWaiter();
        }
        return jsonResponse({ ok: !!command, pending: this.data.queue.length });
      });
    }
    if (request.method === "POST" && route === "/t") {
      const raw = await request.text();
      const form = new URLSearchParams(raw);
      const tag = form.get("tag") || "";
      const detail = form.get("detail") || "";
      return this.exclusive(async () => {
        this.append("log", tag.padEnd(24, " ").slice(0, 24) + " " + detail);
        const now = Date.now();
        if (now - this.lastLogPersisted > 1500) {
          await this.persist();
          this.lastLogPersisted = now;
        }
        return textResponse("ok");
      });
    }
    if (request.method === "POST" && route === "/logbatch") {
      let body;
      try { body = JSON.parse(await request.text()); } catch (_) {
        return jsonResponse({ ok: false, why: "invalid JSON" }, 400);
      }
      const items = Array.isArray(body && body.items) ? body.items.slice(0, 200) : [];
      return this.exclusive(async () => {
        for (const item of items) {
          if (!item || typeof item !== "object") continue;
          const tag = String(item.tag == null ? "" : item.tag).slice(0, 24);
          const detail = String(item.detail == null ? "" : item.detail).slice(0, 1200);
          this.append("log", tag.padEnd(24, " ").slice(0, 24) + " " + detail);
        }
        const now = Date.now();
        if (now - this.lastLogPersisted > 1500) {
          await this.persist();
          this.lastLogPersisted = now;
        }
        return textResponse("ok");
      });
    }
    if (request.method === "POST" && route === "/jbprogress") {
      let body;
      try { body = JSON.parse(await request.text()); } catch (_) {
        return jsonResponse({ ok: false, why: "invalid JSON" }, 400);
      }
      if (!body || typeof body !== "object") {
        return jsonResponse({ ok: false, why: "invalid progress payload" }, 400);
      }
      const sessionParam = (url.searchParams.get("session") || "").slice(0, 128);
      return this.exclusive(async () => {
        const jb = this.data.jb;
        if (!jb || jb.session !== sessionParam) {
          return jsonResponse({ ok: false, why: "session does not match the active run" }, 409);
        }
        if (jb.fw !== "14.02" && jb.fw !== "14.05") {
          return jsonResponse({ ok: false, why: "progress endpoint is only for 14.02 or 14.05 runs" }, 409);
        }
        if (jb.state === "done" || jb.state === "failed") {
          return jsonResponse({ ok: true, ignored: true, state: jb.state });
        }
        const state = String(body.state || "");
        const phase = body.phase != null ? String(body.phase).slice(0, 160) : "";
        if (state === "running") {
          const step = Number.isFinite(+body.step)
            ? Math.max(0, Math.min(jb.total || (jb.fw === "14.05" ? KEX_TOTAL : AFTERGLOW_TOTAL), Math.floor(+body.step)))
            : jb.step;
          if (step > (jb.step || 0)) {
            jb.step = step;
            if (phase) jb.phase = phase;
          } else if (jb.fw === "14.05" && step === 0 && /tentative/i.test(phase)) {
            jb.step = 0;
            jb.phase = phase;
          } else if (phase && step === jb.step) {
            jb.phase = phase;
          }
        } else if (state === "done") {
          jb.state = "done";
          jb.ok = true;
          jb.step = jb.total || (jb.fw === "14.05" ? KEX_TOTAL : AFTERGLOW_TOTAL);
          jb.phase = phase || (jb.fw === "14.05" ? "GoldHEN 14.05 lancé" : jb.mode + " (14.02 Afterglow) lancé");
          this.append("log", "JB-DONE  " + jb.mode + " (fw " + jb.fw + "): " + jb.phase);
        } else if (state === "failed") {
          jb.state = "failed";
          jb.ok = false;
          jb.phase = phase || "failed";
          jb.err = String(body.err || (jb.fw === "14.05" ? "GoldHEN 14.05 failed" : "Afterglow failed")).slice(0, 500);
          this.append("err", jb.err);
        } else {
          return jsonResponse({ ok: false, why: "unknown progress state" }, 400);
        }
        await this.persist();
        return jsonResponse({ ok: true, state: jb.state, step: jb.step });
      });
    }
    return textResponse("not found", 404);
  }

  async fetch(request) {
    try {
      await this.ready;
      return await this.handle(request);
    } catch (error) {
      return jsonResponse({ ok: false, why: String(error) }, 500);
    }
  }
}
