/* Vard Playground UI controller — kept external so CSP forbids 'unsafe-inline' scripts. */
"use strict";

const PRESETS = {
  recovery: `fn main():
    task = cell allow [], timeout 1s, retry 1:
        sys.panic("transient fault")
    when task:
        Ok(_):
            terminal.print("unexpected success")
        Broken(err):
            terminal.print("Recovered safely: kind={err.kind} attempts={err.attempts}")`,
  domain: `choice PaymentStatus:
    Pending
    Paid(receipt_id: Text)
    Failed(reason: Text)

fn process(status: PaymentStatus) -> Text:
    when status:
        Pending: "Awaiting authorization"
        Paid(id): "Receipt #{id}"
        Failed(reason): "Rejected: {reason}"

fn main():
    terminal.print(process(Pending))
    terminal.print(process(Paid(receipt_id: "100")))
    terminal.print(process(Failed(reason: "declined")))`,
  cell: `fn fetch_rate(currency: Text) -> Float needs net:
    res = net.get("https://api.exchange.internal/v1/{currency}")
    res.json.get_float("rate")

fn main():
    task = cell allow [net], timeout 2s, retry 2:
        fetch_rate("EUR")
    when task:
        Ok(rate):
            terminal.print("Current rate: {rate}")
        Broken(err):
            terminal.print("Recovered safely: {err.message}")`,
  violation: `fn fetch_rate(currency: Text) -> Float:
    # Missing 'needs net' triggers E0401!
    res = net.get("https://api.exchange.internal/v1/{currency}")
    res.json.get_float("rate")`,
};

const EXEC_TIMEOUT_MS = 5000;
const LOAD_TIMEOUT_MS = 10000;

const codeEl = document.getElementById("code");
const outEl = document.getElementById("output");
const capsEl = document.getElementById("caps");
const statusEl = document.getElementById("status");
const presetEl = document.getElementById("preset");
const checkBtn = document.getElementById("checkBtn");
const runBtn = document.getElementById("runBtn");
const stopBtn = document.getElementById("stopBtn");

let worker = null;
let workerReady = false;
let wasmCanRun = false;
let pendingAction = null;
let reqSeq = 1;
let activeReqId = null;
let execTimer = null;
let loadTimer = null;

function renderCapPills(capabilities) {
  const detected = new Set(capabilities || []);
  const frag = document.createDocumentFragment();
  for (const cap of ["net", "files.read", "files.write", "env"]) {
    const pill = document.createElement("span");
    const active = detected.has(cap);
    pill.className = active ? "pill active" : "pill";
    pill.textContent = active ? `GATE: ${cap}` : cap;
    frag.appendChild(pill);
  }
  capsEl.replaceChildren(frag);
}

function clearTimers() {
  if (execTimer !== null) {
    clearTimeout(execTimer);
    execTimer = null;
  }
  if (loadTimer !== null) {
    clearTimeout(loadTimer);
    loadTimer = null;
  }
  stopBtn.disabled = true;
}

function spawnWorker() {
  if (worker) {
    worker.terminate();
  }
  workerReady = false;
  wasmCanRun = false;
  runBtn.disabled = true;
  activeReqId = null;
  clearTimers();
  stopBtn.disabled = false;
  loadTimer = setTimeout(() => {
    if (!workerReady) {
      terminateExecution("Playground worker/WASM load timed out after 10s.");
    }
  }, LOAD_TIMEOUT_MS);

  worker = new Worker("./worker.js");
  worker.addEventListener("message", (ev) => {
    const msg = ev.data || {};
    if (msg.type === "ready") {
      workerReady = true;
      wasmCanRun = Boolean(msg.wasm && msg.canRun);
      runBtn.disabled = !wasmCanRun;
      if (loadTimer !== null) {
        clearTimeout(loadTimer);
        loadTimer = null;
      }
      if (activeReqId === null) {
        stopBtn.disabled = true;
      }
      statusEl.textContent = msg.wasm ? "WASM READY" : "STATIC READY";
      statusEl.className = "badge-ok";
      if (pendingAction) {
        const action = pendingAction;
        pendingAction = null;
        dispatch(action, codeEl.value);
      }
      return;
    }
    if (msg.id !== activeReqId) return;
    activeReqId = null;
    clearTimers();
    if (msg.type === "error") {
      statusEl.textContent = "RUNTIME ERROR";
      statusEl.className = "badge-err";
      outEl.textContent = `Worker error: ${msg.message}`;
      return;
    }
    if (msg.type === "result") {
      renderCapPills(msg.capabilities);
      const diags = msg.diagnostics || [];
      const errors = diags.filter((d) => d.status === "error");
      if (errors.length === 0) {
        statusEl.textContent = msg.mode === "wasm" ? "VERIFIED (WASM)" : "VERIFIED";
        statusEl.className = "badge-ok";
        const capText = (msg.capabilities && msg.capabilities.length)
          ? msg.capabilities.join(", ")
          : "none (pure)";
        const warnBlock = diags.length
          ? `\n\nWarnings:\n${diags.map((d) => JSON.stringify(d, null, 2)).join("\n\n")}`
          : "";
        outEl.textContent = `✓ main.vd — types & capabilities verified (${msg.mode})\n\nDetected capabilities: ${capText}${warnBlock}`;
      } else {
        statusEl.textContent = `${errors.length} ERROR(S)`;
        statusEl.className = "badge-err";
        outEl.textContent = diags.map((d) => JSON.stringify(d, null, 2)).join("\n\n");
      }
      return;
    }
    if (msg.type === "run_result") {
      renderCapPills(msg.capabilities);
      const diags = msg.diagnostics || [];
      if (!msg.ok) {
        statusEl.textContent = "FAILED (WASM)";
        statusEl.className = "badge-err";
        const parts = [];
        if (msg.stdout) parts.push(`stdout:\n${msg.stdout}`);
        if (msg.stderr) parts.push(`stderr:\n${msg.stderr}`);
        if (msg.error) parts.push(`error:\n${msg.error}`);
        if (diags.length) parts.push(diags.map((d) => JSON.stringify(d, null, 2)).join("\n\n"));
        outEl.textContent = parts.join("\n\n") || "Execution failed.";
      } else {
        statusEl.textContent = "RAN (WASM)";
        statusEl.className = "badge-ok";
        const parts = [];
        parts.push(msg.stdout ? msg.stdout.trimEnd() : "(no stdout)");
        if (msg.stderr) parts.push(`stderr:\n${msg.stderr.trimEnd()}`);
        if (msg.value && msg.value !== "Unit" && msg.value !== "()") {
          parts.push(`return: ${msg.value}`);
        }
        outEl.textContent = parts.join("\n\n");
      }
    }
  });
  worker.addEventListener("error", (err) => {
    clearTimers();
    activeReqId = null;
    pendingAction = null;
    statusEl.textContent = "WORKER ERROR";
    statusEl.className = "badge-err";
    outEl.textContent = `Worker crashed: ${err.message || err}`;
  });
}

function dispatch(type, source) {
  if (!workerReady) {
    pendingAction = type;
    statusEl.textContent = "LOADING";
    statusEl.className = "badge-warn";
    stopBtn.disabled = false;
    return;
  }
  clearTimers();
  const id = reqSeq++;
  activeReqId = id;
  stopBtn.disabled = false;
  statusEl.textContent = type === "run" ? "RUNNING" : "CHECKING";
  statusEl.className = "badge-warn";
  execTimer = setTimeout(() => {
    if (activeReqId === id) {
      terminateExecution("Execution timed out after 5s and was terminated.");
    }
  }, EXEC_TIMEOUT_MS);
  worker.postMessage({ type, id, source });
}

function terminateExecution(reason) {
  clearTimers();
  activeReqId = null;
  pendingAction = null;
  if (worker) {
    worker.terminate();
    worker = null;
  }
  workerReady = false;
  wasmCanRun = false;
  runBtn.disabled = true;
  statusEl.textContent = "TERMINATED";
  statusEl.className = "badge-err";
  outEl.textContent = reason;
}

presetEl.addEventListener("change", () => {
  codeEl.value = PRESETS[presetEl.value];
  if (!worker) spawnWorker();
  dispatch(wasmCanRun && presetEl.value !== "violation" ? "run" : "check", codeEl.value);
});
checkBtn.addEventListener("click", () => {
  if (!worker) spawnWorker();
  dispatch("check", codeEl.value);
});
runBtn.addEventListener("click", () => {
  if (!worker) spawnWorker();
  dispatch("run", codeEl.value);
});
stopBtn.addEventListener("click", () => terminateExecution("Execution terminated by user."));

codeEl.value = PRESETS.recovery;
renderCapPills([]);
spawnWorker();
dispatch("check", codeEl.value);
