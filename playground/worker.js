/* Vard Playground Web Worker — isolates static/WASM execution off the UI thread. */
"use strict";

const WASM_FETCH_TIMEOUT_MS = 8000;

function stripCommentsAndStrings(src) {
  let out = "";
  let inStr = false;
  let inComment = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inComment) {
      if (ch === "\n") {
        inComment = false;
        out += "\n";
      } else {
        out += " ";
      }
      continue;
    }
    if (inStr) {
      if (ch === "\\" && i + 1 < src.length) {
        out += src[i + 1] === "\n" ? "\n" : "  ";
        i += 1;
      } else if (ch === "\"") {
        inStr = false;
        out += " ";
      } else {
        out += ch === "\n" ? "\n" : " ";
      }
      continue;
    }
    if (ch === "#") {
      inComment = true;
      out += " ";
    } else if (ch === "\"") {
      inStr = true;
      out += " ";
    } else {
      out += ch;
    }
  }
  return out;
}

function lineIndent(line) {
  const m = line.match(/^[ \t]*/);
  if (!m) return 0;
  return m[0].replace(/\t/g, "    ").length;
}

function analyzeStatic(src) {
  const cleaned = stripCommentsAndStrings(src);
  const lines = cleaned.split("\n");
  const effects = [
    { cap: "net", re: /\bnet\.(get|post|request)\s*\(/ },
    { cap: "files.read", re: /\bfiles\.(read|exists|list)\s*\(/ },
    { cap: "files.write", re: /\bfiles\.(write|append|delete)\s*\(/ },
    { cap: "env", re: /\benv\.(get|has|keys)\s*\(/ },
  ];
  const detected = new Set();
  const diags = [];
  let activeFn = null;
  let fnNeeds = new Set();
  let cellStack = [];

  lines.forEach((line, idx) => {
    if (!line.trim()) return;
    const indent = lineIndent(line);
    while (cellStack.length > 0 && indent <= cellStack[cellStack.length - 1].indent) {
      cellStack.pop();
    }

    const fnMatch = line.match(/^fn\s+([a-zA-Z_]\w*)\b([^:]*):/);
    if (fnMatch) {
      activeFn = fnMatch[1];
      fnNeeds = new Set();
      cellStack = [];
      const nm = fnMatch[2].match(/\bneeds\s+(.+)$/);
      if (nm) {
        nm[1]
          .split(/[\s,\[\]]+/)
          .filter(Boolean)
          .forEach((c) => fnNeeds.add(c));
      }
      return;
    }
    const cellMatch = line.match(/\bcell\s+allow\s*\[([^\]]*)\]/);
    if (cellMatch) {
      const rawAllows = new Set(
        cellMatch[1]
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      );
      const effectiveAllows = cellStack.length > 0
        ? new Set([...rawAllows].filter((c) => cellStack[cellStack.length - 1].allows.has(c)))
        : rawAllows;
      cellStack.push({ indent, allows: effectiveAllows });
      return;
    }
    const inCell = cellStack.length > 0;
    const cellAllows = inCell ? cellStack[cellStack.length - 1].allows : null;
    for (const ef of effects) {
      const m = line.match(ef.re);
      if (!m) continue;
      detected.add(ef.cap);
      const allowed = inCell ? cellAllows.has(ef.cap) : fnNeeds.has(ef.cap);
      if (!allowed) {
        diags.push({
          status: "error",
          code: inCell ? "E0405" : "E0401",
          message: inCell
            ? "Capability not granted to cell"
            : "Undeclared capability access",
          location: { file: "main.vd", line: idx + 1, col: m.index + 1 },
          context: `Call to '${m[0].replace("(", "")}' requires '${ef.cap}' capability.`,
          remediation: inCell
            ? `Add '${ef.cap}' to cell allow [...]`
            : `Add 'needs ${ef.cap}' to function '${activeFn || "main"}' or enclose call in 'cell allow [${ef.cap}]:'`,
        });
      }
    }
  });

  return {
    mode: "static",
    ok: diags.length === 0,
    capabilities: Array.from(detected),
    diagnostics: diags,
  };
}

let wasmInstance = null;
let wasmReady = false;
let wasmCanRun = false;

async function initWasm() {
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller
    ? setTimeout(() => controller.abort(), WASM_FETCH_TIMEOUT_MS)
    : null;
  try {
    const resp = await fetch("./vard.wasm", controller ? { signal: controller.signal } : undefined);
    if (!resp.ok) {
      return false;
    }
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    if (
      instance.exports &&
      typeof instance.exports.vard_check_json === "function"
    ) {
      wasmInstance = instance;
      wasmReady = true;
      wasmCanRun = typeof instance.exports.vard_run_json === "function";
      return true;
    }
  } catch (_) {
    // Graceful fallback to static analyzer when vard.wasm is not available or times out.
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
  return false;
}

const initPromise = initWasm().then((ok) => {
  self.postMessage({ type: "ready", wasm: ok, canRun: wasmCanRun });
  return ok;
});

function callWasmJson(fnName, input) {
  const exp = wasmInstance.exports;
  if (
    typeof exp[fnName] !== "function" ||
    typeof exp.vard_alloc !== "function" ||
    typeof exp.vard_dealloc !== "function" ||
    !exp.memory
  ) {
    throw new Error("WASM exports incomplete.");
  }
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const srcBytes = enc.encode(input);
  const inPtr = exp.vard_alloc(srcBytes.length);
  if (!inPtr) {
    throw new Error("vard_alloc failed (out of memory).");
  }
  try {
    if (srcBytes.length > 0) {
      new Uint8Array(exp.memory.buffer, inPtr, srcBytes.length).set(srcBytes);
    }
    const outPtr = exp[fnName](inPtr, srcBytes.length);
    if (!outPtr) {
      throw new Error(`${fnName} returned null pointer.`);
    }
    const view = new DataView(exp.memory.buffer);
    const len = view.getUint32(outPtr, true);
    const text = dec.decode(new Uint8Array(exp.memory.buffer, outPtr + 4, len));
    if (typeof exp.vard_free_result === "function") {
      exp.vard_free_result(outPtr);
    }
    return JSON.parse(text);
  } finally {
    exp.vard_dealloc(inPtr, srcBytes.length);
  }
}

self.addEventListener("message", async (ev) => {
  const msg = ev.data || {};
  if (msg.type !== "check" && msg.type !== "run") return;
  await initPromise;
  const reqId = msg.id;
  const source = typeof msg.source === "string" ? msg.source : "";
  try {
    if (msg.type === "run") {
      if (!wasmReady || !wasmCanRun || !wasmInstance) {
        self.postMessage({
          type: "error",
          id: reqId,
          message:
            "Browser WASM runtime not loaded. Run `playground/build_wasm.sh` and serve over HTTP.",
        });
        return;
      }
      const result = callWasmJson("vard_run_json", source);
      self.postMessage({
        type: "run_result",
        id: reqId,
        mode: "wasm",
        ok: Boolean(result.ok),
        capabilities: Array.isArray(result.capabilities)
          ? result.capabilities
          : [],
        diagnostics: Array.isArray(result.diagnostics)
          ? result.diagnostics
          : [],
        stdout: typeof result.stdout === "string" ? result.stdout : "",
        stderr: typeof result.stderr === "string" ? result.stderr : "",
        value: result.value ?? null,
        error: result.error ?? null,
      });
      return;
    }

    if (wasmReady && wasmInstance) {
      const result = callWasmJson("vard_check_json", source);
      self.postMessage({
        type: "result",
        id: reqId,
        mode: "wasm",
        ok: Boolean(result.ok),
        capabilities: Array.isArray(result.capabilities)
          ? result.capabilities
          : analyzeStatic(source).capabilities,
        diagnostics: Array.isArray(result.diagnostics)
          ? result.diagnostics
          : [],
      });
      return;
    }
    const res = analyzeStatic(source);
    self.postMessage({ type: "result", id: reqId, ...res });
  } catch (err) {
    self.postMessage({
      type: "error",
      id: reqId,
      message: err && err.message ? err.message : String(err),
    });
  }
});
