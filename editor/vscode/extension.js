const cp = require("child_process");
const vscode = require("vscode");

const REQUEST_TIMEOUT_MS = 5000;
const MAX_RESTARTS = 5;
const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;

let lspProc = null;
let diagCollection = null;
let nextId = 1;
const pending = new Map();
let readBuf = Buffer.alloc(0);
let isDeactivating = false;
let restartCount = 0;
let restartTimer = null;
const openDocs = new Set();

function resolveServerBin() {
  if (!vscode.workspace.isTrusted) {
    return "vard";
  }
  return vscode.workspace.getConfiguration("vard").get("serverPath") || "vard";
}

function rejectAllPending(reason) {
  for (const [, entry] of pending) {
    clearTimeout(entry.timer);
    entry.reject(new Error(reason));
  }
  pending.clear();
}

function sendRpc(payload) {
  if (!lspProc || !lspProc.stdin || !lspProc.stdin.writable) return false;
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
  try {
    lspProc.stdin.write(Buffer.concat([header, body]));
    return true;
  } catch (_) {
    return false;
  }
}

function requestRpc(method, params) {
  if (!lspProc) {
    return Promise.reject(new Error("Vard LSP server is not running."));
  }
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`LSP request '${method}' timed out.`));
    }, REQUEST_TIMEOUT_MS);
    pending.set(id, { resolve, reject, timer });
    if (!sendRpc({ jsonrpc: "2.0", id, method, params })) {
      clearTimeout(timer);
      pending.delete(id);
      reject(new Error(`Failed to send LSP request '${method}'.`));
    }
  });
}

function handleMessage(msg) {
  if (msg.id && pending.has(msg.id)) {
    const entry = pending.get(msg.id);
    pending.delete(msg.id);
    clearTimeout(entry.timer);
    entry.resolve(msg.result);
    return;
  }
  if (msg.method === "textDocument/publishDiagnostics" && diagCollection) {
    const uri = vscode.Uri.parse(msg.params.uri);
    const diagnostics = (msg.params.diagnostics || []).map((d) => {
      const range = new vscode.Range(
        d.range.start.line,
        d.range.start.character,
        d.range.end.line,
        d.range.end.character
      );
      const sev =
        d.severity === 2
          ? vscode.DiagnosticSeverity.Warning
          : vscode.DiagnosticSeverity.Error;
      const diag = new vscode.Diagnostic(range, d.message, sev);
      diag.code = d.code;
      diag.source = "vard";
      return diag;
    });
    diagCollection.set(uri, diagnostics);
  }
}

function scheduleRestart() {
  if (isDeactivating || restartTimer || restartCount >= MAX_RESTARTS) return;
  restartCount += 1;
  const delayMs = Math.min(1000 * restartCount, 5000);
  restartTimer = setTimeout(() => {
    restartTimer = null;
    if (!isDeactivating) {
      startLsp();
      reopenOpenDocuments();
    }
  }, delayMs);
}

function sendDidOpen(doc) {
  if (doc.languageId !== "vard") return;
  openDocs.add(doc.uri.toString());
  sendRpc({
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: {
      textDocument: {
        uri: doc.uri.toString(),
        languageId: "vard",
        version: doc.version,
        text: doc.getText(),
      },
    },
  });
}

function reopenOpenDocuments() {
  for (const doc of vscode.workspace.textDocuments) {
    if (doc.languageId === "vard" && openDocs.has(doc.uri.toString())) {
      sendDidOpen(doc);
    }
  }
}

function startLsp() {
  readBuf = Buffer.alloc(0);
  const bin = resolveServerBin();
  let proc;
  try {
    proc = cp.spawn(bin, ["lsp"], { stdio: ["pipe", "pipe", "pipe"] });
  } catch (err) {
    rejectAllPending(`Failed to launch Vard LSP: ${err.message}`);
    scheduleRestart();
    return;
  }
  lspProc = proc;

  proc.on("error", (err) => {
    if (lspProc === proc) {
      lspProc = null;
    }
    rejectAllPending(`Vard LSP error: ${err.message}`);
    scheduleRestart();
  });

  proc.on("exit", (code, signal) => {
    if (lspProc === proc) {
      lspProc = null;
    }
    rejectAllPending(`Vard LSP exited (code=${code}, signal=${signal}).`);
    scheduleRestart();
  });

  proc.stdout.on("data", (chunk) => {
    readBuf = Buffer.concat([readBuf, chunk]);
    while (true) {
      const sep = readBuf.indexOf("\r\n\r\n");
      if (sep === -1) break;
      const header = readBuf.slice(0, sep).toString("ascii");
      const m = header.match(/Content-Length:\s*(\d+)/i);
      if (!m) {
        // Discard malformed header block so framing never stalls.
        readBuf = readBuf.slice(sep + 4);
        continue;
      }
      const len = parseInt(m[1], 10);
      if (!Number.isFinite(len) || len < 0 || len > MAX_MESSAGE_BYTES) {
        readBuf = readBuf.slice(sep + 4);
        continue;
      }
      if (readBuf.length < sep + 4 + len) break;
      const body = readBuf.slice(sep + 4, sep + 4 + len).toString("utf8");
      readBuf = readBuf.slice(sep + 4 + len);
      try {
        handleMessage(JSON.parse(body));
      } catch (_) {}
    }
  });

  sendRpc({ jsonrpc: "2.0", id: nextId++, method: "initialize", params: {} });
}

function activate(context) {
  isDeactivating = false;
  restartCount = 0;
  diagCollection = vscode.languages.createDiagnosticCollection("vard");
  context.subscriptions.push(diagCollection);
  startLsp();

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(sendDidOpen),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      if (doc.languageId !== "vard") return;
      const uri = doc.uri.toString();
      openDocs.delete(uri);
      if (diagCollection) diagCollection.delete(doc.uri);
      sendRpc({
        jsonrpc: "2.0",
        method: "textDocument/didClose",
        params: { textDocument: { uri } },
      });
    }),
    vscode.workspace.onDidChangeTextDocument((e) => {
      if (e.document.languageId !== "vard") return;
      const changes = e.contentChanges.map((c) =>
        c.range
          ? {
              range: {
                start: { line: c.range.start.line, character: c.range.start.character },
                end: { line: c.range.end.line, character: c.range.end.character },
              },
              text: c.text,
            }
          : { text: c.text }
      );
      sendRpc({
        jsonrpc: "2.0",
        method: "textDocument/didChange",
        params: {
          textDocument: { uri: e.document.uri.toString(), version: e.document.version },
          contentChanges: changes.length > 0 ? changes : [{ text: e.document.getText() }],
        },
      });
    }),
    vscode.languages.registerHoverProvider("vard", {
      async provideHover(doc, pos) {
        try {
          const res = await requestRpc("textDocument/hover", {
            textDocument: { uri: doc.uri.toString() },
            position: { line: pos.line, character: pos.character },
          });
          if (!res || !res.contents) return null;
          return new vscode.Hover(new vscode.MarkdownString(res.contents.value));
        } catch (_) {
          return null;
        }
      },
    }),
    vscode.languages.registerCompletionItemProvider(
      "vard",
      {
        async provideCompletionItems(doc, pos) {
          try {
            const res = await requestRpc("textDocument/completion", {
              textDocument: { uri: doc.uri.toString() },
              position: { line: pos.line, character: pos.character },
            });
            const items = (res && res.items) || [];
            return items.map((item) => {
              const ci = new vscode.CompletionItem(item.label, item.kind || vscode.CompletionItemKind.Keyword);
              if (item.detail) ci.detail = item.detail;
              return ci;
            });
          } catch (_) {
            return [];
          }
        },
      },
      ".",
      "["
    ),
    vscode.languages.registerCodeActionsProvider("vard", {
      async provideCodeActions(doc, range) {
        try {
          const res = await requestRpc("textDocument/codeAction", {
            textDocument: { uri: doc.uri.toString() },
            range: {
              start: { line: range.start.line, character: range.start.character },
              end: { line: range.end.line, character: range.end.character },
            },
          });
          return (res || []).map((a) => {
            const action = new vscode.CodeAction(a.title, vscode.CodeActionKind.QuickFix);
            const edit = new vscode.WorkspaceEdit();
            for (const [u, edits] of Object.entries(a.edit?.changes || {})) {
              const uri = vscode.Uri.parse(u);
              for (const e of edits) {
                edit.replace(
                  uri,
                  new vscode.Range(e.range.start.line, e.range.start.character, e.range.end.line, e.range.end.character),
                  e.newText
                );
              }
            }
            action.edit = edit;
            return action;
          });
        } catch (_) {
          return [];
        }
      },
    })
  );

  vscode.workspace.textDocuments.forEach(sendDidOpen);
}

function deactivate() {
  isDeactivating = true;
  if (restartTimer) {
    clearTimeout(restartTimer);
    restartTimer = null;
  }
  rejectAllPending("Vard LSP deactivated.");
  if (lspProc) {
    sendRpc({ jsonrpc: "2.0", id: nextId++, method: "shutdown", params: null });
    sendRpc({ jsonrpc: "2.0", method: "exit", params: null });
    lspProc.kill();
    lspProc = null;
  }
}

module.exports = { activate, deactivate };
