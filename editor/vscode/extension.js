const cp = require("child_process");
const vscode = require("vscode");

let lspProc = null;
let diagCollection = null;
let nextId = 1;
const pending = new Map();
let readBuf = Buffer.alloc(0);

function sendRpc(payload) {
  if (!lspProc || !lspProc.stdin.writable) return;
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
  lspProc.stdin.write(Buffer.concat([header, body]));
}

function requestRpc(method, params) {
  const id = nextId++;
  return new Promise((resolve) => {
    pending.set(id, resolve);
    sendRpc({ jsonrpc: "2.0", id, method, params });
  });
}

function handleMessage(msg) {
  if (msg.id && pending.has(msg.id)) {
    const resolve = pending.get(msg.id);
    pending.delete(msg.id);
    resolve(msg.result);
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

function startLsp() {
  const bin = vscode.workspace.getConfiguration("vard").get("serverPath") || "vard";
  lspProc = cp.spawn(bin, ["lsp"], { stdio: ["pipe", "pipe", "pipe"] });
  lspProc.stdout.on("data", (chunk) => {
    readBuf = Buffer.concat([readBuf, chunk]);
    while (true) {
      const sep = readBuf.indexOf("\r\n\r\n");
      if (sep === -1) break;
      const header = readBuf.slice(0, sep).toString("ascii");
      const m = header.match(/Content-Length:\s*(\d+)/i);
      if (!m) break;
      const len = parseInt(m[1], 10);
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
  diagCollection = vscode.languages.createDiagnosticCollection("vard");
  context.subscriptions.push(diagCollection);
  startLsp();

  const didOpen = (doc) => {
    if (doc.languageId !== "vard") return;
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
  };

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(didOpen),
    vscode.workspace.onDidChangeTextDocument((e) => {
      if (e.document.languageId !== "vard") return;
      sendRpc({
        jsonrpc: "2.0",
        method: "textDocument/didChange",
        params: {
          textDocument: { uri: e.document.uri.toString(), version: e.document.version },
          contentChanges: [{ text: e.document.getText() }],
        },
      });
    }),
    vscode.languages.registerHoverProvider("vard", {
      async provideHover(doc, pos) {
        const res = await requestRpc("textDocument/hover", {
          textDocument: { uri: doc.uri.toString() },
          position: { line: pos.line, character: pos.character },
        });
        if (!res || !res.contents) return null;
        return new vscode.Hover(new vscode.MarkdownString(res.contents.value));
      },
    }),
    vscode.languages.registerCodeActionsProvider("vard", {
      async provideCodeActions(doc, range) {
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
      },
    })
  );

  vscode.workspace.textDocuments.forEach(didOpen);
}

function deactivate() {
  if (lspProc) {
    sendRpc({ jsonrpc: "2.0", id: nextId++, method: "shutdown", params: null });
    sendRpc({ jsonrpc: "2.0", method: "exit", params: null });
    lspProc.kill();
    lspProc = null;
  }
}

module.exports = { activate, deactivate };
