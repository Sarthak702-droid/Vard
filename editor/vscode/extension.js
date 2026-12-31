"use strict";

const cp = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const vscode = require("vscode");

const RPC_TIMEOUT_MS = 5000;
const SHUTDOWN_GRACE_MS = 250;
const MAX_HEADER_BYTES = 64 * 1024;
const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_RESTARTS = 5;
const INSTALL_CMD_UNIX = "curl -fsSL https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.sh | sh";
const INSTALL_CMD_WIN = "irm https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.ps1 | iex";

/**
 * Incremental byte-accurate JSON-RPC Content-Length frame decoder.
 */
class LspFramer {
  constructor(onError) {
    this.buffer = Buffer.alloc(0);
    this.onError = onError;
  }

  _reportError(message) {
    if (typeof this.onError === "function") {
      this.onError(message);
    }
  }

  push(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    const messages = [];
    while (true) {
      const sep = this.buffer.indexOf("\r\n\r\n");
      if (sep === -1) {
        if (this.buffer.length > MAX_HEADER_BYTES) {
          this._reportError(`LSP stream exceeded ${MAX_HEADER_BYTES} bytes without header delimiter; resetting buffer.`);
          this.reset();
        }
        break;
      }
      if (sep > MAX_HEADER_BYTES) {
        this._reportError(`LSP header exceeded ${MAX_HEADER_BYTES} bytes; dropping header.`);
        this.buffer = this.buffer.slice(sep + 4);
        continue;
      }
      const header = this.buffer.slice(0, sep).toString("ascii");
      const match = header.match(/Content-Length:\s*(\d+)/i);
      if (!match) {
        // Drop malformed header block to avoid stalling forever.
        this.buffer = this.buffer.slice(sep + 4);
        continue;
      }
      const len = parseInt(match[1], 10);
      if (!Number.isFinite(len) || len < 0 || len > MAX_MESSAGE_BYTES) {
        this._reportError(`LSP Content-Length (${len}) exceeds cap (${MAX_MESSAGE_BYTES}); dropping header.`);
        this.buffer = this.buffer.slice(sep + 4);
        continue;
      }
      if (this.buffer.length < sep + 4 + len) break;
      const body = this.buffer.slice(sep + 4, sep + 4 + len).toString("utf8");
      this.buffer = this.buffer.slice(sep + 4 + len);
      try {
        messages.push(JSON.parse(body));
      } catch (_) {
        // Ignore unparseable payload.
      }
    }
    if (this.buffer.length > MAX_MESSAGE_BYTES + MAX_HEADER_BYTES) {
      this._reportError(`LSP buffer exceeded ${MAX_MESSAGE_BYTES + MAX_HEADER_BYTES} bytes; resetting buffer.`);
      this.reset();
    }
    return messages;
  }

  reset() {
    this.buffer = Buffer.alloc(0);
  }
}

function isExistingFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch (_) {
    return false;
  }
}

function resolveVardBinary(configuredPath, env = process.env, homeDir = os.homedir(), platform = process.platform) {
  const trimmed = (configuredPath || "").trim();
  if (trimmed && trimmed !== "vard" && trimmed !== "vard.exe") {
    return trimmed;
  }

  const exeName = platform === "win32" ? "vard.exe" : "vard";
  const pathEnv = env.PATH || env.Path || "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    const candidate = path.join(dir, exeName);
    if (isExistingFile(candidate)) {
      return candidate;
    }
  }

  const fallbacks = [
    path.join(homeDir, ".vard", "bin", exeName),
    path.join(homeDir, ".cargo", "bin", exeName),
  ];
  for (const candidate of fallbacks) {
    if (isExistingFile(candidate)) {
      return candidate;
    }
  }

  return exeName;
}

function mapCompletionKind(kindNum) {
  const K = vscode.CompletionItemKind;
  switch (kindNum) {
    case 2: return K.Method;
    case 3: return K.Function;
    case 6: return K.Variable;
    case 9: return K.Module;
    case 14: return K.Keyword;
    case 15: return K.Snippet;
    case 20: return K.EnumMember;
    case 22: return K.Struct;
    default: return K.Text;
  }
}

function toVscodeRange(range) {
  const sl = Math.max(0, range?.start?.line ?? 0);
  const sc = Math.max(0, range?.start?.character ?? 0);
  const el = Math.max(0, range?.end?.line ?? sl);
  const ec = Math.max(0, range?.end?.character ?? sc);
  return new vscode.Range(sl, sc, el, ec);
}

function getConfig() {
  return vscode.workspace.getConfiguration("vard");
}

function isWorkspaceTrusted() {
  return Boolean(vscode.workspace.isTrusted);
}

function getVardBinary() {
  const configured = isWorkspaceTrusted() ? getConfig().get("serverPath") : "vard";
  return resolveVardBinary(configured);
}

function getAllowAllArgs() {
  if (!isWorkspaceTrusted()) return [];
  return getConfig().get("allowAll") ? ["--allow-all"] : [];
}

function getAuditLogPath() {
  if (!isWorkspaceTrusted()) return "";
  return (getConfig().get("auditLogPath") || "").trim();
}

function formatDocWithCli(bin, sourceText) {
  return new Promise((resolve, reject) => {
    let tmpDir = null;
    try {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vard-fmt-"));
      const tmpFile = path.join(tmpDir, "format.vd");
      fs.writeFileSync(tmpFile, sourceText, "utf8");
      cp.execFile(bin, ["fmt", tmpFile], { timeout: 10000 }, (err, _stdout, stderr) => {
        try {
          if (err) {
            reject(new Error((stderr || err.message || "").trim() || "vard fmt failed"));
            return;
          }
          const formatted = fs.readFileSync(tmpFile, "utf8");
          resolve(formatted);
        } finally {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        }
      });
    } catch (err) {
      if (tmpDir) {
        try {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch (_) {}
      }
      reject(err);
    }
  });
}

function activate(context) {
  const output = vscode.window.createOutputChannel("Vard");
  const diagCollection = vscode.languages.createDiagnosticCollection("vard");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = "vard.showQuickMenu";
  statusBar.text = "$(shield) Vard";
  statusBar.tooltip = "Vard Language Server";
  statusBar.show();

  context.subscriptions.push(output, diagCollection, statusBar);

  let lspProc = null;
  let lspReady = false;
  let shuttingDown = false;
  let missingPromptShown = false;
  let restartCount = 0;
  let restartTimer = null;
  let nextId = 1;
  const pending = new Map();

  function traceEnabled() {
    return getConfig().get("trace.server") === "messages";
  }

  function log(msg) {
    output.appendLine(`[vard] ${msg}`);
  }

  function setStatus(text, tooltip) {
    statusBar.text = text;
    if (tooltip) statusBar.tooltip = tooltip;
  }

  function clearPending() {
    for (const [, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.resolve(null);
    }
    pending.clear();
  }

  function sendRpc(payload) {
    if (!lspProc || !lspProc.stdin || !lspProc.stdin.writable) return false;
    if (traceEnabled()) {
      log(`-> ${JSON.stringify(payload)}`);
    }
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
    try {
      lspProc.stdin.write(Buffer.concat([header, body]));
      return true;
    } catch (_) {
      return false;
    }
  }

  function requestRpc(method, params, timeoutMs = RPC_TIMEOUT_MS) {
    if (!lspProc || !lspReady) {
      return Promise.resolve(null);
    }
    const id = nextId++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          resolve(null);
        }
      }, timeoutMs);
      pending.set(id, { resolve, timer });
      if (!sendRpc({ jsonrpc: "2.0", id, method, params })) {
        clearTimeout(timer);
        pending.delete(id);
        resolve(null);
      }
    });
  }

  function notifyDidOpen(doc) {
    if (!lspReady || !doc || doc.languageId !== "vard") return;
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

  function notifyDidChange(doc, contentChanges) {
    if (!lspReady || !doc || doc.languageId !== "vard") return;
    const changes = Array.isArray(contentChanges) && contentChanges.length > 0
      ? contentChanges.map((c) =>
          c.range
            ? {
                range: {
                  start: { line: c.range.start.line, character: c.range.start.character },
                  end: { line: c.range.end.line, character: c.range.end.character },
                },
                text: c.text,
              }
            : { text: c.text }
        )
      : [{ text: doc.getText() }];
    sendRpc({
      jsonrpc: "2.0",
      method: "textDocument/didChange",
      params: {
        textDocument: {
          uri: doc.uri.toString(),
          version: doc.version,
        },
        contentChanges: changes,
      },
    });
  }

  function notifyDidSave(doc) {
    if (!lspReady || !doc || doc.languageId !== "vard") return;
    sendRpc({
      jsonrpc: "2.0",
      method: "textDocument/didSave",
      params: {
        textDocument: { uri: doc.uri.toString() },
      },
    });
  }

  function notifyDidClose(doc) {
    if (!doc || doc.languageId !== "vard") return;
    diagCollection.delete(doc.uri);
    if (!lspReady) return;
    sendRpc({
      jsonrpc: "2.0",
      method: "textDocument/didClose",
      params: {
        textDocument: { uri: doc.uri.toString() },
      },
    });
  }

  function handleMessage(msg) {
    if (!msg || typeof msg !== "object") return;
    if (traceEnabled()) {
      log(`<- ${JSON.stringify(msg)}`);
    }
    if (msg.id !== undefined && pending.has(msg.id)) {
      const entry = pending.get(msg.id);
      pending.delete(msg.id);
      clearTimeout(entry.timer);
      entry.resolve(msg.result ?? null);
      return;
    }
    if (msg.method === "textDocument/publishDiagnostics") {
      if (!msg.params || typeof msg.params.uri !== "string") return;
      const uri = vscode.Uri.parse(msg.params.uri);
      const rawDiags = Array.isArray(msg.params.diagnostics) ? msg.params.diagnostics : [];
      const diagnostics = rawDiags.map((d) => {
        const severity =
          d.severity === 2
            ? vscode.DiagnosticSeverity.Warning
            : vscode.DiagnosticSeverity.Error;
        const diag = new vscode.Diagnostic(toVscodeRange(d.range), d.message || "", severity);
        if (d.code !== undefined) diag.code = d.code;
        diag.source = d.source || "vard";
        return diag;
      });
      diagCollection.set(uri, diagnostics);
    }
  }

  function showMissingBinaryPrompt(bin) {
    if (missingPromptShown) return;
    missingPromptShown = true;
    const installCmd = process.platform === "win32" ? INSTALL_CMD_WIN : INSTALL_CMD_UNIX;
    vscode.window
      .showWarningMessage(
        `Vard CLI ('${bin}') was not found. Install Vard or configure 'vard.serverPath' to enable diagnostics, hover, completions, and formatting.`,
        "Copy Install Command",
        "Open Settings",
        "Retry"
      )
      .then((choice) => {
        if (choice === "Copy Install Command") {
          vscode.env.clipboard.writeText(installCmd);
          vscode.window.showInformationMessage("Copied Vard install command to clipboard.");
        } else if (choice === "Open Settings") {
          vscode.commands.executeCommand("workbench.action.openSettings", "vard.serverPath");
        } else if (choice === "Retry") {
          missingPromptShown = false;
          startLsp();
        }
      });
  }

  function scheduleRestart() {
    if (shuttingDown || restartTimer || restartCount >= MAX_RESTARTS) return;
    restartCount += 1;
    const delayMs = Math.min(1000 * restartCount, 5000);
    log(`Scheduling LSP restart #${restartCount} in ${delayMs}ms`);
    restartTimer = setTimeout(() => {
      restartTimer = null;
      if (!shuttingDown) startLsp();
    }, delayMs);
  }

  function stopLsp() {
    if (restartTimer) {
      clearTimeout(restartTimer);
      restartTimer = null;
    }
    lspReady = false;
    clearPending();
    if (lspProc) {
      const proc = lspProc;
      lspProc = null;
      try {
        sendRawShutdown(proc);
      } catch (_) {}
      const killTimer = setTimeout(() => {
        try {
          if (proc.exitCode === null && proc.signalCode === null) {
            proc.kill();
          }
        } catch (_) {}
      }, SHUTDOWN_GRACE_MS);
      if (typeof killTimer.unref === "function") {
        killTimer.unref();
      }
    }
  }

  function sendRawShutdown(proc) {
    if (!proc.stdin || !proc.stdin.writable) return;
    const shutdown = Buffer.from(
      JSON.stringify({ jsonrpc: "2.0", id: nextId++, method: "shutdown", params: null }),
      "utf8"
    );
    const exit = Buffer.from(
      JSON.stringify({ jsonrpc: "2.0", method: "exit", params: null }),
      "utf8"
    );
    proc.stdin.write(`Content-Length: ${shutdown.length}\r\n\r\n`);
    proc.stdin.write(shutdown);
    proc.stdin.write(`Content-Length: ${exit.length}\r\n\r\n`);
    proc.stdin.write(exit);
    proc.stdin.end();
  }

  function startLsp() {
    stopLsp();
    if (!getConfig().get("enableLsp")) {
      setStatus("$(circle-slash) Vard LSP off", "Vard LSP is disabled in settings");
      diagCollection.clear();
      return;
    }

    const bin = getVardBinary();
    log(`Starting LSP: ${bin} lsp`);
    setStatus("$(sync~spin) Vard", `Starting ${bin} lsp...`);

    let proc;
    try {
      proc = cp.spawn(bin, ["lsp"], { stdio: ["pipe", "pipe", "pipe"] });
    } catch (err) {
      log(`Failed to spawn '${bin}': ${err.message}`);
      setStatus("$(warning) Vard: missing", `Could not start '${bin}'`);
      showMissingBinaryPrompt(bin);
      return;
    }

    lspProc = proc;
    const procFramer = new LspFramer((errMsg) => log(errMsg));

    proc.on("error", (err) => {
      if (lspProc === proc) {
        lspProc = null;
        lspReady = false;
        clearPending();
      }
      log(`LSP spawn error (${bin}): ${err.message}`);
      setStatus("$(warning) Vard: offline", `Failed to run '${bin} lsp'`);
      if (err.code === "ENOENT") {
        showMissingBinaryPrompt(bin);
      }
    });

    proc.stderr.on("data", (chunk) => {
      output.append(chunk.toString("utf8"));
    });

    proc.stdout.on("data", (chunk) => {
      if (lspProc !== proc) return;
      for (const msg of procFramer.push(chunk)) {
        if (lspProc !== proc) return;
        handleMessage(msg);
      }
    });

    proc.on("exit", (code, signal) => {
      if (lspProc === proc) {
        lspProc = null;
        lspReady = false;
        clearPending();
        if (!shuttingDown) {
          log(`LSP exited (code=${code}, signal=${signal})`);
          setStatus("$(warning) Vard: stopped", "Click to restart Vard Language Server");
          scheduleRestart();
        }
      }
    });

    const initId = nextId++;
    const rootFolder = vscode.workspace.workspaceFolders?.[0];
    const timer = setTimeout(() => {
      if (pending.has(initId)) {
        pending.delete(initId);
        log("LSP initialize timed out; terminating hung server process.");
        setStatus("$(warning) Vard: timeout", "LSP initialize timed out");
        if (lspProc === proc) {
          lspProc = null;
          lspReady = false;
          clearPending();
          try {
            proc.kill();
          } catch (_) {}
        }
      }
    }, RPC_TIMEOUT_MS);

    pending.set(initId, {
      timer,
      resolve: (result) => {
        if (lspProc !== proc) return;
        lspReady = true;
        restartCount = 0;
        sendRpc({ jsonrpc: "2.0", method: "initialized", params: {} });
        const version = result?.serverInfo?.version ? ` v${result.serverInfo.version}` : "";
        setStatus("$(shield) Vard", `Vard Language Server${version} active (${bin})`);
        log(`LSP ready (${result?.serverInfo?.name || "vard-lsp"}${version})`);
        vscode.workspace.textDocuments.forEach(notifyDidOpen);
      },
    });

    sendRpc({
      jsonrpc: "2.0",
      id: initId,
      method: "initialize",
      params: {
        processId: process.pid,
        rootUri: rootFolder ? rootFolder.uri.toString() : null,
        capabilities: {
          textDocument: {
            hover: { contentFormat: ["markdown", "plaintext"] },
            completion: { completionItem: { snippetSupport: false } },
            codeAction: { dynamicRegistration: false },
          },
        },
      },
    });
  }

  async function requireActiveVardDoc() {
    const editor = vscode.window.activeTextEditor;
    if (!editor || editor.document.languageId !== "vard") {
      vscode.window.showInformationMessage("Open a Vard (.vd) file first.");
      return null;
    }
    if (editor.document.isUntitled) {
      vscode.window.showWarningMessage("Save this .vd file to disk before running Vard CLI commands.");
      return null;
    }
    if (editor.document.isDirty) {
      const saved = await editor.document.save();
      if (!saved) return null;
    }
    return editor.document;
  }

  function runVardTask(name, args, cwd) {
    const bin = getVardBinary();
    const execution = new vscode.ProcessExecution(bin, args, cwd ? { cwd } : undefined);
    const task = new vscode.Task(
      { type: "vard", command: args[0] || "run" },
      vscode.TaskScope.Workspace,
      name,
      "vard",
      execution
    );
    task.presentationOptions = { reveal: vscode.TaskRevealKind.Always, panel: vscode.TaskPanelKind.Shared, clear: true };
    return vscode.tasks.executeTask(task);
  }

  function runCliToOutput(title, args, cwd) {
    const bin = getVardBinary();
    output.clear();
    output.appendLine(`$ ${bin} ${args.join(" ")}`);
    output.appendLine("");
    output.show(true);

    return new Promise((resolve) => {
      cp.execFile(bin, args, { cwd, timeout: 30000, maxBuffer: 2 * 1024 * 1024 }, (err, stdout, stderr) => {
        if (stdout) output.append(stdout);
        if (stderr) output.append(stderr);
        if (err && err.code === "ENOENT") {
          showMissingBinaryPrompt(bin);
          resolve(false);
          return;
        }
        if (err) {
          output.appendLine(`\n[exit ${err.code ?? 1}] ${title} reported issues.`);
          resolve(false);
          return;
        }
        resolve(true);
      });
    });
  }

  function cliSupportsFlag(bin, subcmdArgs, flagRegex) {
    return new Promise((resolve) => {
      cp.execFile(bin, [...subcmdArgs, "--help"], { timeout: 5000 }, (err, stdout, stderr) => {
        const text = `${stdout || ""}\n${stderr || ""}`;
        if (err && !text.trim()) {
          resolve(false);
          return;
        }
        resolve(flagRegex.test(text));
      });
    });
  }

  // Register document & LSP providers
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(notifyDidOpen),
    vscode.workspace.onDidChangeTextDocument((e) => notifyDidChange(e.document, e.contentChanges)),
    vscode.workspace.onDidSaveTextDocument(notifyDidSave),
    vscode.workspace.onDidCloseTextDocument(notifyDidClose),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("vard.serverPath") || e.affectsConfiguration("vard.enableLsp")) {
        missingPromptShown = false;
        diagCollection.clear();
        startLsp();
      }
    }),

    vscode.languages.registerHoverProvider("vard", {
      async provideHover(doc, pos) {
        const res = await requestRpc("textDocument/hover", {
          textDocument: { uri: doc.uri.toString() },
          position: { line: pos.line, character: pos.character },
        });
        if (!res || !res.contents) return null;
        const value = typeof res.contents === "string" ? res.contents : res.contents.value;
        return value ? new vscode.Hover(new vscode.MarkdownString(value)) : null;
      },
    }),

    vscode.languages.registerCompletionItemProvider(
      "vard",
      {
        async provideCompletionItems(doc, pos) {
          const res = await requestRpc("textDocument/completion", {
            textDocument: { uri: doc.uri.toString() },
            position: { line: pos.line, character: pos.character },
          });
          const list = Array.isArray(res) ? res : res?.items || [];
          return list.map((item) => {
            const ci = new vscode.CompletionItem(item.label, mapCompletionKind(item.kind));
            if (item.detail) ci.detail = item.detail;
            if (item.documentation) {
              ci.documentation =
                typeof item.documentation === "string"
                  ? item.documentation
                  : new vscode.MarkdownString(item.documentation.value || "");
            }
            if (item.insertText) ci.insertText = item.insertText;
            return ci;
          });
        },
      },
      ".",
      "["
    ),

    vscode.languages.registerCodeActionsProvider(
      "vard",
      {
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
              const targetUri = vscode.Uri.parse(u);
              for (const e of edits) {
                edit.replace(targetUri, toVscodeRange(e.range), e.newText);
              }
            }
            action.edit = edit;
            return action;
          });
        },
      },
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
    ),

    vscode.languages.registerDocumentFormattingEditProvider("vard", {
      async provideDocumentFormattingEdits(doc) {
        const bin = getVardBinary();
        const original = doc.getText();
        try {
          const formatted = await formatDocWithCli(bin, original);
          if (formatted === original) return [];
          const fullRange = new vscode.Range(
            doc.positionAt(0),
            doc.positionAt(original.length)
          );
          return [vscode.TextEdit.replace(fullRange, formatted)];
        } catch (err) {
          log(`Format error: ${err.message}`);
          if (err.code === "ENOENT") {
            showMissingBinaryPrompt(bin);
          } else {
            vscode.window.showErrorMessage(`Vard format failed: ${err.message}`);
          }
          return [];
        }
      },
    }),

    // Commands
    vscode.commands.registerCommand("vard.run", async () => {
      const doc = await requireActiveVardDoc();
      if (!doc) return;
      const args = ["run", ...getAllowAllArgs()];
      const auditLogPath = getAuditLogPath();
      if (auditLogPath) {
        const bin = getVardBinary();
        const supportsAuditLog = await cliSupportsFlag(bin, ["run"], /--audit-log\b/);
        if (supportsAuditLog) {
          args.push("--audit-log", auditLogPath);
        } else {
          log(`Warning: current vard binary (${bin}) does not support --audit-log; running without it.`);
        }
      }
      args.push(doc.uri.fsPath);
      await runVardTask(`Run ${path.basename(doc.uri.fsPath)}`, args, path.dirname(doc.uri.fsPath));
    }),

    vscode.commands.registerCommand("vard.check", async () => {
      const doc = await requireActiveVardDoc();
      if (!doc) return;
      const ok = await runCliToOutput(
        "vard check",
        ["check", ...getAllowAllArgs(), doc.uri.fsPath],
        path.dirname(doc.uri.fsPath)
      );
      if (ok) {
        vscode.window.showInformationMessage(`Vard check passed: ${path.basename(doc.uri.fsPath)}`);
      }
    }),

    vscode.commands.registerCommand("vard.audit", async () => {
      const doc = await requireActiveVardDoc();
      if (!doc) return;
      const bin = getVardBinary();
      const cwd = path.dirname(doc.uri.fsPath);
      const supportsAudit = await cliSupportsFlag(bin, [], /^\s*audit\b/m);
      if (supportsAudit) {
        await runCliToOutput("vard audit", ["audit", doc.uri.fsPath], cwd);
        return;
      }
      await runCliToOutput(
        "vard check --json",
        ["check", "--json", ...getAllowAllArgs(), doc.uri.fsPath],
        cwd
      );
      output.appendLine(
        "\n[vard] Note: This version of `vard` does not include an `audit` subcommand; ran `vard check --json` instead."
      );
    }),

    vscode.commands.registerCommand("vard.fix", async () => {
      const doc = await requireActiveVardDoc();
      if (!doc) return;
      const ok = await runCliToOutput(
        "vard fix",
        ["fix", ...getAllowAllArgs(), doc.uri.fsPath],
        path.dirname(doc.uri.fsPath)
      );
      if (ok) {
        vscode.window.showInformationMessage(`Applied Vard quick fixes to ${path.basename(doc.uri.fsPath)}`);
      }
    }),

    vscode.commands.registerCommand("vard.format", async () => {
      await vscode.commands.executeCommand("editor.action.formatDocument");
    }),

    vscode.commands.registerCommand("vard.test", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      const cwd = folder ? folder.uri.fsPath : path.dirname(vscode.window.activeTextEditor?.document.uri.fsPath || ".");
      await runVardTask("Test", ["test", ...getAllowAllArgs()], cwd);
    }),

    vscode.commands.registerCommand("vard.newProject", async () => {
      const name = await vscode.window.showInputBox({
        prompt: "Enter a new Vard project name",
        placeHolder: "my-vard-app",
        validateInput: (val) => {
          const t = (val || "").trim();
          if (!t) return "Project name is required";
          if (t.startsWith("-")) return "Project name cannot start with '-'";
          if (/[\\/]/.test(t) || t === "." || t === "..") return "Use a simple directory name without slashes";
          return null;
        },
      });
      if (!name) return;
      const trimmedName = name.trim();
      if (!trimmedName || trimmedName.startsWith("-") || /[\\/]/.test(trimmedName) || trimmedName === "." || trimmedName === "..") {
        return;
      }

      const selected = await vscode.window.showOpenDialog({
        canSelectFolders: true,
        canSelectFiles: false,
        canSelectMany: false,
        openLabel: "Create Project Here",
      });
      if (!selected || selected.length === 0) return;

      const parentDir = selected[0].fsPath;
      const ok = await runCliToOutput("vard new", ["new", trimmedName], parentDir);
      if (!ok) return;

      const projectDir = path.join(parentDir, trimmedName);
      const mainFile = path.join(projectDir, "main.vd");
      const choice = await vscode.window.showInformationMessage(
        `Created Vard project '${trimmedName}'`,
        "Open Project",
        "Open main.vd"
      );
      if (choice === "Open Project") {
        await vscode.commands.executeCommand("vscode.openFolder", vscode.Uri.file(projectDir));
      } else if (choice === "Open main.vd" && isExistingFile(mainFile)) {
        const doc = await vscode.workspace.openTextDocument(mainFile);
        await vscode.window.showTextDocument(doc);
      }
    }),

    vscode.commands.registerCommand("vard.restartServer", () => {
      missingPromptShown = false;
      restartCount = 0;
      startLsp();
    }),

    vscode.commands.registerCommand("vard.showOutput", () => {
      output.show(true);
    }),

    vscode.commands.registerCommand("vard.showQuickMenu", async () => {
      const picked = await vscode.window.showQuickPick(
        [
          { label: "$(play) Run Current File", command: "vard.run" },
          { label: "$(check) Check Current File", command: "vard.check" },
          { label: "$(shield) Security Check (JSON Diagnostics)", command: "vard.audit" },
          { label: "$(wand) Apply Quick Fixes", command: "vard.fix" },
          { label: "$(symbol-ruler) Format Current File", command: "vard.format" },
          { label: "$(beaker) Run Tests", command: "vard.test" },
          { label: "$(new-folder) New Project", command: "vard.newProject" },
          { label: "$(refresh) Restart Language Server", command: "vard.restartServer" },
          { label: "$(output) Show Vard Output", command: "vard.showOutput" },
        ],
        { placeHolder: "Vard Actions" }
      );
      if (picked) {
        await vscode.commands.executeCommand(picked.command);
      }
    })
  );

  // Store shutdown handle for deactivate()
  context.subscriptions.push({
    dispose: () => {
      shuttingDown = true;
      stopLsp();
    },
  });

  startLsp();
}

function deactivate() {
  // Cleanup handled via context.subscriptions dispose hook.
}

module.exports = {
  activate,
  deactivate,
  _internal: {
    LspFramer,
    resolveVardBinary,
    toVscodeRange,
  },
};
