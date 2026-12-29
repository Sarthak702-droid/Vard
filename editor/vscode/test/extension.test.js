"use strict";

const assert = require("assert");
const fs = require("fs");
const Module = require("module");
const os = require("os");
const path = require("path");

// Minimal vscode mock so extension.js can be loaded and exercised without the VS Code host.
const registered = {
  commands: new Map(),
  providers: [],
  config: {
    serverPath: "vard",
    enableLsp: false,
    allowAll: false,
    auditLogPath: "",
    "trace.server": "off",
  },
};

const vscodeMock = {
  CompletionItemKind: { Text: 1, Method: 2, Function: 3, Variable: 6, Module: 9, Keyword: 14, Snippet: 15, EnumMember: 20, Struct: 22 },
  DiagnosticSeverity: { Error: 0, Warning: 1 },
  StatusBarAlignment: { Right: 2 },
  CodeActionKind: { QuickFix: "quickfix" },
  TaskScope: { Workspace: 2 },
  TaskRevealKind: { Always: 1 },
  TaskPanelKind: { Shared: 1 },
  Range: class Range {
    constructor(sl, sc, el, ec) { this.start = { line: sl, character: sc }; this.end = { line: el, character: ec }; }
  },
  Diagnostic: class Diagnostic {
    constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; }
  },
  Hover: class Hover {
    constructor(contents) { this.contents = contents; }
  },
  MarkdownString: class MarkdownString {
    constructor(value) { this.value = value; }
  },
  CompletionItem: class CompletionItem {
    constructor(label, kind) { this.label = label; this.kind = kind; }
  },
  CodeAction: class CodeAction {
    constructor(title, kind) { this.title = title; this.kind = kind; }
  },
  WorkspaceEdit: class WorkspaceEdit {
    constructor() { this.edits = []; }
    replace(uri, range, newText) { this.edits.push({ uri, range, newText }); }
  },
  TextEdit: {
    replace(range, newText) { return { range, newText }; },
  },
  Uri: {
    parse(s) { return { toString: () => s }; },
    file(p) { return { fsPath: p, toString: () => `file://${p}` }; },
  },
  ProcessExecution: class ProcessExecution {
    constructor(cmd, args, opts) { this.cmd = cmd; this.args = args; this.opts = opts; }
  },
  Task: class Task {
    constructor(def, scope, name, source, exec) { Object.assign(this, { def, scope, name, source, exec }); }
  },
  env: { clipboard: { writeText: async () => {} } },
  tasks: { executeTask: async () => {} },
  window: {
    activeTextEditor: null,
    createOutputChannel: () => ({ appendLine() {}, append() {}, clear() {}, show() {}, dispose() {} }),
    createStatusBarItem: () => ({ text: "", tooltip: "", command: "", show() {}, dispose() {} }),
    showInformationMessage: async () => undefined,
    showWarningMessage: async () => undefined,
    showErrorMessage: async () => undefined,
    showInputBox: async () => undefined,
    showOpenDialog: async () => undefined,
    showQuickPick: async () => undefined,
    showTextDocument: async () => undefined,
  },
  workspace: {
    textDocuments: [],
    workspaceFolders: [],
    getConfiguration: () => ({
      get: (key) => registered.config[key],
    }),
    onDidOpenTextDocument: () => ({ dispose() {} }),
    onDidChangeTextDocument: () => ({ dispose() {} }),
    onDidSaveTextDocument: () => ({ dispose() {} }),
    onDidCloseTextDocument: () => ({ dispose() {} }),
    onDidChangeConfiguration: () => ({ dispose() {} }),
    openTextDocument: async () => ({}),
  },
  languages: {
    createDiagnosticCollection: () => ({ set() {}, delete() {}, clear() {}, dispose() {} }),
    registerHoverProvider: (lang, p) => { registered.providers.push(["hover", lang, p]); return { dispose() {} }; },
    registerCompletionItemProvider: (lang, p, ...triggers) => { registered.providers.push(["completion", lang, triggers, p]); return { dispose() {} }; },
    registerCodeActionsProvider: (lang, p) => { registered.providers.push(["codeAction", lang, p]); return { dispose() {} }; },
    registerDocumentFormattingEditProvider: (lang, p) => { registered.providers.push(["format", lang, p]); return { dispose() {} }; },
  },
  commands: {
    registerCommand: (id, fn) => { registered.commands.set(id, fn); return { dispose() {} }; },
    executeCommand: async () => undefined,
  },
};

const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === "vscode") return vscodeMock;
  return origLoad.apply(this, arguments);
};

const ext = require("../extension.js");

function frame(obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii"), body]);
}

// 1. Test LspFramer with split chunks, multiple messages, and multi-byte UTF-8.
{
  const framer = new ext._internal.LspFramer();
  const m1 = { jsonrpc: "2.0", id: 1, result: { text: "hello 🚀 — café" } };
  const m2 = { jsonrpc: "2.0", method: "textDocument/publishDiagnostics", params: { uri: "file:///a.vd", diagnostics: [] } };
  const combined = Buffer.concat([frame(m1), frame(m2)]);

  const got = [];
  for (let i = 0; i < combined.length; i += 5) {
    got.push(...framer.push(combined.slice(i, i + 5)));
  }
  assert.strictEqual(got.length, 2, "Expected 2 decoded LSP messages");
  assert.deepStrictEqual(got[0], m1);
  assert.deepStrictEqual(got[1], m2);
}

// 2. Test malformed header recovery.
{
  const framer = new ext._internal.LspFramer();
  const bad = Buffer.from("Bad-Header: xyz\r\n\r\n", "ascii");
  const good = frame({ jsonrpc: "2.0", id: 9, result: "ok" });
  const got = framer.push(Buffer.concat([bad, good]));
  assert.strictEqual(got.length, 1);
  assert.strictEqual(got[0].id, 9);
}

// 3. Test resolveVardBinary finds explicit paths, ~/.vard/bin, and ~/.cargo/bin.
{
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vard-ext-test-"));
  try {
    const vardBinDir = path.join(tmp, ".vard", "bin");
    const cargoBinDir = path.join(tmp, ".cargo", "bin");
    fs.mkdirSync(vardBinDir, { recursive: true });
    fs.mkdirSync(cargoBinDir, { recursive: true });
    const fakeVard = path.join(vardBinDir, "vard");
    fs.writeFileSync(fakeVard, "#!/bin/sh\n");

    assert.strictEqual(
      ext._internal.resolveVardBinary("/custom/bin/vard", {}, tmp, "linux"),
      "/custom/bin/vard"
    );
    assert.strictEqual(
      ext._internal.resolveVardBinary("vard", { PATH: "" }, tmp, "linux"),
      fakeVard
    );

    fs.rmSync(fakeVard);
    const fakeCargo = path.join(cargoBinDir, "vard");
    fs.writeFileSync(fakeCargo, "#!/bin/sh\n");
    assert.strictEqual(
      ext._internal.resolveVardBinary("vard", { PATH: "" }, tmp, "linux"),
      fakeCargo
    );

    assert.strictEqual(
      ext._internal.resolveVardBinary("vard", { PATH: "" }, path.join(tmp, "empty"), "win32"),
      "vard.exe"
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// 4. Test activation registers all declared commands and providers.
{
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));
  const context = { subscriptions: [] };
  ext.activate(context);

  for (const cmd of pkg.contributes.commands) {
    assert.ok(registered.commands.has(cmd.command), `Missing command handler: ${cmd.command}`);
  }
  assert.ok(registered.commands.has("vard.showQuickMenu"), "Missing status bar quick menu handler");

  const providerKinds = new Set(registered.providers.map((p) => p[0]));
  for (const expected of ["hover", "completion", "codeAction", "format"]) {
    assert.ok(providerKinds.has(expected), `Missing provider: ${expected}`);
  }

  for (const sub of context.subscriptions) {
    if (sub && typeof sub.dispose === "function") sub.dispose();
  }
  ext.deactivate();
}

// 5. Verify grammar, language config, and snippets are valid JSON and self-contained.
{
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));
  const extRoot = path.join(__dirname, "..");

  for (const g of pkg.contributes.grammars) {
    assert.ok(!g.path.startsWith(".."), `Grammar path must be inside extension root: ${g.path}`);
    const full = path.join(extRoot, g.path);
    const parsed = JSON.parse(fs.readFileSync(full, "utf8"));
    assert.strictEqual(parsed.scopeName, g.scopeName);
  }
  for (const s of pkg.contributes.snippets) {
    const full = path.join(extRoot, s.path);
    const parsed = JSON.parse(fs.readFileSync(full, "utf8"));
    assert.ok(Object.keys(parsed).length >= 5, "Expected at least 5 snippets");
  }
  assert.ok(fs.existsSync(path.join(extRoot, pkg.icon)), `Missing icon: ${pkg.icon}`);
  const lc = JSON.parse(fs.readFileSync(path.join(extRoot, "language-configuration.json"), "utf8"));
  assert.strictEqual(lc.comments.lineComment, "#");
}

console.log("VS Code extension unit tests: ALL PASSED");
