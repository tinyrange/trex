// Run with: node --test frontend/lab/ui/forms.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const forms = require("./forms.js");

// A small stand-in for the DOM: enough to build a form, drive its events and
// read back what is on screen.
class Node {
  constructor(tag) {
    this.tagName = tag.toUpperCase(); this.kids = []; this.attrs = {}; this.listeners = {}; this.parent = null;
    this.className = ""; this.hidden = false; this.disabled = false; this.value = ""; this.text = ""; this.selectedIndex = 0; this.title = "";
    this.classList = { toggle: (name, on) => { const set = new Set(this.className.split(" ").filter(Boolean)); on ? set.add(name) : set.delete(name); this.className = [...set].join(" "); } };
  }
  set textContent(v) { this.text = String(v); this.kids = []; }
  get textContent() { return this.text + this.kids.map((k) => (typeof k === "string" ? k : k.textContent)).join(""); }
  set innerHTML(_) { throw new Error("markup must not be assigned"); }
  get id() { return this.attrs.id || ""; }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === "hidden") this.hidden = true; if (k === "type") this.type = v; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  append(...kids) { for (const k of kids) { if (typeof k !== "string") k.parent = this; this.kids.push(k); } }
  remove() {}
  contains(other) { for (let n = other; n; n = n.parent) if (n === this) return true; return false; }
  // visible is false under anything hidden, the way a reader would find it.
  get visible() { for (let n = this; n; n = n.parent) if (n.hidden) return false; return true; }
  focus() { if (!this.disabled && this.visible) doc.activeElement = this; }
  click() { if (!this.disabled) this.fire("click"); }
  fire(type, event = {}) { for (const fn of this.listeners[type] || []) fn({ target: this, preventDefault() { event.prevented = true; }, stopPropagation() {}, ...event }); return event; }
  find(pred) { if (pred(this)) return this; for (const k of this.kids) { const hit = typeof k !== "string" && k.find(pred); if (hit) return hit; } return null; }
  all(pred, out = []) { if (pred(this)) out.push(this); for (const k of this.kids) if (typeof k !== "string") k.all(pred, out); return out; }
}
const doc = { createElement: (tag) => new Node(tag), body: new Node("body"), activeElement: null };
const settle = () => new Promise((r) => setTimeout(r, 10));

const tool = (over = {}) => ({
  id: "fold-text", recipe: "alpine", title: "Fold text", submit: "Fold", outputExtension: "txt", fields: [
    { key: "source", kind: "file", label: "Source", required: true, maxBytes: 8, accept: [".txt"] },
    { key: "pass", kind: "secret", label: "Passphrase", required: false, maxBytes: 16 },
    { key: "prefix", kind: "text", label: "Prefix", required: false, maxBytes: 16, initial: "> ", placeholder: "Prefix" },
    { key: "case", kind: "choice", label: "Case", required: true, maxBytes: 16, options: ["upper", "lower"], initial: "lower" },
    { key: "notes", kind: "multiline", label: "Notes", required: false, maxBytes: 32, initial: "a\nb", placeholder: "Notes" },
  ], ...over,
});
// lab answers the token and run requests and records them.
function lab(answer) {
  const calls = [];
  let issued = 0;
  const fetch = async (path, init) => {
    calls.push({ path, init });
    if (path.endsWith("/token")) return new Response(JSON.stringify({ token: `t${++issued}` }), { headers: { "Content-Type": "application/json" } });
    return answer(calls.filter((c) => c.path.endsWith("/run")).length);
  };
  return { calls, fetch, runs: () => calls.filter((c) => c.path.endsWith("/run")) };
}
function open(over, answer, extra = {}) {
  const net = lab(answer), saved = [], state = { closes: 0 };
  doc.activeElement = null;
  const form = forms.createForm(tool(over), {
    document: doc, fetch: net.fetch, save: (blob, name) => saved.push({ blob, name }), now: () => new Date("2026-12-05T10:20:30Z"),
    onClose: () => state.closes++, ...extra,
  });
  const root = form.node;
  const byClass = (name) => root.find((n) => n.className.split(" ").includes(name));
  // control finds a field's control the way a reader does: by its label.
  const label = (text) => root.find((n) => n.tagName === "LABEL" && n.kids[0] === text);
  const control = (text) => root.find((n) => n.id === label(text).attrs.for);
  const errorOf = (text) => { const c = control(text); const n = root.find((x) => x.id === `${c.id}-error`); return n.visible ? n.text : ""; };
  const input = () => root.find((n) => n.type === "file");
  const pick = (...files) => { input().files = files; input().fire("change"); };
  // button finds a button that is on screen by what it says.
  const button = (text) => root.find((n) => n.tagName === "BUTTON" && n.visible && n.textContent === text);
  const buttons = () => root.all((n) => n.tagName === "BUTTON" && n.visible && /\bbtn\b/.test(n.className)).map((n) => n.textContent);
  const status = () => { const n = byClass("tool-status"); return n.visible ? byClass("tool-status-text").text : ""; };
  const alert = () => { const n = root.find((x) => x.attrs.role === "alert" && /tool-alert/.test(x.className)); return n.visible ? n.text : ""; };
  const report = () => root.find((n) => n.tagName === "PRE");
  return { form, net, saved, state, root, byClass, label, control, errorOf, input, pick, button, buttons, status, alert, report };
}
// held answers a run only when released, so the busy phase can be looked at.
function held() {
  const gate = {};
  gate.answer = () => new Promise((resolve) => { gate.release = (res) => resolve(res); });
  return gate;
}
const viewer = { response: "text", submitOnSelect: true, submit: "Open report", title: "View support report",
  fields: [{ key: "report", kind: "file", label: "Report from the Admin Console", required: true, maxBytes: 8, accept: [".txt"] }] };

test("response mode prefers response and falls back to displayText", () => {
  assert.equal(forms.responseMode({ response: "text" }), "text");
  assert.equal(forms.responseMode({ response: "download", displayText: true }), "download");
  assert.equal(forms.responseMode({ response: { mode: "text" } }), "text");
  assert.equal(forms.responseMode({ displayText: true }), "text");
  assert.equal(forms.responseMode({ response: "html" }), "download");
  assert.equal(forms.responseMode({}), "download");
});

test("declarations are normalized", () => {
  const form = forms.normalizeForm(tool({ outputExtension: "../x", fields: [
    { key: "a", kind: "secret", initial: "hunter2", placeholder: "Passphrase" },
    { key: "b", kind: "text", initial: "one\ntwo" },
    { key: "c", kind: "choice", options: ["x", 4], initial: "y" },
    { key: "d", kind: "script", initial: "v" },
    { key: "a", kind: "text" }, null, { kind: "text" },
    { key: "f", kind: "file", accept: [".txt", "text/html"], initial: "x", placeholder: "p" },
  ] }));
  assert.deepEqual(form.fields.map((f) => [f.key, f.kind, f.initial, f.placeholder]), [
    ["a", "secret", "", "Passphrase"], ["b", "text", "one two", ""], ["c", "choice", "", ""], ["d", "text", "v", ""], ["f", "file", "", ""],
  ]);
  assert.deepEqual(form.fields[2].options, ["x"]);
  assert.deepEqual(form.fields[4].accept, [".txt"]);
  assert.equal(form.extension, "bin");
  assert.equal(form.fields[0].label, "a");
  assert.equal(form.fields[0].required, true);
});

test("sizes are written out plainly", () => {
  assert.deepEqual([0, 1, 1023, 1024, 1536, 32 << 20].map(forms.byteSize), ["0 bytes", "1 byte", "1023 bytes", "1 KiB", "1.5 KiB", "32 MiB"]);
});

test("only a single required file with a text response opens on selection", () => {
  const on = (over) => forms.normalizeForm({ ...viewer, ...over }).submitOnSelect;
  assert.equal(on({}), true);
  assert.equal(on({ submitOnSelect: "true" }), false);
  assert.equal(on({ submitOnSelect: undefined }), false);
  assert.equal(on({ response: "download" }), false);
  assert.equal(on({ fields: [{ ...viewer.fields[0], required: false }] }), false);
  assert.equal(on({ fields: [...viewer.fields, { key: "pass", kind: "secret" }] }), false);
  assert.equal(on({ fields: [{ key: "t", kind: "text" }] }), false);
  assert.equal(on({ fields: [] }), false);
});

test("values are checked against the declaration", () => {
  const { fields } = forms.normalizeForm(tool());
  const good = { source: new Blob(["abc"]), pass: "", prefix: "> ", case: "upper", notes: "a\nb" };
  const error = (over) => forms.collect(fields, { ...good, ...over });
  assert.deepEqual(error({ source: null }), { error: "Choose a file for Source.", key: "source" });
  assert.deepEqual(error({ source: new Blob(["123456789"]) }), { error: "Source is 9 bytes. The limit is 8 bytes.", key: "source" });
  assert.deepEqual(error({ source: new File(["123456789"], "big.txt") }), { error: "big.txt is 9 bytes. The limit is 8 bytes.", key: "source" });
  assert.deepEqual(forms.checkValue({ kind: "file", label: "Report", maxBytes: 32 << 20 }, new File([new Uint8Array((32 << 20) + 1)], "huge.txt")), "huge.txt is just over the limit of 32 MiB.");
  assert.deepEqual(error({ source: new File([], "none.txt") }), { error: "none.txt is empty. Choose a file with something in it.", key: "source" });
  assert.deepEqual(error({ source: "abc" }), { error: "Source is not valid.", key: "source" });
  assert.deepEqual(error({ prefix: "a\nb" }), { error: "Prefix must be one line of text.", key: "prefix" });
  assert.deepEqual(error({ prefix: "é".repeat(9) }), { error: "Prefix is 18 bytes. The limit is 16 bytes.", key: "prefix" });
  assert.deepEqual(error({ case: "" }), { error: "Case is required.", key: "case" });
  assert.deepEqual(error({ case: "title" }), { error: "Choose one of the listed values for Case.", key: "case" });
  assert.deepEqual(error({ notes: "x".repeat(33) }), { error: "Notes is 33 bytes. The limit is 32 bytes.", key: "notes" });
  const { parts } = error({});
  assert.deepEqual(parts.map(([key]) => key), ["source", "prefix", "case", "notes"]); // the empty optional field is left out
  assert.equal(parts[1][1], "> ");
  assert.ok(parts[3][1] instanceof Blob);
});

test("fields are stacked with a label, help and a place for an error", () => {
  const { root, control, label, byClass } = open({ description: "Fold a file.", fields: [
    { key: "source", kind: "file", label: "Source", help: "The file to fold.", maxBytes: 32 << 20, accept: [".txt", ".log"] },
    { key: "prefix", kind: "text", label: "Prefix", required: false, help: "Put before each line.", initial: "> ", placeholder: "Prefix" },
    { key: "pass", kind: "secret", label: "Passphrase", required: false },
    { key: "case", kind: "choice", label: "Case", options: ["upper", "lower"], initial: "lower" },
    { key: "notes", kind: "multiline", label: "Notes", required: false, initial: "a\nb", placeholder: "Notes" },
  ] }, () => new Response("x"));
  assert.equal(byClass("tool-intro").text, "Fold a file.");
  const rows = root.all((n) => /\btool-field\b/.test(n.className));
  assert.equal(rows.length, 5);
  for (const row of rows) assert.equal(row.kids[0].tagName, "LABEL"); // the label is above its control
  assert.equal(control("Prefix").value, "> ");
  assert.equal(control("Prefix").attrs.placeholder, "Prefix");
  assert.equal(control("Prefix").attrs["aria-describedby"], `${control("Prefix").id}-help`);
  assert.equal(control("Prefix").attrs["aria-required"], undefined);
  assert.equal(label("Prefix").textContent, "Prefixoptional");
  assert.equal(control("Case").value, "lower");
  assert.equal(control("Case").attrs["aria-required"], "true");
  assert.equal(control("Notes").tagName, "TEXTAREA");
  assert.equal(control("Notes").value, "a\nb");
  assert.equal(control("Passphrase").type, "password");
  assert.equal(control("Passphrase").value, "");
  // The file target is one button named by the label and by its own text,
  // which says how large a file may be.
  const target = control("Source");
  assert.equal(target.tagName, "BUTTON");
  assert.equal(target.attrs["aria-labelledby"], `${label("Source").id} ${target.id}`);
  assert.equal(target.textContent, "Choose a fileor drop it here.txt, .log · up to 32 MiB");
  assert.equal(root.find((n) => n.type === "file").attrs.accept, ".txt,.log");
  assert.match(byClass("tool-drop").className, /\bempty\b/);
  assert.equal(root.all((n) => n.attrs["aria-invalid"]).length, 0); // nothing is wrong before anything is done
});

test("a file can be picked, dropped, changed and removed", () => {
  const { byClass, pick, control, errorOf, button } = open({}, () => new Response("x"));
  const zone = byClass("tool-drop"), name = byClass("tool-file-name"), size = byClass("tool-file-size");
  assert.equal(name.visible, false);
  assert.equal(zone.fire("dragover", { dataTransfer: {} }).prevented, true);
  zone.fire("dragenter");
  assert.match(zone.className, /\bover\b/);
  zone.fire("drop", { dataTransfer: { files: [new File(["abcd"], "dropped.txt")] } });
  assert.doesNotMatch(zone.className, /\b(over|empty)\b/);
  assert.deepEqual([name.text, size.text, name.visible], ["dropped.txt", "4 bytes", true]);
  assert.equal(byClass("tool-drop-title").text, "Choose a different file");
  assert.equal(byClass("tool-drop-sub").visible, false);
  pick(new File(["ab"], "picked.txt"));
  assert.deepEqual([name.text, size.text], ["picked.txt", "2 bytes"]);
  // Several files at once are refused and the selection stays.
  zone.fire("drop", { dataTransfer: { files: [new File(["a"], "1.txt"), new File(["b"], "2.txt")] } });
  assert.equal(errorOf("Source"), "Choose one file. Several were dropped, so none was taken.");
  assert.equal(name.text, "picked.txt");
  const remove = button("Remove");
  assert.equal(remove.attrs["aria-label"], "Remove picked.txt");
  remove.click();
  assert.match(zone.className, /\bempty\b/);
  assert.equal(name.visible, false);
  assert.equal(errorOf("Source"), "");
  assert.equal(doc.activeElement, control("Source")); // the focus stays on the target
});

test("a file that cannot be sent is refused where it was chosen", async () => {
  const { form, net, byClass, pick, control, errorOf } = open({}, () => new Response("x"));
  pick(new File(["123456789"], "big.txt"));
  assert.equal(errorOf("Source"), "big.txt is 9 bytes. The limit is 8 bytes.");
  assert.equal(control("Source").attrs["aria-invalid"], "true");
  assert.equal(control("Source").attrs["aria-describedby"], `${control("Source").id}-error`);
  assert.equal(byClass("tool-file-name").text, "big.txt"); // what was chosen is still shown
  await form.submit();
  assert.equal(net.calls.length, 0);
  assert.equal(doc.activeElement, control("Source"));
  pick(new File(["ok"], "ok.txt"));
  assert.equal(errorOf("Source"), "");
  assert.equal(control("Source").attrs["aria-invalid"], undefined);
  assert.equal(control("Source").attrs["aria-describedby"], undefined);
});

test("an invalid form is not sent and every field says what is wrong", async () => {
  const { form, net, control, errorOf, alert, buttons } = open({ fields: [
    { key: "source", kind: "file", label: "Source" },
    { key: "name", kind: "text", label: "Name", maxBytes: 4 },
    { key: "pass", kind: "secret", label: "Passphrase", required: false },
  ] }, () => new Response("x"));
  assert.deepEqual([errorOf("Source"), errorOf("Name")], ["", ""]);
  control("Name").value = "too long";
  control("Name").fire("input");
  assert.equal(errorOf("Name"), "Name is 8 bytes. The limit is 4 bytes."); // said while typing
  control("Name").value = "";
  control("Name").fire("input");
  assert.equal(errorOf("Name"), "");
  await form.submit();
  assert.equal(net.calls.length, 0);
  assert.deepEqual([errorOf("Source"), errorOf("Name"), errorOf("Passphrase")], ["Choose a file for Source.", "Name is required.", ""]);
  assert.equal(doc.activeElement, control("Source")); // the first field that is wrong
  assert.equal(alert(), "");
  assert.deepEqual(buttons(), ["Cancel", "Fold"]);
});

test("a download is sent as multipart with a fresh token and saved", async () => {
  const { form, net, saved, state, control, pick, status, buttons, button } = open({}, () => new Response("FOLDED"));
  pick(new File(["abc"], "secret-name.txt"));
  control("Passphrase").value = "pw";
  control("Notes").value = "line 1\nline 2";
  assert.equal(net.calls.length, 0); // an ordinary form waits for its button
  button("Fold").click();
  await settle();
  assert.deepEqual(net.calls.map((c) => c.path), ["/api/tools/fold-text/token", "/api/tools/fold-text/run"]);
  const { init } = net.runs()[0];
  assert.equal(init.headers["X-TinyRangeX"], "lab");
  assert.equal(init.headers["X-TinyRangeX-Tool-Token"], "t1");
  assert.equal(init.credentials, "same-origin");
  assert.deepEqual([...init.body.keys()], ["source", "pass", "prefix", "case", "notes"]);
  assert.notEqual(init.body.get("source").name, "secret-name.txt"); // the file name is not sent
  assert.equal(await init.body.get("source").text(), "abc");
  assert.equal(await init.body.get("notes").text(), "line 1\nline 2"); // bytes, so no CRLF rewrite
  assert.equal(init.body.get("case"), "lower");
  assert.equal(saved.length, 1);
  assert.equal(saved[0].name, "fold-text-20261205-102030.txt");
  assert.equal(await saved[0].blob.text(), "FOLDED");
  assert.equal(status(), "Saved fold-text-20261205-102030.txt (6 bytes).");
  assert.equal(form.phase(), "edit");
  assert.deepEqual(buttons(), ["Close", "Fold"]);
  assert.equal(doc.activeElement, button("Close"));
  button("Save again").click();
  assert.equal(saved.length, 2);
  assert.equal(net.runs().length, 1);
  // The edits survive a successful run and the next run has its own token.
  assert.equal(control("Notes").value, "line 1\nline 2");
  assert.equal(control("Passphrase").value, "pw");
  // Once a value changes, what was reported no longer describes the form.
  control("Prefix").value = "# ";
  control("Prefix").fire("input");
  assert.equal(status(), "");
  assert.deepEqual(buttons(), ["Cancel", "Fold"]);
  await form.submit();
  assert.equal(net.runs()[1].init.headers["X-TinyRangeX-Tool-Token"], "t2");
  assert.equal(await net.runs()[1].init.body.get("source").text(), "abc");
  button("Close").click();
  assert.equal(state.closes, 1);
});

test("a run locks the form, shows progress in place and can be stopped", async () => {
  const gate = held();
  const { form, net, saved, root, control, pick, status, alert, buttons, button, byClass } = open({}, gate.answer);
  pick(new File(["abc"], "a.txt"));
  control("Prefix").value = "edited";
  control("Prefix").focus();
  const pending = form.submit();
  await settle();
  assert.equal(form.phase(), "busy");
  assert.equal(root.attrs["aria-busy"], "true");
  assert.equal(status(), "Working on a.txt (3 bytes)…");
  assert.equal(byClass("tool-progress").visible, true);
  assert.equal(doc.activeElement, byClass("tool-status")); // not lost, and not on a button
  assert.deepEqual([control("Prefix").disabled, control("Source").disabled, button("Remove").disabled, button("Fold").disabled], [true, true, true, true]);
  assert.deepEqual(buttons(), ["Stop", "Fold"]);
  await form.submit(); // a second submission does nothing while one is running
  assert.equal(net.runs().length, 1);
  byClass("tool-drop").fire("drop", { dataTransfer: { files: [new File(["zz"], "late.txt")] } });
  assert.equal(byClass("tool-file-name").text, "a.txt"); // nor does a drop
  button("Stop").click();
  assert.equal(net.runs()[0].init.signal.aborted, true);
  assert.equal(form.phase(), "edit");
  assert.equal(root.attrs["aria-busy"], "false");
  assert.match(status(), /^Stopped\./);
  assert.equal(byClass("tool-progress").visible, false);
  assert.equal(alert(), "");
  assert.deepEqual(buttons(), ["Cancel", "Try again"]);
  assert.deepEqual([control("Prefix").disabled, control("Prefix").value, byClass("tool-file-name").text], [false, "edited", "a.txt"]);
  // The answer to the stopped run arrives late and is dropped.
  gate.release(new Response("late"));
  await pending;
  assert.equal(saved.length, 0);
  assert.match(status(), /^Stopped\./);
  // The retry is a run of its own.
  const again = form.submit();
  await settle();
  assert.equal(net.runs()[1].init.signal.aborted, false);
  assert.equal(net.runs()[1].init.headers["X-TinyRangeX-Tool-Token"], "t2");
  gate.release(new Response("ok"));
  await again;
  assert.equal(saved.length, 1);
  assert.equal(await saved[0].blob.text(), "ok");
});

test("a failed run keeps the selection and the edits, and a retry uses a new token", async () => {
  const { form, net, saved, control, pick, status, alert, buttons, button, byClass, root } = open({}, (n) => (n === 1 ? new Response("The file is not readable.\n", { status: 422 }) : new Response("ok")));
  pick(new File(["abc"], "a.txt"));
  control("Prefix").value = "edited";
  control("Passphrase").value = "pw";
  control("Prefix").focus();
  await form.submit();
  assert.equal(alert(), "The file is not readable.");
  assert.equal(status(), "");
  assert.equal(form.phase(), "edit");
  assert.equal(root.attrs["aria-busy"], "false");
  assert.deepEqual([control("Prefix").value, control("Passphrase").value, byClass("tool-file-name").text], ["edited", "pw", "a.txt"]);
  assert.equal(control("Prefix").disabled, false);
  assert.equal(doc.activeElement, control("Prefix")); // back where it was
  assert.deepEqual(buttons(), ["Cancel", "Try again"]);
  button("Try again").click();
  await settle();
  assert.deepEqual(net.runs().map((c) => c.init.headers["X-TinyRangeX-Tool-Token"]), ["t1", "t2"]);
  assert.equal(net.runs()[1].init.body.get("prefix"), "edited");
  assert.equal(await net.runs()[1].init.body.get("source").text(), "abc");
  assert.equal(saved.length, 1);
  assert.equal(alert(), "");
  assert.deepEqual(buttons(), ["Close", "Fold"]);
});

test("a refused token or an unreachable lab stops the run with a reason", async () => {
  const calls = [];
  const refused = open({}, null, { fetch: async (path) => { calls.push(path); return new Response("Too many requests.", { status: 429 }); } });
  refused.pick(new File(["abc"], "a.txt"));
  await refused.form.submit();
  assert.deepEqual(calls, ["/api/tools/fold-text/token"]);
  assert.equal(refused.alert(), "Too many requests.");
  const offline = open({}, null, { fetch: async () => { throw new TypeError("Failed to fetch"); } });
  offline.pick(new File(["abc"], "a.txt"));
  await offline.form.submit();
  assert.equal(offline.alert(), "The lab could not be reached. Check the connection and try again.");
  assert.equal(offline.byClass("tool-file-name").text, "a.txt");
});

test("a text response replaces the form with the report", async () => {
  const markup = `<img src=x onerror="alert(1)"><script>alert(2)</script>`;
  const { form, net, saved, state, pick, report, buttons, button, byClass, control } = open({ response: "text" }, () => new Response(markup));
  pick(new File(["abc"], "a.txt"));
  assert.equal(net.calls.length, 0); // not a viewer: it waits for its button
  await form.submit();
  assert.equal(form.phase(), "result");
  assert.equal(report().text, markup);
  assert.equal(report().kids.length, 0); // text, not elements
  assert.equal(doc.activeElement, report());
  assert.deepEqual([byClass("tool-result-name").text, byClass("tool-result-meta").text], ["a.txt", "55 bytes"]);
  assert.equal(report().attrs["aria-labelledby"], byClass("tool-result-name").id);
  assert.equal(byClass("tool-edit").visible, false);
  assert.deepEqual(buttons(), ["Back to form", "Save as file", "Close"]);
  assert.equal(saved.length, 0);
  button("Save as file").click();
  assert.equal(await saved[0].blob.text(), markup);
  assert.equal(byClass("tool-saved").text, "Saved as fold-text-20261205-102030.txt.");
  assert.equal(net.runs().length, 1);
  // Going back gives the form as it was filled in, without the old report.
  button("Back to form").click();
  assert.equal(form.phase(), "edit");
  assert.equal(report().text, "");
  assert.equal(byClass("tool-file-name").text, "a.txt");
  assert.equal(doc.activeElement, control("Source"));
  assert.deepEqual(buttons(), ["Cancel", "Fold"]);
  await form.submit();
  button("Close").click();
  assert.equal(state.closes, 1);
});

test("the legacy displayText flag still shows text, and an empty answer says so", async () => {
  const { form, saved, pick, report, byClass } = open({ displayText: true }, (n) => new Response(n === 1 ? "report" : ""));
  pick(new File(["abc"], "a.txt"));
  await form.submit();
  assert.equal(report().text, "report");
  assert.equal(saved.length, 0);
  await form.submit();
  assert.equal(form.phase(), "result");
  assert.deepEqual([report().visible, byClass("tool-report-empty").visible], [false, true]);
  assert.equal(doc.activeElement, byClass("tool-report-empty"));
});

test("a viewer opens a valid file as soon as it is chosen", async () => {
  const gate = held();
  const { form, net, pick, status, report, buttons, button, byClass, control, errorOf, input } = open(viewer, gate.answer);
  assert.deepEqual(buttons(), ["Cancel"]); // nothing to press: choosing the file is the form
  pick(new File(["one"], "first.txt"));
  await settle();
  assert.equal(form.phase(), "busy");
  assert.equal(status(), "Working on first.txt (3 bytes)…");
  assert.deepEqual(buttons(), ["Stop"]);
  assert.equal(net.runs().length, 1);
  gate.release(new Response("REPORT 1"));
  await settle();
  assert.equal(form.phase(), "result");
  assert.equal(report().text, "REPORT 1");
  assert.equal(byClass("tool-result-name").text, "first.txt");
  assert.deepEqual(buttons(), ["Open another", "Save as file", "Close"]);
  // Open another goes straight to the file dialog; the report stays up until
  // a file is chosen there.
  let dialogs = 0;
  input().addEventListener("click", () => dialogs++);
  button("Open another").click();
  assert.equal(dialogs, 1);
  assert.equal(form.phase(), "result");
  assert.equal(report().text, "REPORT 1");
  pick(new File(["two!"], "second.txt"));
  await settle();
  assert.equal(form.phase(), "busy");
  assert.equal(report().text, ""); // the old report is gone before the new one arrives
  assert.equal(status(), "Working on second.txt (4 bytes)…");
  gate.release(new Response("REPORT 2"));
  await settle();
  assert.deepEqual([report().text, byClass("tool-result-name").text], ["REPORT 2", "second.txt"]);
  assert.equal(await net.runs()[1].init.body.get("report").text(), "two!");
  // A file that cannot be sent brings the form back with the reason and is
  // not sent.
  button("Open another").click();
  pick(new File(["123456789"], "big.txt"));
  await settle();
  assert.equal(form.phase(), "edit");
  assert.equal(net.runs().length, 2);
  assert.equal(errorOf("Report from the Admin Console"), "big.txt is 9 bytes. The limit is 8 bytes.");
  assert.equal(report().text, "");
  assert.equal(doc.activeElement, control("Report from the Admin Console"));
  assert.deepEqual(buttons(), ["Cancel"]);
});

test("a viewer that fails keeps the file and offers to try it again", async () => {
  const { form, net, pick, alert, buttons, button, byClass, report } = open(viewer, (n) => (n === 1 ? new Response("This report is not addressed to this Lab.", { status: 422 }) : new Response("REPORT")));
  pick(new File(["one"], "first.txt"));
  await settle();
  assert.equal(form.phase(), "edit");
  assert.equal(alert(), "This report is not addressed to this Lab.");
  assert.equal(byClass("tool-file-name").text, "first.txt");
  assert.deepEqual(buttons(), ["Cancel", "Try again"]);
  button("Try again").click();
  await settle();
  assert.equal(net.runs().length, 2);
  assert.equal(report().text, "REPORT");
  assert.equal(form.phase(), "result");
});

test("an ordinary form with a file is not sent by choosing the file", async () => {
  const { net, pick, buttons } = open({ ...viewer, submitOnSelect: false }, () => new Response("x"));
  pick(new File(["one"], "first.txt"));
  await settle();
  assert.equal(net.calls.length, 0);
  assert.deepEqual(buttons(), ["Cancel", "Open report"]);
  const multi = open({ response: "text", submitOnSelect: true }, () => new Response("x")); // several fields
  multi.pick(new File(["one"], "first.txt"));
  await settle();
  assert.equal(multi.net.calls.length, 0);
});

test("a file dropped anywhere on a one-file form is taken, and never navigated to", async () => {
  const { form, root, pick, report, byClass } = open({ ...viewer, submitOnSelect: false }, () => new Response("R"));
  assert.equal(root.fire("dragover", { dataTransfer: {} }).prevented, true);
  assert.equal(root.fire("drop", { dataTransfer: { files: [new File(["a"], "edge.txt")] } }).prevented, true);
  assert.equal(byClass("tool-file-name").text, "edge.txt");
  await form.submit();
  assert.equal(form.phase(), "result");
  // Dropped on the report, the new file brings the form back rather than
  // sitting unseen behind the old report.
  root.fire("drop", { dataTransfer: { files: [new File(["b"], "next.txt")] } });
  assert.equal(form.phase(), "edit");
  assert.equal(byClass("tool-file-name").text, "next.txt");
  assert.equal(report().text, "");
  const two = open({ fields: [{ key: "a", kind: "file", label: "A" }, { key: "b", kind: "file", label: "B" }] }, () => new Response("x"));
  const event = two.root.fire("drop", { dataTransfer: { files: [new File(["a"], "x.txt")] } });
  assert.equal(event.prevented, true);
  assert.equal(two.root.all((n) => n.className.split(" ").includes("tool-drop")).every((n) => /\bempty\b/.test(n.className)), true); // which field is unclear
});

test("Enter sends from one-line fields and Ctrl+Enter from a text area", async () => {
  const { form, net, control, pick } = open({}, () => new Response("x"));
  pick(new File(["abc"], "a.txt"));
  const key = (target, event) => { const e = { key: "Enter", ...event }; for (const fn of form.node.listeners.keydown) fn({ target, preventDefault() { e.prevented = true; }, ...e }); return e; };
  assert.equal(key(control("Notes"), {}).prevented, undefined); // a new line
  assert.equal(key(control("Prefix"), { isComposing: true }).prevented, undefined);
  assert.equal(key(control("Case"), {}).prevented, undefined);
  assert.equal(key(control("Source"), {}).prevented, undefined); // Enter on the target opens the file dialog
  assert.equal(net.calls.length, 0);
  assert.equal(key(control("Notes"), { ctrlKey: true }).prevented, true);
  await settle();
  assert.equal(net.runs().length, 1);
  assert.equal(key(control("Prefix"), {}).prevented, true);
  await settle();
  assert.equal(net.runs().length, 2);
});

test("closing abandons the request, drops the values and silences the form", async () => {
  const gate = held();
  const { form, net, saved, state, control, pick, report, byClass, button } = open({ response: "text" }, gate.answer);
  pick(new File(["abc"], "a.txt"));
  control("Passphrase").value = "pw";
  const pending = form.submit();
  await settle();
  assert.equal(net.runs()[0].init.signal.aborted, false);
  form.close();
  assert.equal(net.runs()[0].init.signal.aborted, true);
  gate.release(new Response("late"));
  await pending;
  await settle();
  // The late answer reaches neither the page nor the dialog that replaced
  // this one.
  assert.equal(report().text, "");
  assert.notEqual(form.phase(), "result");
  assert.equal(saved.length, 0);
  assert.equal(control("Passphrase").value, "");
  assert.equal(control("Prefix").value, "> ");
  assert.match(byClass("tool-drop").className, /\bempty\b/);
  await form.submit(); // a closed form sends nothing more
  assert.equal(net.runs().length, 1);
  byClass("tool-drop").fire("drop", { dataTransfer: { files: [new File(["zz"], "late.txt")] } });
  assert.equal(net.runs().length, 1);
  root_buttons(form).forEach((b) => b.click());
  assert.equal(state.closes, 0);
});
const root_buttons = (form) => form.node.all((n) => n.tagName === "BUTTON" && /\bbtn\b/.test(n.className) && !n.disabled);

test("a result from one dialog does not appear in the next", async () => {
  const gate = held();
  const first = open(viewer, gate.answer);
  first.pick(new File(["one"], "first.txt"));
  await settle();
  first.form.close();
  const second = open(viewer, () => new Response("SECOND"));
  gate.release(new Response("FIRST"));
  await settle();
  assert.equal(second.form.phase(), "edit");
  assert.equal(second.report().text, "");
  assert.match(second.byClass("tool-drop").className, /\bempty\b/);
  assert.notEqual(first.control("Report from the Admin Console").id, second.control("Report from the Admin Console").id);
  second.pick(new File(["two"], "second.txt"));
  await settle();
  assert.equal(second.report().text, "SECOND");
  assert.equal(first.report().text, "");
});

test("a large text response is previewed in part", async () => {
  const { text, truncated } = await forms.previewText(new Blob(["aé"]), 2);
  assert.deepEqual([text, truncated], ["a", true]);
  assert.deepEqual(await forms.previewText(new Blob(["aé"]), 3), { text: "aé", truncated: false });
});
