// Lab forms — renders a form the lab declared, submits it as one multipart
// request and shows the response.
//
// A declaration is data: field kinds, labels and limits. Nothing in it is
// run or inserted as markup, and a response is only ever shown as plain text
// or handed to the browser as a download. The values live in the open form:
// they are sent to the form's own endpoint and are never stored.
"use strict";

(function (root) {
const KINDS = ["file", "secret", "text", "choice", "multiline"];
// A text response larger than this is shown truncated; the whole of it can
// still be saved.
const TEXT_PREVIEW_BYTES = 1 << 20;

const encoder = new TextEncoder();
const byteLength = (text) => encoder.encode(text).length;
const byteSize = (n) => (n >= 1 << 20 ? `${+(n / (1 << 20)).toFixed(1)} MiB` : n >= 1 << 10 ? `${+(n / (1 << 10)).toFixed(1)} KiB` : n === 1 ? "1 byte" : `${n} bytes`);
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "form";
const string = (v) => (typeof v === "string" ? v : "");

// ------------------------------------------------------------ declaration
function normalizeField(f) {
  if (!f || typeof f.key !== "string" || !f.key) return null;
  const kind = KINDS.includes(f.kind) ? f.kind : "text";
  const options = kind === "choice" && Array.isArray(f.options) ? f.options.filter((o) => typeof o === "string") : [];
  // A file or a secret never starts filled in.
  let initial = kind === "file" || kind === "secret" ? "" : string(f.initial);
  if (kind === "text") initial = initial.replace(/[\r\n]+/g, " ");
  if (kind === "choice" && !options.includes(initial)) initial = "";
  return {
    key: f.key, kind, label: string(f.label) || f.key, help: string(f.help), required: f.required !== false,
    maxBytes: Number.isSafeInteger(f.maxBytes) && f.maxBytes > 0 ? f.maxBytes : 0,
    accept: kind === "file" && Array.isArray(f.accept) ? f.accept.filter((a) => /^\.[a-z0-9]{1,8}$/.test(a)) : [],
    options, initial, placeholder: kind === "file" || kind === "choice" ? "" : string(f.placeholder),
  };
}
// The response mode is `response`; a declaration without one falls back to
// the older `displayText` flag. Anything unrecognized is a download.
function responseMode(tool) {
  const declared = tool?.response && typeof tool.response === "object" ? tool.response.mode : tool?.response;
  if (declared === "text" || declared === "download") return declared;
  return tool?.displayText ? "text" : "download";
}
function normalizeForm(tool) {
  const seen = new Set();
  const fields = (Array.isArray(tool?.fields) ? tool.fields : []).map(normalizeField)
    .filter((f) => f && !seen.has(f.key) && seen.add(f.key));
  const response = responseMode(tool);
  return {
    id: string(tool?.id), title: string(tool?.title), description: string(tool?.description), submit: string(tool?.submit) || "Run",
    fields, response,
    extension: /^[a-z0-9]{1,8}$/.test(tool?.outputExtension) ? tool.outputExtension : response === "text" ? "txt" : "bin",
    // A viewer may ask to open a file as soon as one is chosen. That is only
    // honoured where choosing the file is the whole form and the answer is
    // shown, never saved: one required file and a text response. Every other
    // form is sent when its button is pressed.
    submitOnSelect: tool?.submitOnSelect === true && response === "text" && fields.length === 1 && fields[0].kind === "file" && fields[0].required,
  };
}

// ------------------------------------------------------------- submission
const isBlob = (v) => !!v && typeof v === "object" && typeof v.size === "number" && typeof v.slice === "function";
const valueBytes = (value) => (isBlob(value) ? value.size : byteLength(string(value)));
const isPresent = (value) => isBlob(value) || string(value) !== "";
// checkValue returns why a value cannot be sent, or "".
function checkValue(f, value) {
  const size = valueBytes(value);
  if (f.kind === "file" && isBlob(value) && !size) return `${string(value.name) || f.label} is empty. Choose a file with something in it.`;
  if (!size) return !f.required ? "" : f.kind === "file" ? `Choose a file for ${f.label}.` : `${f.label} is required.`;
  if (f.kind === "file" ? !isBlob(value) : typeof value !== "string") return `${f.label} is not valid.`;
  if (f.maxBytes && size > f.maxBytes) {
    const what = f.kind === "file" ? string(value.name) || f.label : f.label;
    // Just over the limit, both sizes round to the same words.
    return byteSize(size) === byteSize(f.maxBytes) ? `${what} is just over the limit of ${byteSize(f.maxBytes)}.`
      : `${what} is ${byteSize(size)}. The limit is ${byteSize(f.maxBytes)}.`;
  }
  if (f.kind === "text" && /[\r\n]/.test(value)) return `${f.label} must be one line of text.`;
  if (f.kind === "choice" && !f.options.includes(value)) return `Choose one of the listed values for ${f.label}.`;
  return "";
}
// collect validates the values in field order. It returns the first failure
// as { error, key } or the multipart parts as { parts: [[key, part]] }. An
// optional field left empty is not sent.
function collect(fields, values) {
  const parts = [];
  for (const f of fields) {
    const value = values[f.key];
    const error = checkValue(f, value);
    if (error) return { error, key: f.key };
    if (!valueBytes(value)) continue;
    // A file goes without its name: the lab works on the bytes alone. Text
    // of several lines goes as bytes too, because a multipart string value
    // has its line endings rewritten to CRLF on the way out.
    parts.push([f.key, f.kind === "file" || f.kind === "multiline" ? new Blob([value]) : value]);
  }
  return { parts };
}
// send obtains the single-use token of one call and spends it on the run.
// Every attempt needs its own token, so a retry starts here again.
async function send(id, parts, { fetch = root.fetch.bind(root), signal } = {}) {
  const path = `/api/tools/${encodeURIComponent(id)}`;
  const refused = async (res) => new Error((await res.text().catch(() => "")).trim() || `The lab answered ${res.status}.`);
  const issued = await fetch(`${path}/token`, { method: "POST", cache: "no-store", credentials: "same-origin", signal, headers: { "X-TinyRangeX": "lab" } });
  if (!issued.ok) throw await refused(issued);
  const token = (await issued.json().catch(() => null))?.token;
  if (typeof token !== "string" || !token) throw new Error("The lab did not issue a token for this form.");
  const body = new FormData();
  for (const [key, part] of parts) body.append(key, part);
  const res = await fetch(`${path}/run`, {
    method: "POST", cache: "no-store", credentials: "same-origin", body, signal,
    headers: { "X-TinyRangeX": "lab", "X-TinyRangeX-Tool-Token": token },
  });
  if (!res.ok) throw await refused(res);
  return res.blob();
}
// failureText says why a run failed. What the lab answered is shown as it
// is; a request that never got an answer has no message worth showing.
function failureText(err) {
  if (err?.name === "TypeError") return "The lab could not be reached. Check the connection and try again.";
  return string(err?.message) || "The lab did not answer.";
}
function downloadName(form, now = new Date()) {
  const stamp = now.toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
  return `${slug(form.id)}-${stamp}.${form.extension}`;
}
// previewText decodes at most TEXT_PREVIEW_BYTES of a response for display.
async function previewText(blob, limit = TEXT_PREVIEW_BYTES) {
  const truncated = blob.size > limit;
  let text = new TextDecoder("utf-8").decode(await blob.slice(0, limit).arrayBuffer());
  if (truncated) text = text.replace(/�+$/, ""); // a character cut at the limit
  return { text, truncated };
}
function saveBlob(doc, blob, name) {
  const link = doc.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  doc.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// ---------------------------------------------------------------- render
function builder(doc) {
  return (tag, attrs = {}, ...kids) => {
    const n = doc.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) n.append(kid);
    return n;
  };
}
let serial = 0;

// Each control reports its value, takes the focus and can be reset or locked.
// `changed(problem)` is called when the value changes, or with a problem
// that left the value as it was.
//
// A file is chosen from a full-width target that is one real button: it
// opens the browser's file dialog, takes a dropped file and keeps the focus
// when a file is chosen, changed or removed.
function fileControl(el, f, ids, changed) {
  let file = null, locked = false;
  const input = el("input", { type: "file", hidden: true, tabindex: "-1", "aria-hidden": "true", accept: f.accept.join(",") || null });
  const title = el("span", { class: "tool-drop-title" });
  const limit = [f.accept.join(", "), f.maxBytes ? `up to ${byteSize(f.maxBytes)}` : ""].filter(Boolean).join(" · ");
  const sub = el("span", { class: "tool-drop-sub" }, "or drop it here", limit ? el("span", { class: "tool-drop-limit", text: limit.charAt(0).toUpperCase() + limit.slice(1) }) : null);
  // Named by the field's label and its own text: "Source Choose a file …".
  const browse = el("button", { class: "tool-browse", type: "button", id: ids.control, "aria-labelledby": `${ids.label} ${ids.control}`, onclick: () => input.click() }, title, sub);
  const name = el("span", { class: "tool-file-name mono" });
  const size = el("span", { class: "tool-file-size" });
  const info = el("div", { class: "tool-file-info" }, name, size);
  const clear = el("button", { class: "act", type: "button", text: "Remove", onclick: () => { set(null); browse.focus(); } });
  const node = el("div", { class: "tool-drop" }, input, info, browse, clear);
  function set(next, quiet) {
    file = next || null;
    name.textContent = file ? file.name : "";
    name.title = file ? file.name : "";
    size.textContent = file ? byteSize(file.size) : "";
    title.textContent = file ? "Choose a different file" : "Choose a file";
    clear.setAttribute("aria-label", file ? `Remove ${file.name}` : "Remove");
    info.hidden = clear.hidden = !file;
    sub.hidden = !!file;
    node.classList.toggle("empty", !file);
    if (!quiet) changed();
  }
  // take accepts what the file dialog or a drop offered.
  function take(list) {
    const offered = [...(list || [])];
    if (locked || !offered.length) return;
    if (offered.length > 1) return changed("Choose one file. Several were dropped, so none was taken.");
    set(offered[0]);
  }
  input.addEventListener("change", () => { const picked = [...(input.files || [])]; input.value = ""; take(picked.slice(0, 1)); });
  let over = 0;
  const hover = (on) => { over = on ? over + 1 : Math.max(0, over - 1); node.classList.toggle("over", over > 0 && !locked); };
  node.addEventListener("dragenter", (e) => { e.preventDefault(); hover(true); });
  node.addEventListener("dragleave", () => hover(false));
  node.addEventListener("dragover", (e) => { e.preventDefault(); if (e.dataTransfer) e.dataTransfer.dropEffect = locked ? "none" : "copy"; });
  node.addEventListener("drop", (e) => { e.preventDefault(); e.stopPropagation?.(); over = 0; node.classList.toggle("over", false); take(e.dataTransfer?.files); });
  set(null, true);
  return {
    node, focus: browse, value: () => file, take, open: () => input.click(),
    reset: () => set(null, true),
    lock: (on) => { locked = on; browse.disabled = clear.disabled = on; if (on) { over = 0; node.classList.toggle("over", false); } },
  };
}
function valueControl(el, f, ids, changed) {
  let input;
  if (f.kind === "choice") {
    input = el("select", { class: "field tool-input", id: ids.control },
      !f.required && el("option", { value: "", text: "—" }), f.options.map((o) => el("option", { value: o, text: o })));
  } else if (f.kind === "multiline") {
    input = el("textarea", { class: "field tool-input tool-multiline", id: ids.control, rows: "8", wrap: "off", spellcheck: "false", autocapitalize: "off", autocomplete: "off", placeholder: f.placeholder || null });
  } else {
    input = el("input", { class: "field tool-input", id: ids.control, type: f.kind === "secret" ? "password" : "text", spellcheck: "false",
      autocapitalize: "off", autocomplete: f.kind === "secret" ? "off" : null, placeholder: f.placeholder || null });
  }
  if (f.required) input.setAttribute("aria-required", "true");
  const reset = () => {
    if (f.kind !== "choice" || f.initial) input.value = f.initial;
    else input.selectedIndex = 0;
  };
  reset();
  input.addEventListener("input", () => changed());
  input.addEventListener("change", () => changed());
  return { node: input, focus: input, value: () => input.value, reset, lock: (on) => { input.disabled = on; } };
}

// createForm renders one declared form with its own buttons. The caller
// places `node` in a dialog and calls `close` when the dialog goes away;
// the form calls `onClose` when one of its buttons asks to leave.
//
// The form is in one of three phases:
//
//   edit    the fields, with what is wrong beside each one
//   busy    the fields locked, progress shown and a Stop button
//   result  the text the lab answered, in place of the fields
//
// The values stay as they are after a submission, failed, stopped or
// successful, so the form can be corrected or sent again; `close` discards
// them. Every submission has its own number: an answer that arrives after
// the run was stopped, replaced or closed is dropped.
function createForm(tool, { document: doc = root.document, fetch, save, now, onClose = () => {} } = {}) {
  const el = builder(doc);
  const form = normalizeForm(tool);
  const uid = `tool-${++serial}`;
  let phase = "edit", closed = false, run = 0, abort = null;
  let output = null, failure = "", failed = false, notice = "", finished = false;

  // ---- fields
  const fields = form.fields.map((f, i) => {
    const ids = { control: `${uid}-f${i}`, label: `${uid}-f${i}-label`, help: `${uid}-f${i}-help`, error: `${uid}-f${i}-error` };
    const field = { f, ids, touched: false, problem: "", error: "" };
    field.ctl = (f.kind === "file" ? fileControl : valueControl)(el, f, ids, (problem) => edited(field, problem));
    // A file control is a button the label names by reference; the others
    // are labelled the ordinary way.
    field.label = el("label", { class: "tool-label", id: ids.label, for: ids.control }, f.label, f.required ? null : el("span", { class: "tag", text: "optional" }));
    field.help = f.help ? el("div", { class: "tool-help", id: ids.help, text: f.help }) : null;
    // A file is refused the moment it is chosen, with the focus still on the
    // button, so that message is announced; the others are read with the
    // field the focus moves to.
    field.errorNode = el("div", { class: "tool-error", id: ids.error, role: f.kind === "file" ? "alert" : null, hidden: true });
    field.row = el("div", { class: `tool-field tool-${f.kind}` }, field.label, field.help, field.ctl.node, field.errorNode);
    return field;
  });
  const only = fields.length === 1 ? fields[0] : null;
  const files = fields.filter((x) => x.f.kind === "file");
  const values = () => Object.fromEntries(fields.map((x) => [x.f.key, x.ctl.value()]));
  // A field says what is wrong once it holds something or a submission was
  // tried; an untouched empty field is not an error yet.
  function check(field) {
    const value = field.ctl.value();
    field.error = field.problem || (field.touched || isPresent(value) ? checkValue(field.f, value) : "");
    field.errorNode.textContent = field.error;
    field.errorNode.hidden = !field.error;
    field.row.classList.toggle("bad", !!field.error);
    const target = field.ctl.focus;
    if (field.error) target.setAttribute("aria-invalid", "true"); else target.removeAttribute("aria-invalid");
    const described = [field.help && field.ids.help, field.error && field.ids.error].filter(Boolean).join(" ");
    if (described) target.setAttribute("aria-describedby", described); else target.removeAttribute("aria-describedby");
    return field.error;
  }

  // ---- edit view
  const alertNode = el("div", { class: "tool-alert", role: "alert", hidden: true });
  const statusText = el("span", { class: "tool-status-text" });
  const again = el("button", { class: "act", type: "button", text: "Save again", hidden: true, onclick: () => { if (output) store(output); } });
  const bar = el("div", { class: "tool-progress", "aria-hidden": "true", hidden: true }, el("i"));
  // The status takes the focus while the fields are locked, so the focus is
  // neither lost nor left on a button a second Enter would press.
  const status = el("div", { class: "tool-status", role: "status", "aria-live": "polite", tabindex: "-1", hidden: true }, el("div", { class: "tool-status-line" }, statusText, again), bar);
  const leave = el("button", { class: "btn", type: "button", onclick: () => (phase === "busy" ? stop() : onClose()) });
  const go = el("button", { class: "btn primary", type: "button", onclick: () => submit() });
  const editView = el("div", { class: "tool-edit" },
    form.description ? el("div", { class: "tool-intro", text: form.description }) : null,
    fields.length ? fields.map((x) => x.row) : el("div", { class: "tool-intro", text: "Nothing to fill in." }),
    alertNode, status, el("div", { class: "tool-actions" }, leave, go));

  // ---- result view
  const resultName = el("div", { class: "tool-result-name mono", id: `${uid}-result` });
  const resultMeta = el("div", { class: "tool-result-meta" });
  const preview = el("pre", { class: "tool-report", tabindex: "0", role: "region", "aria-labelledby": `${uid}-result` });
  const hollow = el("div", { class: "tool-report-empty", tabindex: "-1", text: "The lab answered with nothing to show.", hidden: true });
  const savedNote = el("span", { class: "tool-saved", role: "status", "aria-live": "polite" });
  const another = el("button", { class: "btn primary-ghost", type: "button", text: form.submitOnSelect ? "Open another" : "Back to form", onclick: () => {
    // A viewer goes straight to the file dialog and keeps the report up
    // until another file is chosen.
    if (form.submitOnSelect) only.ctl.open(); else { show("edit"); focusFirst(); }
  } });
  const keep = el("button", { class: "btn", type: "button", text: "Save as file", onclick: () => { if (output) savedNote.textContent = `Saved as ${store(output)}.`; } });
  const done = el("button", { class: "btn", type: "button", text: "Close", onclick: () => onClose() });
  const resultView = el("div", { class: "tool-result", hidden: true },
    el("div", { class: "tool-result-head" }, resultName, resultMeta), preview, hollow,
    el("div", { class: "tool-actions" }, another, savedNote, keep, done));

  const store = (blob) => {
    const name = downloadName(form, now ? now() : new Date());
    (save || ((b, n) => saveBlob(doc, b, n)))(blob, name);
    return name;
  };
  const focusFirst = () => (fields.find((x) => x.error) || fields[0])?.ctl.focus.focus();
  const subject = () => {
    const file = files.length === 1 ? files[0].ctl.value() : null;
    return file ? { name: string(file.name) || files[0].f.label, size: file.size } : null;
  };

  // show draws the phase: which view is up, what the buttons say and what
  // the status line reports.
  function show(next) {
    if (next) phase = next;
    const busy = phase === "busy";
    if (phase !== "result") { output = form.response === "text" ? null : output; if (form.response === "text") preview.textContent = ""; }
    editView.hidden = phase === "result";
    resultView.hidden = phase !== "result";
    for (const x of fields) x.ctl.lock(busy);
    node.setAttribute("aria-busy", busy ? "true" : "false");
    node.className = `tool-form is-${phase}`;
    alertNode.textContent = busy ? "" : failure;
    alertNode.hidden = busy || !failure;
    const about = subject();
    statusText.textContent = busy ? (about ? `Working on ${about.name} (${byteSize(about.size)})…` : "Working…") : notice;
    status.hidden = !busy && !notice;
    status.className = `tool-status${busy ? " busy" : finished ? " ok" : ""}`;
    bar.hidden = !busy;
    again.hidden = busy || !finished || !output;
    leave.textContent = busy ? "Stop" : finished ? "Close" : "Cancel";
    go.textContent = failed ? "Try again" : form.submit;
    go.disabled = busy;
    // A viewer opens a file as it is chosen, so its button is only there to
    // try the same file again.
    go.hidden = form.submitOnSelect && (busy || !only.ctl.value() || !!only.error);
  }
  // edited runs when a value changed, or a control refused one.
  function edited(field, problem) {
    if (closed) return;
    field.problem = string(problem);
    if (!field.problem && !isPresent(field.ctl.value()) && field.f.kind === "file") field.touched = false;
    check(field);
    if (phase === "busy") return;
    // What was reported belongs to the values as they were.
    failure = ""; failed = false; notice = ""; finished = false;
    if (form.response !== "text") output = null;
    if (form.submitOnSelect && !field.error && isPresent(field.ctl.value())) return void submit();
    // A report belongs to the values it was made from: once they change, or
    // a choice is refused, the fields come back up with the reason.
    if (phase === "result") { show("edit"); field.ctl.focus.focus(); } else show();
  }

  async function submit() {
    if (closed || phase === "busy") return;
    for (const x of fields) { x.touched = true; x.problem = ""; check(x); }
    const bad = fields.find((x) => x.error);
    if (bad) {
      failure = ""; failed = false;
      show("edit");
      bad.ctl.focus.focus();
      return;
    }
    const { error, parts } = collect(form.fields, values());
    if (error) { failure = error; show("edit"); return; }
    const mine = ++run;
    const current = abort = new AbortController();
    const held = doc.activeElement;
    const about = subject();
    output = null; failure = ""; failed = false; notice = ""; finished = false;
    preview.textContent = ""; savedNote.textContent = "";
    show("busy");
    status.focus();
    const refocus = (fallback) => {
      const target = held && node.contains(held) && !held.disabled && !held.hidden && !resultView.contains(held) ? held : fallback;
      target.focus();
    };
    try {
      const blob = await send(form.id, parts, { fetch, signal: current.signal });
      if (mine !== run) return;
      if (form.response === "text") {
        const { text, truncated } = await previewText(blob);
        if (mine !== run) return;
        output = blob;
        preview.textContent = text; // plain text: never parsed as markup
        preview.hidden = !blob.size;
        hollow.hidden = !!blob.size;
        resultName.textContent = about ? about.name : form.title || "Output";
        resultName.title = about ? about.name : "";
        resultMeta.textContent = truncated
          ? `Showing the first ${byteSize(TEXT_PREVIEW_BYTES)} of ${byteSize(blob.size)}. Save as file to read all of it.`
          : blob.size ? byteSize(blob.size) : "";
        resultMeta.className = `tool-result-meta${truncated ? " warn" : ""}`;
        phase = "result"; // set first: show() keeps the output of this phase
        show();
        (blob.size ? preview : hollow).focus();
      } else {
        const name = store(blob);
        output = blob;
        notice = `Saved ${name} (${byteSize(blob.size)}).`;
        finished = true;
        show("edit");
        leave.focus();
      }
    } catch (err) {
      if (mine !== run) return;
      failure = failureText(err);
      failed = true;
      show("edit");
      refocus(go.hidden ? fields[0]?.ctl.focus || leave : go);
    } finally {
      if (abort === current) abort = null;
    }
  }
  // stop abandons the run and gives the form back as it was filled in.
  function stop() {
    if (phase !== "busy") return;
    run++;
    abort?.abort();
    abort = null;
    notice = "Stopped. Your entries are still here.";
    failed = true;
    show("edit");
    (go.hidden ? leave : go).focus();
  }

  function onKey(e) {
    if (e.key !== "Enter" || e.isComposing || phase !== "edit") return;
    const tag = e.target?.tagName;
    // Enter sends from a one-line field; in a text area it is a new line and
    // Ctrl+Enter or Cmd+Enter sends.
    if (tag === "INPUT" || (tag === "TEXTAREA" && (e.ctrlKey || e.metaKey))) { e.preventDefault(); submit(); }
  }
  // A file dropped beside the target must not make the browser leave the
  // lab for it. Where the form takes one file, anywhere on it will do.
  const onDragOver = (e) => { e.preventDefault(); if (e.dataTransfer) e.dataTransfer.dropEffect = files.length === 1 && phase !== "busy" ? "copy" : "none"; };
  const onDrop = (e) => { e.preventDefault(); if (files.length === 1 && phase !== "busy" && !closed) files[0].ctl.take(e.dataTransfer?.files); };

  const node = el("div", { class: "tool-form", onkeydown: onKey, ondragover: onDragOver, ondrop: onDrop }, editView, resultView);
  for (const x of fields) check(x);
  show();

  return {
    form, node, submit, stop,
    phase: () => phase,
    focus: focusFirst,
    // close abandons a request still in flight and drops the values. Nothing
    // reaches the page or `onClose` from this form afterwards.
    close: () => {
      if (closed) return;
      closed = true;
      run++;
      abort?.abort();
      abort = null;
      output = null;
      preview.textContent = "";
      onClose = () => {};
      for (const x of fields) x.ctl.reset();
    },
  };
}

const LabForms = { TEXT_PREVIEW_BYTES, byteSize, normalizeForm, responseMode, checkValue, collect, send, failureText, downloadName, previewText, createForm };
if (typeof module === "object" && module.exports) module.exports = LabForms;
else root.LabForms = LabForms;
})(typeof globalThis !== "undefined" ? globalThis : this);
