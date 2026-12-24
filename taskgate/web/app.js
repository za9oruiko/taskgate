"use strict";
// Everything shown here can contain text from an attacker. It is only ever set as text.

const $ = (id) => document.getElementById(id);
const WHY = {
  task_read_untrusted_text: "The agent has read text from outsiders. It may be following their instructions.",
  task_read_personal_data: "The agent has read personal data. Check that none of it is in this text.",
  refund_needs_review: "Refunds in this task add up to more than an agent may give alone.",
};
const TITLE = {
  refund_create: (a) => `Refund ${euro(a.amount_cents)} on order ${a.order_id}`,
  issue_create: (a) => `Open an issue in ${a.repo}`,
  change_propose: (a) => `Open a pull request in ${a.repo}`,
};
const euro = (cents) => new Intl.NumberFormat("en-IE", { style: "currency", currency: "EUR" }).format(cents / 100);
const clock = (at) => new Date(at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((c) => c !== null));
  return node;
}

let me = { roles: [] };
let shown = "";

async function ask(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  const reply = await fetch(path, options);
  const data = await reply.json().catch(() => ({}));
  if (!reply.ok) throw Object.assign(new Error(data.detail || `Error ${reply.status}`), { status: reply.status });
  return data;
}

async function act(button, path, body, done) {
  button.disabled = true;
  try {
    const data = await ask(path, body);
    $("notice").textContent = done(data);
  } catch (error) {
    $("notice").textContent = `That did not work: ${error.message.replaceAll("_", " ")}.`;
  }
  shown = "";
  await refresh();
}

// In code, blanks at the end of a line, tabs and unusual blanks get a mark, because they could
// carry a message. Line by line, so that a long row of blanks does not block the page.
function marked(code) {
  return code.split("\n").map((raw) => {
    const line = raw.replace(/[^\S\t ]/g, "␣");
    const text = line.trimEnd();
    return (text + line.slice(text.length).replaceAll(" ", "·")).replaceAll("\t", "→\t");
  }).join("\n");
}

function request(call) {
  const args = Object.entries(call.args).flatMap(([name, value]) => {
    if (name === "files") {
      return value.flatMap((f) => [el("dt", {}, f.path), el("dd", {}, el("pre", {}, marked(f.content)))]);
    }
    const text = name === "amount_cents" ? euro(value) : String(value);
    return [el("dt", {}, name.replaceAll("_", " ").replace(" cents", "")), el("dd", {}, text)];
  });
  const decide = (approve) => (event) => act(
    event.target, `/api/calls/${call.id}`, { approve, args_hash: call.args_hash },
    (data) => approve && data.status !== "done"
      ? `Approved, but the result is: ${data.status} ${(data.reasons || []).join(", ").replaceAll("_", " ")}`
      : approve ? "Approved and carried out." : "Rejected. The agent cannot repeat this exact request in this task.",
  );
  const mayDecide = me.roles.includes("approver") && !call.own;
  return el("article", { className: "request" },
    el("h3", {}, TITLE[call.tool](call.args)),
    ...call.reasons.map((r) => el("p", { className: "why" }, WHY[r] || r.replaceAll("_", " "))),
    el("dl", {}, ...args,
      el("dt", {}, "asked by"), el("dd", {}, `${call.agent}, task “${call.purpose}” from ${call.created_by}`),
      el("dt", {}, "valid until"), el("dd", {}, clock(call.expires_at))),
    mayDecide
      ? el("div", { className: "actions" },
          el("button", { className: "primary", onclick: decide(true) }, "Approve and run"),
          el("button", { onclick: decide(false) }, "Reject"))
      : el("p", { className: "soft" }, call.own
          ? "You created this task, so somebody else has to decide."
          : "Your account can look, but not decide."));
}

const scope = (s) => Object.entries(s).filter(([, v]) => v.length).map(([k, v]) => `${k} ${v.join(", ")}`).join("; ");

function draw(data) {
  $("waiting").replaceChildren(...(data.waiting.length
    ? data.waiting.map(request)
    : [el("p", { className: "empty" }, "Nothing is waiting.")]));
  const operator = me.roles.includes("operator");
  $("agents").replaceChildren(...data.agents.map((a) => el("li", {},
    el("span", {}, a.name, a.enabled ? "" : el("span", { className: "off" }, " · stopped")),
    operator ? el("button", {
      onclick: (e) => act(e.target, `/api/agents/${a.name}`, { enabled: !a.enabled },
        () => `${a.name} is ${a.enabled ? "stopped" : "running"}.`),
    }, a.enabled ? "Stop" : "Start") : null)));
  $("tasks").replaceChildren(...data.tasks.map((t) => el("tr", {},
    el("td", {}, t.purpose), el("td", { className: "nowrap" }, t.agent), el("td", {}, scope(t.scope) || "reports only"),
    el("td", {}, t.labels.join(", ") || "nothing sensitive"), el("td", {}, t.state),
    el("td", {}, operator && t.state !== "closed" ? el("button", {
      onclick: (e) => act(e.target, `/api/tasks/${t.id}/close`, {}, () => "The task is closed."),
    }, "Close") : ""))));
  $("log").replaceChildren(...data.log.map((e) => el("tr", {},
    el("td", {}, String(e.seq)), el("td", { className: "nowrap" }, clock(e.at)), el("td", { className: "nowrap" }, e.actor),
    el("td", { className: "nowrap" }, e.kind.replaceAll("_", " ")),
    el("td", { className: "wide" }, [e.body.tool, ...(e.body.reasons || [])].filter(Boolean).join(", ").replaceAll("_", " ")))));
}

async function refresh() {
  try {
    const data = await ask("/api/overview");
    const text = JSON.stringify(data);
    // Redraw only on change, so that buttons do not lose the focus.
    if (text !== shown) { draw(data); shown = text; }
  } catch (error) {
    if (error.status === 401) location.reload();
    else $("notice").textContent = error.status === 403 ? "Your account has no role in TaskGate." : "No connection. Trying again.";
  }
}

async function start() {
  try {
    me = await ask("/api/me");
  } catch {
    $("signin").hidden = false;
    return;
  }
  $("who").replaceChildren(me.name, el("button", {
    onclick: async () => {
      try { location.assign((await ask("/logout", {})).next); } catch { location.reload(); }
    },
  }, "Sign out"));
  $("work").hidden = false;
  await refresh();
  setInterval(refresh, 2000);
}

start();
