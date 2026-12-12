"use strict";
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (cls) n.className = cls;
  return n;
};
let user,
  csrf,
  peer = "",
  room = "",
  register = false,
  busy = false,
  polling = false,
  latest = "",
  audit = [],
  trials = [],
  tab = "chat";
const notice = (msg) => {
  $("notice").hidden = !msg;
  $("notice").textContent = msg || "";
};
const failure = (e) => notice(e.message || "Check your connection.");
const path = (op) => "/api/room/" + encodeURIComponent(peer) + "/" + op;
const headers = () => ({
  "X-QuantumShield": "1",
  "X-CSRF": csrf || "",
  "X-Room": room,
});
async function api(url, body, blob = false) {
  const options = { headers: headers() };
  if (body !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const r = await fetch(url, options);
  if (!r.ok) {
    if (user && [401, 403].includes(r.status)) location.reload();
    throw Error((await r.json()).error || "Request failed.");
  }
  return blob ? r.blob() : r.json();
}
function enter(data) {
  user = data.user;
  csrf = data.csrf;
  $("myName").textContent = "@" + user;
  $("gate").hidden = true;
  $("workspace").hidden = false;
  $("auth").reset();
  render({ room: null });
}
$("toggle").onclick = () => {
  register = !register;
  $("heading").textContent = $("submit").textContent = register
    ? "Create account"
    : "Sign in";
  $("helper").textContent = register
    ? "Choose a unique username and a lab-only password."
    : "Use your account on this computer.";
  $("toggle").textContent = register
    ? "I already have an account"
    : "Create an account";
  $("password").autocomplete = register ? "new-password" : "current-password";
  $("authError").textContent = "";
};
$("auth").onsubmit = async (e) => {
  e.preventDefault();
  $("submit").disabled = true;
  try {
    enter(
      await api("/api/auth/" + (register ? "register" : "login"), {
        username: $("username").value.toLowerCase().trim(),
        password: $("password").value,
      }),
    );
  } catch (err) {
    $("authError").textContent = err.message;
  } finally {
    $("submit").disabled = false;
  }
};
$("logout").onclick = async () => {
  try {
    await api("/api/logout", {});
    location.reload();
  } catch (err) {
    failure(err);
  }
};
function controls() {
  for (const id of ["send", "text", "upload", "file"])
    $(id).disabled = !room || busy;
  $("peer").disabled = busy || !!room;
  $("join").hidden = !!room;
  $("join").disabled = busy;
  $("clear").hidden = !room;
  $("clear").disabled = busy;
}
async function work(fn) {
  if (busy) return;
  busy = true;
  controls();
  notice();
  try {
    await fn();
  } catch (err) {
    failure(err);
  } finally {
    busy = false;
    controls();
  }
}
function save(blob, name) {
  const link = el("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}
async function sha(file) {
  const bytes = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  return Array.from(new Uint8Array(bytes), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
}
function fileRow(f) {
  const row = el("div", null, "item");
  row.append(
    el("strong", f.name),
    el(
      "small",
      f.author +
        " → " +
        f.target +
        " · " +
        f.size.toLocaleString() +
        " bytes · " +
        new Date(f.time).toLocaleTimeString(),
    ),
  );
  const details = el("details");
  details.append(
    el("summary", "Signature and digest verified"),
    el("code", f.sha256),
  );
  row.append(details);
  if (f.target === user) {
    const btn = el("button", "Verify & download", "light");
    btn.type = "button";
    btn.onclick = () =>
      work(async () => {
        const blob = await api(path("download"), { id: f.id }, true);
        if ((await sha(blob)) !== f.sha256)
          throw Error("Browser checksum mismatch. Download blocked.");
        save(blob, f.name);
        btn.textContent = "SHA-256 matched · download again";
      });
    row.append(btn);
  }
  return row;
}
function render(data) {
  const active = !!data.room;
  if (room !== data.room) {
    $("fileForm").reset();
    $("text").value = "";
    $("transferStatus").textContent = "";
  }
  room = data.room || "";
  $("status").textContent = active ? "Connected" : "Offline";
  $("status").classList.toggle("on", active);
  $("title").textContent = active ? "@" + peer : "Conversation";
  $("countdown").textContent = active
    ? "Clears in " + Math.ceil(data.expires / 60) + " min"
    : "";
  controls();
  const key = active
    ? JSON.stringify([room, data.history, data.files])
    : "offline";
  if (key === latest) return;
  latest = key;
  const log = $("messages");
  const bottom = log.scrollHeight - log.scrollTop - log.clientHeight < 60;
  log.replaceChildren();
  $("crypto").replaceChildren();
  $("files").replaceChildren();
  $("protocol").textContent = active
    ? data.handshake["Protocol version"]
    : "No active connection";
  if (!active || !data.history.length) {
    const intro = el("div", null, "empty");
    intro.append(
      el("strong", active ? "Channel ready" : "Start a conversation"),
      el(
        "p",
        active
          ? "Send a message or share a sample file."
          : "Create a second account in a private window, then connect using its username.",
      ),
    );
    log.append(intro);
  }
  if (!active) return;
  for (const m of data.history) {
    const b = el("div", m.text, "bubble" + (m.author === user ? " me" : ""));
    b.append(
      el(
        "small",
        m.author + " · " + new Date(m.at).toLocaleTimeString() + " · verified",
      ),
    );
    log.append(b);
  }
  if (bottom || data.history.at(-1)?.author === user)
    log.scrollTop = log.scrollHeight;
  const h = data.handshake;
  for (const [k, v] of [
    ["Key exchange", h["Negotiated TLS1.3 group"]],
    ["Cipher", h.Ciphersuite],
    ["Signature", h["Signature type"]],
    ["Certificate", h.Verification],
    ["Setup", data.setup + " ms"],
  ]) {
    const line = el("div", null, "row spread");
    line.append(el("small", k), el("strong", v));
    $("crypto").append(line);
  }
  $("files").append(...data.files.slice().reverse().map(fileRow));
}
$("connect").onsubmit = (e) => {
  e.preventDefault();
  if (room) return;
  work(async () => {
    peer = $("peer").value.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_]{2,23}$/.test(peer))
      throw Error("Enter a valid recipient username.");
    render(await api(path("connect"), {}));
  }).then(() => $("text").focus());
};
$("clear").onclick = () => {
  if (confirm("Clear messages and files for both accounts?"))
    work(async () => {
      render(await api(path("close"), {}));
    });
};
$("compose").onsubmit = (e) => {
  e.preventDefault();
  if (!room) return;
  work(async () => {
    render(await api(path("message"), { text: $("text").value }));
    $("text").value = "";
  }).then(() => $("text").focus());
};
function sendFile(file, hash) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("POST", path("upload"));
    x.responseType = "json";
    x.timeout = 65000;
    for (const [k, v] of Object.entries({
      ...headers(),
      "X-File-Name": encodeURIComponent(file.name),
      "X-SHA256": hash,
      "Content-Type": "application/octet-stream",
    }))
      x.setRequestHeader(k, v);
    x.upload.onprogress = (e) => {
      if (e.lengthComputable) $("progress").value = (100 * e.loaded) / e.total;
    };
    x.upload.onload = () => {
      $("progress").removeAttribute("value");
      $("transferStatus").textContent = "Signing and verifying…";
    };
    x.onloadend = () => {
      if ([401, 403].includes(x.status)) location.reload();
      if (x.status === 200) resolve(x.response);
      else reject(Error(x.response?.error || "Upload interrupted."));
    };
    x.send(file);
  });
}
$("fileForm").onsubmit = (e) => {
  e.preventDefault();
  const file = $("file").files[0];
  work(async () => {
    if (!file?.size || file.size > 5242880)
      throw Error("Choose a nonempty file up to 5 MiB.");
    $("progress").hidden = false;
    $("progress").value = 0;
    $("transferStatus").textContent = "Checking file…";
    try {
      const hash = await sha(file);
      const result = await sendFile(file, hash);
      if (result.file.sha256 !== hash) throw Error("Digest mismatch.");
      $("transferStatus").textContent =
        "Delivered to " + peer + " · SHA-256 matched · " + result.ms + " ms";
      $("fileForm").reset();
      render(await api(path("state")));
    } catch (err) {
      $("transferStatus").textContent = "";
      throw err;
    } finally {
      $("progress").hidden = true;
    }
  });
};
function table(id, rows) {
  $(id).replaceChildren(
    ...rows.map((fields) => {
      const tr = el("tr");
      tr.append(...fields.map((f) => el("td", f)));
      return tr;
    }),
  );
}
function csv(name, rows) {
  save(
    new Blob(
      [
        rows
          .map((fields) =>
            fields
              .map((f) => '"' + String(f).replaceAll('"', '""') + '"')
              .join(","),
          )
          .join("\r\n"),
      ],
      { type: "text/csv" },
    ),
    name,
  );
}
async function monitor() {
  try {
    const { events } = await api("/api/audit");
    const groups = [
      ["Messages", /^Message /],
      ["File transfers", /^File /],
      ["Verified downloads", /^Download verified/],
      ["Alerts", /denied|failure|Failed|rejected|failed/],
    ];
    $("metrics").replaceChildren(
      ...groups.map(([label, regex]) => {
        const item = el("div", null, "card");
        item.append(
          el("small", label),
          el("strong", events.filter((e) => regex.test(e.event)).length),
        );
        return item;
      }),
    );
    audit = events.map((e) => [
      new Date(e.at * 1000).toLocaleString(),
      e.event,
      e.peer || "—",
      e.elapsed == null ? "—" : e.elapsed + " ms",
    ]);
    table("events", audit);
  } catch (err) {
    failure(err);
  }
}
$("refresh").onclick = monitor;
$("auditExport").onclick = () =>
  csv("activity.csv", [["Local time", "Event", "Peer", "Duration"], ...audit]);
$("export").onclick = () =>
  csv("benchmark.csv", [
    ["Trial", "Group", "Setup ms", "Message ms", "File ms"],
    ...trials,
  ]);
$("run").onclick = async () => {
  $("run").disabled = true;
  $("benchStatus").textContent = "Running 10 separate TLS connections…";
  $("bars").replaceChildren();
  $("results").hidden = true;
  try {
    const result = await api("/api/benchmark", {});
    $("benchStatus").textContent =
      result.openssl +
      " · Python " +
      result.python +
      " · " +
      new Date(result.at).toLocaleString();
    for (const [key, name] of [
      ["setup_ms", "Median setup"],
      ["message_ms", "Median message"],
      ["file_ms", "Median file"],
    ]) {
      const card = el("div", null, "chart");
      card.append(el("strong", name));
      const max = Math.max(...Object.values(result.medians).map((v) => v[key]));
      for (const g of ["X25519MLKEM768", "X25519"]) {
        const val = result.medians[g][key],
          meter = el("meter"),
          label = el("div", null, "row spread");
        label.append(el("span", g), el("b", val + " ms"));
        meter.max = max;
        meter.value = val;
        meter.setAttribute("aria-label", g);
        if (g === "X25519") meter.className = "classic";
        card.append(label, meter);
      }
      $("bars").append(card);
    }
    trials = result.rows.map((r) => [
      r.trial,
      r.group,
      r.setup_ms,
      r.message_ms,
      r.file_ms,
    ]);
    table("trials", trials);
    $("results").hidden = false;
  } catch (err) {
    $("benchStatus").textContent = err.message;
  } finally {
    $("run").disabled = false;
  }
};
document.querySelectorAll("nav button").forEach(
  (button) =>
    (button.onclick = () => {
      tab = button.dataset.tab;
      notice();
      for (const b of document.querySelectorAll("nav button")) {
        b.classList.toggle("selected", b === button);
        $(b.dataset.tab).hidden = b !== button;
      }
      if (tab === "security") monitor();
    }),
);
setInterval(async () => {
  if (!user || busy || polling) return;
  polling = true;
  const id = room;
  try {
    if (room) {
      const data = await api(path("state"));
      if (!busy && id === room) {
        if (!data.room || data.room !== id) {
          render({ room: null });
          notice("Channel closed. Reconnect to continue.");
        } else render(data);
      }
    } else if ((await api("/api/me")).csrf !== csrf) location.reload();
  } catch (err) {
    failure(err);
  } finally {
    polling = false;
  }
}, 2500);
setInterval(() => {
  if (user && tab === "security") monitor();
}, 10000);
api("/api/me")
  .then(enter)
  .catch(() => {});
