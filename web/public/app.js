const state = {
  identity: null,
  channels: [],
  users: [],
  activeChannel: "#general",
  messages: [],
  nick: sessionStorage.getItem("dnis-irc-chat-nick") || "guest",
  hostSession: null,
  chatSession: sessionStorage.getItem("dnis-irc-chat-session") || null,
  banned: [],
  muted: [],
  emojiCategories: [],
  activeEmojiCat: "smileys"
};

const $ = (id) => document.getElementById(id);

function headers(extra = {}) {
  const h = { "Content-Type": "application/json", ...extra };
  if (state.hostSession) h["X-Host-Session"] = state.hostSession;
  if (state.chatSession) h["X-Chat-Session"] = state.chatSession;
  return h;
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: headers(options.headers || {})
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.message || data.code || "Request failed");
  }
  return data;
}

let toastTimer = null;
function showToast(msg, isError = false) {
  const el = $("toast-banner");
  el.textContent = msg;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 5000);
}

function updateHostUi() {
  const unlocked = Boolean(state.hostSession);
  document.querySelectorAll(".host-only").forEach((el) => {
    el.classList.toggle("hidden", !unlocked);
  });
  const btn = $("host-auth-btn");
  btn.textContent = unlocked ? "👑 Host Root Active" : "🔑 Host Root Unlock";
}

function renderChannels() {
  const ul = $("channel-list");
  ul.innerHTML = "";
  for (const ch of state.channels) {
    const li = document.createElement("li");
    li.className = "channel-item" + (ch.name === state.activeChannel ? " active" : "");
    const nameSpan = document.createElement("span");
    nameSpan.textContent = ch.name;
    const countSpan = document.createElement("span");
    countSpan.className = "badge";
    countSpan.textContent = String(ch.message_count || 0);
    li.append(nameSpan, countSpan);
    li.addEventListener("click", () => selectChannel(ch.name));
    ul.appendChild(li);
  }
}

function renderUsers() {
  const ul = $("member-list");
  ul.innerHTML = "";
  $("member-count").textContent = String(state.users.length);
  for (const user of state.users) {
    const li = document.createElement("li");
    li.className = "member-item";
    const left = document.createElement("span");
    left.textContent = (user.is_host_root_admin ? "👑 " : "● ") + user.nick + (user.muted ? " (muted)" : "");
    li.appendChild(left);
    if (user.is_host_root_admin) {
      const badge = document.createElement("span");
      badge.className = "host-badge";
      badge.textContent = "Root Admin";
      li.appendChild(badge);
    } else if (state.hostSession) {
      const actions = document.createElement("span");
      actions.style.display = "flex";
      actions.style.gap = "4px";
      for (const [label, act] of [["🔇", user.muted ? "unmute" : "mute"], ["👢", "kick"], ["⛔", "ban"]]) {
        const b = document.createElement("button");
        b.className = "btn btn-ghost btn-sm";
        b.textContent = label;
        b.title = act + " " + user.nick;
        b.addEventListener("click", () => runModeration(act, { target: user.nick }));
        actions.appendChild(b);
      }
      li.appendChild(actions);
    }
    ul.appendChild(li);
  }
}


function formatBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(2) + " MB";
}

// Clickable download card for a session-shared file. Downloads go through fetch
// with the chat/host session headers and are saved as attachments (never inline).
function renderFileCard(file) {
  const cardEl = document.createElement("div");
  cardEl.className = "file-card";
  const icon = document.createElement("span");
  icon.className = "file-card-icon";
  icon.textContent = "📎";
  const info = document.createElement("div");
  info.className = "file-card-info";
  const name = document.createElement("div");
  name.className = "file-card-name";
  name.textContent = file.filename;
  const meta = document.createElement("div");
  meta.className = "file-card-meta";
  meta.textContent = formatBytes(file.size) + " · " + file.mime_type + " · SHA-256 " + String(file.sha256).slice(0, 16) + "…";
  meta.title = "SHA-256 " + file.sha256;
  info.append(name, meta);
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-outline btn-sm file-card-download";
  btn.textContent = "⬇ Download";
  btn.addEventListener("click", () => downloadSharedFile(file));
  cardEl.append(icon, info, btn);
  return cardEl;
}

async function downloadSharedFile(file) {
  try {
    const res = await fetch("./api/files/" + encodeURIComponent(file.id), { headers: headers() });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.message || "Download failed (" + res.status + ")");
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = file.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (err) {
    showToast(err.message, true);
  }
}

const MAX_SHARED_FILE_BYTES = 10 * 1024 * 1024;

async function uploadSharedFile(file) {
  if (!file) return;
  if (file.size > MAX_SHARED_FILE_BYTES) {
    showToast("Files are limited to 10 MB per file.", true);
    return;
  }
  if (!state.chatSession && !state.hostSession) {
    showToast("Join the chat with a nickname before sharing files.", true);
    return;
  }
  try {
    const h = headers({
      "Content-Type": file.type || "application/octet-stream",
      "X-File-Name": encodeURIComponent(file.name),
      "X-Channel": encodeURIComponent(state.activeChannel)
    });
    const res = await fetch("./api/files", { method: "POST", headers: h, body: file });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || "Upload failed (" + res.status + ")");
    showToast("📎 Shared " + data.file.filename + " (" + formatBytes(data.file.size) + ") — kept only for this live session unless the host saves a snapshot");
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderMessages() {
  const feed = $("message-feed");
  feed.innerHTML = "";
  for (const msg of state.messages) {
    const card = document.createElement("article");
    card.className = "msg-card" + (msg.is_host_root_admin ? " host-msg" : "");

    const header = document.createElement("div");
    header.className = "msg-header";

    const authorWrap = document.createElement("div");
    authorWrap.className = "msg-author-wrap";
    const author = document.createElement("span");
    author.className = "msg-author";
    author.textContent = msg.sender;
    authorWrap.appendChild(author);

    if (msg.is_host_root_admin) {
      const badge = document.createElement("span");
      badge.className = "host-badge";
      badge.textContent = "👑 Host Root Admin";
      authorWrap.appendChild(badge);
    }

    const time = document.createElement("span");
    time.className = "msg-time";
    time.textContent = new Date(msg.timestamp_ms).toLocaleTimeString();

    header.append(authorWrap, time);
    card.appendChild(header);

    const body = document.createElement("div");
    body.className = "msg-body";
    // Server already sanitized & escaped all HTML and auto-linked safe schemes only
    body.innerHTML = msg.html || "";
    card.appendChild(body);

    if (msg.file && !msg.deleted) {
      card.appendChild(renderFileCard(msg.file));
    }

    if (Array.isArray(msg.links) && msg.links.length > 0 && !msg.deleted) {
      const cards = document.createElement("div");
      cards.className = "link-cards";
      for (const link of msg.links) {
        const a = document.createElement("a");
        a.className = "link-card";
        a.href = link.href;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        const scheme = document.createElement("span");
        scheme.className = "link-scheme";
        scheme.textContent = link.scheme;
        const host = document.createElement("span");
        host.textContent = link.host + (link.pathname && link.pathname !== "/" ? link.pathname : "");
        a.append(scheme, host);
        cards.appendChild(a);
      }
      card.appendChild(cards);
    }

    if (!msg.deleted) {
      const footer = document.createElement("div");
      footer.className = "msg-footer";

      const reactions = msg.reactions || {};
      for (const [emoji, nicks] of Object.entries(reactions)) {
        const pill = document.createElement("button");
        pill.className = "reaction-pill";
        pill.textContent = emoji + " " + nicks.length;
        pill.title = nicks.join(", ");
        pill.addEventListener("click", () => toggleReaction(msg.id, emoji));
        footer.appendChild(pill);
      }

      for (const quick of ["🔥", "👍", "🚀", "❤️"]) {
        const qBtn = document.createElement("button");
        qBtn.className = "reaction-pill";
        qBtn.textContent = "+" + quick;
        qBtn.addEventListener("click", () => toggleReaction(msg.id, quick));
        footer.appendChild(qBtn);
      }

      if (state.hostSession) {
        const modWrap = document.createElement("div");
        modWrap.className = "msg-mod-actions";
        const delBtn = document.createElement("button");
        delBtn.className = "btn btn-ghost btn-sm";
        delBtn.textContent = "🗑️ Delete";
        delBtn.addEventListener("click", () =>
          runModeration("message_delete", { channel: msg.channel, message_id: msg.id })
        );
        modWrap.appendChild(delBtn);
        footer.appendChild(modWrap);
      }

      card.appendChild(footer);
    }

    feed.appendChild(card);
  }
  feed.scrollTop = feed.scrollHeight;
}

async function selectChannel(name) {
  state.activeChannel = name;
  const data = await api("./api/channels/" + encodeURIComponent(name) + "/messages");
  state.messages = data.channel.messages || [];
  state.users = data.users || [];
  $("active-channel-name").textContent = data.channel.name;
  $("active-channel-topic").textContent =
    (data.channel.topic_locked ? "🔒 " : "") + (data.channel.topic || "");
  $("message-input").placeholder =
    "Message " + data.channel.name + " — supports hyperlinks and :emoji: shortcodes…";
  renderChannels();
  renderUsers();
  renderMessages();
}

async function refreshChannels() {
  const data = await api("./api/channels");
  state.channels = data.channels || [];
  state.users = data.users || [];
  renderChannels();
  renderUsers();
}

async function toggleReaction(messageId, emoji) {
  try {
    await api("./api/reactions", {
      method: "POST",
      body: JSON.stringify({
        channel: state.activeChannel,
        message_id: messageId,
        nick: state.nick,
        emoji
      })
    });
  } catch (err) {
    showToast(err.message, true);
  }
}

async function runModeration(action, params = {}) {
  try {
    const res = await api("./api/host/moderate", {
      method: "POST",
      body: JSON.stringify({ action, ...params })
    });
    showToast("✅ " + res.result.summary);
    await refreshChannels();
    if (!state.channels.some((c) => c.name === state.activeChannel)) state.activeChannel = "#general";
    await selectChannel(state.activeChannel);
    refreshModerationLists();
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderEmojiPicker(filter = "") {
  const tabs = $("emoji-tabs");
  const grid = $("emoji-grid");
  tabs.innerHTML = "";
  grid.innerHTML = "";

  for (const cat of state.emojiCategories) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "emoji-tab" + (cat.id === state.activeEmojiCat ? " active" : "");
    b.textContent = cat.icon;
    b.title = cat.name;
    b.addEventListener("click", () => {
      state.activeEmojiCat = cat.id;
      renderEmojiPicker($("emoji-search").value);
    });
    tabs.appendChild(b);
  }

  const q = filter.trim().toLowerCase();
  const list = q
    ? state.emojiCategories.flatMap((c) => c.emojis).filter(([, code, kw]) => code.includes(q) || kw.includes(q))
    : (state.emojiCategories.find((c) => c.id === state.activeEmojiCat)?.emojis || []);

  for (const [char, code] of list) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "emoji-btn";
    b.textContent = char;
    b.title = ":" + code + ":";
    b.addEventListener("click", () => {
      const input = $("message-input");
      input.value += char;
      input.focus();
    });
    grid.appendChild(b);
  }
}

function setupEventListeners() {
  $("copy-addr-btn").addEventListener("click", async () => {
    if (!state.identity) return;
    try {
      await navigator.clipboard.writeText(state.identity.certificate.address);
      showToast("Copied " + state.identity.certificate.address);
    } catch {
      showToast(state.identity.certificate.address);
    }
  });

  $("theme-toggle-btn").addEventListener("click", () => {
    const html = document.documentElement;
    const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
    html.setAttribute("data-theme", next);
    $("theme-toggle-btn").textContent = next === "dark" ? "🌙" : "☀️";
  });

  $("join-btn").addEventListener("click", async () => {
    const nick = $("nick-input").value.trim();
    if (!nick) return;
    try {
      const res = await api("./api/join", { method: "POST", body: JSON.stringify({ nick }) });
      state.chatSession = res.session_token;
      sessionStorage.setItem("dnis-irc-chat-session", res.session_token);
      sessionStorage.setItem("dnis-irc-chat-nick", res.nick || nick);
      state.nick = res.nick || nick;
      $("session-nick").textContent = "Session-bound nickname: " + state.nick;
      showToast("Joined as " + state.nick);
      await refreshChannels();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("composer-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("message-input");
    const body = input.value.trim();
    if (!body) return;
    try {
      await api("./api/messages", {
        method: "POST",
        body: JSON.stringify({ channel: state.activeChannel, sender: state.nick, body })
      });
      input.value = "";
      $("shortcode-popup").classList.add("hidden");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("message-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      $("composer-form").requestSubmit();
    }
  });

  // Live :shortcode: autocomplete
  $("message-input").addEventListener("input", async (e) => {
    const val = e.target.value;
    const m = val.match(/:([a-z0-9_+-]{2,20})$/i);
    const popup = $("shortcode-popup");
    if (!m) {
      popup.classList.add("hidden");
      return;
    }
    const data = await api("./api/emojis?q=" + encodeURIComponent(m[1]));
    if (!data.results || data.results.length === 0) {
      popup.classList.add("hidden");
      return;
    }
    popup.innerHTML = "";
    for (const item of data.results.slice(0, 8)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "shortcode-item";
      btn.textContent = item.char + " :" + item.shortcode + ":";
      btn.addEventListener("click", () => {
        e.target.value = val.slice(0, m.index) + item.char + " ";
        popup.classList.add("hidden");
        e.target.focus();
      });
      popup.appendChild(btn);
    }
    popup.classList.remove("hidden");
  });

  $("emoji-toggle-btn").addEventListener("click", () => {
    $("emoji-picker").classList.toggle("hidden");
  });
  $("emoji-search").addEventListener("input", (e) => renderEmojiPicker(e.target.value));

  // Search messages
  $("search-input").addEventListener("input", async (e) => {
    const q = e.target.value.trim();
    const box = $("search-results");
    if (!q) {
      box.classList.add("hidden");
      return;
    }
    const data = await api("./api/search?q=" + encodeURIComponent(q));
    box.innerHTML = "";
    if (!data.messages.length) {
      const empty = document.createElement("div");
      empty.className = "search-hit";
      empty.textContent = "No matching messages";
      box.appendChild(empty);
    } else {
      for (const msg of data.messages.slice(0, 12)) {
        const hit = document.createElement("div");
        hit.className = "search-hit";
        hit.textContent = msg.channel + " · " + msg.sender + ": " + msg.body_display;
        hit.addEventListener("click", () => {
          box.classList.add("hidden");
          selectChannel(msg.channel);
        });
        box.appendChild(hit);
      }
    }
    box.classList.remove("hidden");
  });

  $("leave-btn").addEventListener("click", async () => {
    try {
      const res = await api("./api/part", { method: "POST", body: "{}" });
      state.chatSession = null;
      sessionStorage.removeItem("dnis-irc-chat-session");
      sessionStorage.removeItem("dnis-irc-chat-nick");
      state.nick = "guest";
      $("session-nick").textContent = "";
      showToast("👋 Left chat" + (res.parted ? " as " + res.parted : ""));
      await refreshChannels();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Host Root Auth Modal (root-certificate challenge-response)
  $("file-share-btn").addEventListener("click", () => $("file-share-input").click());
  $("file-share-input").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = "";
    await uploadSharedFile(f);
  });

  $("host-auth-btn").addEventListener("click", () => {
    $("host-modal").classList.remove("hidden");
    $("host-signature-input").focus();
  });
  $("host-modal-cancel").addEventListener("click", () => $("host-modal").classList.add("hidden"));
  $("host-auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const ch = await api("./api/host/challenge");
      $("host-challenge-preview").textContent = "Challenge nonce: " + ch.challenge;
      const sig = $("host-signature-input").value.trim();
      let payload;
      let extraHeaders = {};
      if (sig) {
        payload = { challenge: ch.challenge, signature_hex: sig };
      } else {
        // Local-only helper: fetch the per-boot local auto-sign token (served only to
        // same-origin loopback UI requests) and present it with the signing request.
        const tok = await api("./api/host/local-auto-sign-token");
        extraHeaders = { "X-Local-Auto-Sign-Token": tok.local_auto_sign_token };
        payload = { challenge: ch.challenge, use_local_root_key: true };
      }
      const res = await api("./api/host/auth", { method: "POST", body: JSON.stringify(payload), headers: extraHeaders });
      state.hostSession = res.host_session;
      state.nick = res.host_nick;
      $("nick-input").value = res.host_nick;
      $("host-modal").classList.add("hidden");
      $("host-signature-input").value = "";
      updateHostUi();
      await refreshChannels();
      renderMessages();
      refreshModerationLists();
      showToast("👑 Authenticated as Sole Host Root Admin (" + res.host_nick + ")");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("new-channel-btn").addEventListener("click", () => {
    const name = window.prompt("New channel name (e.g. #crypto):");
    if (name) runModeration("channel_create", { channel: name });
  });
  $("edit-topic-btn").addEventListener("click", () => {
    const topic = window.prompt("New topic for " + state.activeChannel + ":");
    if (topic !== null) runModeration("set_topic", { channel: state.activeChannel, topic });
  });
  $("lock-topic-btn").addEventListener("click", () => {
    runModeration("topic_lock", { channel: state.activeChannel });
  });
  $("unlock-topic-btn").addEventListener("click", () => {
    runModeration("topic_unlock", { channel: state.activeChannel });
  });
  $("delete-channel-btn").addEventListener("click", async () => {
    if (state.activeChannel === "#general") {
      showToast("The default #general channel cannot be deleted", true);
      return;
    }
    if (!window.confirm("Delete channel " + state.activeChannel + " and its messages?")) return;
    await runModeration("channel_delete", { channel: state.activeChannel });
    if (!state.channels.some((c) => c.name === state.activeChannel)) await selectChannel("#general");
  });

  // Keyboard shortcuts
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      $("search-input").focus();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "e") {
      e.preventDefault();
      $("emoji-picker").classList.toggle("hidden");
    } else if (e.key === "Escape") {
      $("emoji-picker").classList.add("hidden");
      $("shortcode-popup").classList.add("hidden");
      $("search-results").classList.add("hidden");
      $("host-modal").classList.add("hidden");
      $("recovery-modal").classList.add("hidden");
    }
  });
}


async function refreshModerationLists() {
  if (!state.hostSession) return;
  try {
    const data = await api("./api/moderation-lists");
    state.banned = data.banned_nicks || [];
    state.muted = data.muted_nicks || [];
  } catch {
    return;
  }
  const fill = (ul, list, action, label) => {
    ul.innerHTML = "";
    if (!list.length) {
      const li = document.createElement("li");
      li.className = "member-item";
      li.textContent = "none";
      ul.appendChild(li);
    }
    for (const nick of list) {
      const li = document.createElement("li");
      li.className = "member-item";
      const span = document.createElement("span");
      span.textContent = nick;
      const b = document.createElement("button");
      b.className = "btn btn-ghost btn-sm";
      b.textContent = label;
      b.addEventListener("click", async () => {
        await runModeration(action, { target: nick });
        refreshModerationLists();
      });
      li.append(span, b);
      ul.appendChild(li);
    }
  };
  fill($("banned-list"), state.banned, "unban", "✅ Unban");
  fill($("muted-list"), state.muted, "unmute", "🔊 Unmute");
}

// ---- Host Admin: Chat History & Recovery (sole root-certificate host only) ----
function renderRecoveryStatus(st) {
  const on = Boolean(st.auto_recovery);
  $("auto-recovery-toggle").checked = on;
  $("auto-recovery-state").textContent = on ? "ON" : "OFF";
  const mode = $("recovery-mode");
  mode.textContent = on
    ? "Mode: 🟢 Auto-Recovery ON — signed container snapshots are written on every change"
    : "Mode: 🟡 Volatile — chat history is in memory only";
  mode.classList.toggle("on", on);
  const lines = [
    "Channels: " + st.channel_count + "   Messages: " + st.message_count,
    "Disk snapshot: " + (st.snapshot_exists
      ? "present (" + (st.snapshot_trigger || "?") + ", " + new Date(st.snapshot_saved_at_ms || 0).toLocaleString() + ")"
      : "none"),
    "Restored on startup: " + (st.restored_from_snapshot ? "yes (" + st.restored_message_count + " messages)" : "no")
  ];
  if (st.snapshot_path) lines.push("Snapshot path: " + st.snapshot_path);
  const avail = Boolean(st.savedSnapshotAvailable ?? st.saved_snapshot_available);
  const restoreBtn = $("restore-snapshot-btn");
  restoreBtn.classList.toggle("hidden", !(st.snapshot_exists && st.saved_snapshot_valid && !st.restored_from_snapshot));
  const notice = $("saved-snapshot-notice");
  if (avail) {
    notice.textContent = "♻ A saved root-signed snapshot is available (" + st.saved_snapshot_message_count + " messages, saved " +
      new Date(st.snapshot_saved_at_ms || 0).toLocaleString() + "). Auto-Recovery is OFF, so it was not auto-loaded. Use Restore Saved Snapshot to load it.";
    notice.classList.remove("hidden");
  } else if (st.saved_snapshot_invalid_reason) {
    notice.textContent = "⚠ Saved snapshot on disk failed verification and will not be loaded: " + st.saved_snapshot_invalid_reason;
    notice.classList.remove("hidden");
  } else {
    notice.classList.add("hidden");
  }
  if (st.startup_recovery_error) lines.push("⚠ Startup recovery: " + st.startup_recovery_error);
  if (st.last_snapshot_error) lines.push("⚠ Last snapshot: " + st.last_snapshot_error);
  $("recovery-details").textContent = lines.join("\n");
}

async function refreshRecoveryStatus() {
  const res = await api("./api/admin/recovery");
  renderRecoveryStatus(res.status);
}

async function exportChat(format) {
  const res = await fetch("./api/admin/export-chat?format=" + encodeURIComponent(format), { headers: headers() });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.message || data.code || "Export failed");
  }
  const blob = await res.blob();
  const cd = res.headers.get("content-disposition") || "";
  const m = cd.match(/filename="([^"]+)"/);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = m ? m[1] : "dnis-irc-chat-export." + format;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

function setupRecoveryUi() {
  $("recovery-open-btn").addEventListener("click", async () => {
    $("recovery-modal").classList.remove("hidden");
    try { await refreshRecoveryStatus(); } catch (err) { showToast(err.message, true); }
  });
  $("recovery-close-btn").addEventListener("click", () => $("recovery-modal").classList.add("hidden"));
  $("auto-recovery-toggle").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    try {
      const res = await api("./api/admin/auto-recovery", { method: "POST", body: JSON.stringify({ enabled }) });
      renderRecoveryStatus(res.status);
      await refreshChannels();
      await selectChannel(state.activeChannel);
      showToast(enabled
        ? (res.status.restored_from_snapshot ? "🟢 Auto-Recovery ON — saved snapshot restored (not overwritten)" : "🟢 Auto-Recovery ON — signed container snapshot saved")
        : "🟡 Auto-Recovery OFF — chat is volatile again");
    } catch (err) {
      e.target.checked = !enabled;
      showToast(err.message, true);
    }
  });
  $("save-snapshot-btn").addEventListener("click", async () => {
    try {
      const res = await api("./api/admin/save-snapshot", { method: "POST", body: "{}" });
      renderRecoveryStatus(res.status);
      showToast("💾 Signed chat snapshot saved to the IRC container");
    } catch (err) { showToast(err.message, true); }
  });
  $("restore-snapshot-btn").addEventListener("click", async () => {
    try {
      const res = await api("./api/admin/restore-snapshot", { method: "POST", body: "{}" });
      renderRecoveryStatus(res.status);
      await refreshChannels();
      await selectChannel(state.activeChannel);
      showToast("♻ Saved snapshot restored (" + res.status.restored_message_count + " messages)");
    } catch (err) { showToast(err.message, true); }
  });
  $("clear-snapshot-btn").addEventListener("click", async () => {
    const autoOn = $("auto-recovery-toggle").checked;
    const warn = autoOn
      ? "Clear the saved chat-snapshot.json? Auto-Recovery is ON, so the next chat change (or this clear finishing) will write a NEW snapshot of the current live chat. Turn Auto-Recovery OFF first if you want the disk to stay empty."
      : "Clear the saved chat-snapshot.json from the IRC container? This cannot be undone.";
    if (!window.confirm(warn)) return;
    try {
      const res = await api("./api/admin/clear-snapshot", { method: "POST", body: "{}" });
      renderRecoveryStatus(res.status);
      showToast(res.cleared ? "🧹 Disk snapshot cleared" : "No disk snapshot to clear");
    } catch (err) { showToast(err.message, true); }
  });
  document.querySelectorAll(".export-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await exportChat(btn.dataset.format);
        showToast("⬇ Chat exported as " + btn.dataset.format.toUpperCase());
      } catch (err) { showToast(err.message, true); }
    });
  });
}

function setConnectionPill(text, ok) {
  const pill = $("connection-pill");
  pill.textContent = text;
  pill.classList.toggle("offline", !ok);
}

async function catchUpAfterReconnect() {
  try {
    const identity = await api("./api/identity");
    state.identity = identity;
    if (identity.host_authenticated === false && state.hostSession) {
      // Server restarted: host sessions are gone.
      state.hostSession = null;
      updateHostUi();
    }
    await refreshChannels();
    if (!state.channels.some((c) => c.name === state.activeChannel)) state.activeChannel = "#general";
    await selectChannel(state.activeChannel);
    refreshModerationLists();
  } catch (err) {
    showToast("Reconnect catch-up failed: " + err.message, true);
  }
}

let pollTimer = null;
let sseErrorCount = 0;

function stopPollingFallback() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

async function pollOnce() {
  try {
    await refreshChannels();
    const data = await api("./api/channels/" + encodeURIComponent(state.activeChannel) + "/messages");
    if (Array.isArray(data.messages)) {
      const prevLast = state.messages.length ? state.messages[state.messages.length - 1].id : null;
      const nextLast = data.messages.length ? data.messages[data.messages.length - 1].id : null;
      if (data.messages.length !== state.messages.length || prevLast !== nextLast) {
        state.messages = data.messages;
        renderMessages();
      }
    }
  } catch {
    // Keep polling quietly; connection pill already reflects fallback state.
  }
}

function startPollingFallback() {
  if (pollTimer) return;
  setConnectionPill("🟡 Live (Polling)", true);
  pollTimer = setInterval(pollOnce, 3000);
}

function connectSse() {
  const es = new EventSource("./api/events");
  es.onopen = () => {
    sseErrorCount = 0;
    stopPollingFallback();
    setConnectionPill("🟢 Live SSE", true);
  };
  es.addEventListener("connected", () => {
    sseErrorCount = 0;
    stopPollingFallback();
    setConnectionPill("🟢 Live SSE", true);
    catchUpAfterReconnect();
  });
  es.onerror = () => {
    sseErrorCount += 1;
    if (es.readyState === EventSource.CLOSED || sseErrorCount >= 2) {
      startPollingFallback();
    } else {
      setConnectionPill("🟠 Reconnecting…", false);
    }
  };
  es.addEventListener("message", (e) => {
    const { message } = JSON.parse(e.data);
    if (message.channel === state.activeChannel) {
      state.messages.push(message);
      renderMessages();
    }
    refreshChannels();
  });
  es.addEventListener("file_share", (e) => {
    let data = {};
    try { data = JSON.parse(e.data); } catch {}
    if (data.file && data.message && data.message.sender !== state.nick) {
      showToast("📎 " + data.message.sender + " shared " + data.file.filename + " in " + data.file.channel);
    }
  });
  es.addEventListener("reaction", (e) => {
    const { message } = JSON.parse(e.data);
    const idx = state.messages.findIndex((m) => m.id === message.id);
    if (idx !== -1) {
      state.messages[idx] = message;
      renderMessages();
    }
  });
  es.addEventListener("presence", (e) => {
    const { users } = JSON.parse(e.data);
    state.users = users;
    renderUsers();
  });
  es.addEventListener("moderation", () => {
    refreshChannels();
    if (!state.channels.some((c) => c.name === state.activeChannel)) state.activeChannel = "#general";
    selectChannel(state.activeChannel);
    refreshModerationLists();
  });
  es.addEventListener("recovery", (e) => {
    let data = {};
    try { data = JSON.parse(e.data); } catch {}
    if (state.hostSession && data.status) renderRecoveryStatus(data.status);
    refreshChannels();
    selectChannel(state.activeChannel);
  });
}

async function init() {
  setupEventListeners();
  setupRecoveryUi();
  const [identity, emojiData] = await Promise.all([api("./api/identity"), api("./api/emojis")]);
  state.identity = identity;
  state.emojiCategories = emojiData.categories || [];
  $("dnis-address").textContent = identity.certificate.address;
  $("cert-fp").textContent = "SHA3-256: " + identity.certificate.cert_fingerprint_sha3_256;
  if (state.chatSession) {
    $("nick-input").value = state.nick;
    $("session-nick").textContent = "Session-bound nickname: " + state.nick;
  }
  renderEmojiPicker();
  await refreshChannels();
  await selectChannel("#general");
  connectSse();
}

init().catch((err) => showToast("Init error: " + err.message, true));
