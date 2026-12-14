"use strict";

const $ = (id) => document.getElementById(id);
const WRONG_HASH = "22".repeat(32);

function globalStatus(message, kind = "info") {
  const element = $("global-status");
  element.textContent = message;
  element.className = `status ${kind}`;
}

function result(elementId, message, kind = "neutral") {
  const element = $(elementId);
  element.textContent = message;
  element.className = `result ${kind}`;
}

async function request(path, body) {
  const options = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-DLP-Demo": "1" },
    body: JSON.stringify(body),
  };
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

function activateTab(name) {
  document.querySelectorAll(".tab").forEach((button) => {
    button.classList.toggle("active", button.dataset.tab === name);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${name}`);
  });
}

function setIntent(intent) {
  $("intent-file-name").value = intent.file_name;
  $("intent-hash").value = intent.file_hash;
  $("intent-mime").value = intent.mime_type;
  $("intent-size").value = intent.size_bytes;
  $("intent-tags").value = intent.tags.join(", ");
  $("intent-channel").value = intent.channel;
}

function intentFromForm() {
  const size = Number($("intent-size").value);
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new Error("Size must be a non-negative safe integer for this browser demo.");
  }
  return {
    file_hash: $("intent-hash").value.trim(),
    file_name: $("intent-file-name").value,
    mime_type: $("intent-mime").value,
    size_bytes: size,
    tags: $("intent-tags").value.split(",").map((tag) => tag.trim()).filter(Boolean),
    channel: $("intent-channel").value,
  };
}

function loadScenario(name) {
  const base = intentFromForm();
  const scenarios = {
    "nda-telegram": { ...base, tags: ["NDA"], channel: "Telegram", mime_type: "application/pdf" },
    "nda-internal": { ...base, tags: ["NDA"], channel: "Internal", mime_type: "application/pdf" },
    "text-max": { ...base, tags: [], channel: "Max", mime_type: "text/plain" },
    unknown: { ...base, tags: [], channel: "Email", mime_type: "application/octet-stream" },
  };
  setIntent(scenarios[name]);
  result("policy-result", "Scenario loaded. Evaluate it with Rust.", "neutral");
}

async function checkPolicy() {
  try {
    const policy = JSON.parse($("policy-json").value);
    const data = await request("/api/check", { policy, intent: intentFromForm() });
    if (!data.ok) {
      result("policy-result", data.output, "error");
      return;
    }
    const explanations = {
      allow: "ALLOW — a matching rule explicitly allows this intent.",
      block: "BLOCK — transfer denied by a rule or the policy default.",
      ttl_link: "TTL LINK — allowed only with a time-bounded link token.",
    };
    result("policy-result", `${data.output}\n\n${explanations[data.decision] || "Decision returned by Rust."}`, data.decision === "block" ? "error" : data.decision === "ttl_link" ? "warning" : "success");
  } catch (error) {
    result("policy-result", error.message, "error");
  }
}

function metadataRow(term, value) {
  const dt = document.createElement("dt");
  const dd = document.createElement("dd");
  dt.textContent = term;
  dd.textContent = value;
  return [dt, dd];
}

function unixTime(seconds) {
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? String(seconds) : `${seconds} (${date.toLocaleString()})`;
}

function showTokenMetadata(decoded) {
  const metadata = $("token-meta");
  metadata.replaceChildren();
  const rows = [
    ["Version", decoded.version],
    ["Issued", unixTime(decoded.issued_at)],
    ["Expires", unixTime(decoded.expires_at)],
    ["File hash", decoded.file_hash],
    ["MAC length", `${decoded.mac_bytes} bytes`],
    ["Encoded length", `${decoded.encoded_characters} characters`],
  ];
  rows.forEach(([term, value]) => metadata.append(...metadataRow(term, String(value))));
}

async function issueToken() {
  const ttl = Number($("token-ttl").value);
  if (!Number.isSafeInteger(ttl) || ttl < 0) {
    result("token-result", "TTL must be a non-negative safe integer for this browser demo.", "error");
    return;
  }
  try {
    const data = await request("/api/token/issue", {
      hash_hex: $("token-hash").value.trim(),
      ttl_seconds: ttl,
    });
    if (!data.ok) {
      result("token-result", data.output, "error");
      return;
    }
    $("token-text").value = data.token;
    showTokenMetadata(data.decoded);
    result("token-result", "Token issued by Rust. Validate it, change the hash, or issue TTL 0 to explore failure paths.", "success");
  } catch (error) {
    result("token-result", error.message, "error");
  }
}

async function validateToken(useWrongHash = false) {
  try {
    const data = await request("/api/token/validate", {
      token: $("token-text").value.trim(),
      hash_hex: useWrongHash ? WRONG_HASH : $("token-hash").value.trim(),
    });
    const kinds = { ok: "success", expired: "warning", invalid: "error" };
    const notes = {
      ok: "Valid: version, expiration, file binding, and MAC all passed.",
      expired: "Expired: now is equal to or later than expires_at.",
      invalid: "Invalid: decoding, version, file binding, or MAC validation failed.",
    };
    result("token-result", `${data.output}\n\n${notes[data.state] || "Validation returned by Rust."}`, kinds[data.state] || "error");
  } catch (error) {
    result("token-result", error.message, "error");
  }
}

function hashCell(value) {
  const cell = document.createElement("td");
  cell.className = "hash";
  cell.textContent = value || "—";
  cell.title = value || "";
  return cell;
}

function textCell(value) {
  const cell = document.createElement("td");
  cell.textContent = value === null || value === undefined || value === "" ? "—" : String(value);
  return cell;
}

async function refreshAudit() {
  try {
    const data = await request("/api/audit");
    const rows = $("audit-rows");
    rows.replaceChildren();
    $("audit-count").textContent = `${data.records.length} record${data.records.length === 1 ? "" : "s"}`;
    $("audit-raw").textContent = JSON.stringify(data.records, null, 2);
    if (data.records.length === 0) {
      const row = document.createElement("tr");
      const cell = textCell("No audit records. Append an event first.");
      cell.colSpan = 7;
      row.append(cell);
      rows.append(row);
      return;
    }
    data.records.forEach((item) => {
      const row = document.createElement("tr");
      row.append(textCell(item.line));
      if (item.record) {
        const record = item.record;
        row.append(textCell(record.timestamp));
        row.append(textCell(record.decision));
        row.append(textCell(record.channel));
        row.append(textCell(record.reason));
        row.append(hashCell(record.prev_hash));
        row.append(hashCell(record.record_hash));
      } else {
        const cell = textCell(`Malformed JSON: ${item.parse_error}; ${item.raw}`);
        cell.colSpan = 6;
        row.append(cell);
      }
      rows.append(row);
    });
  } catch (error) {
    result("audit-result", error.message, "error");
  }
}

async function appendAudit(event) {
  event.preventDefault();
  const timestampText = $("audit-timestamp").value;
  const timestamp = timestampText === "" ? null : Number(timestampText);
  if (timestamp !== null && (!Number.isSafeInteger(timestamp) || timestamp < 0)) {
    result("audit-result", "Timestamp must be a non-negative safe integer for this browser demo.", "error");
    return;
  }
  try {
    const data = await request("/api/audit/append", {
      timestamp,
      intent_hash: $("audit-hash").value.trim(),
      decision: $("audit-decision").value,
      reason: $("audit-reason").value,
      channel: $("audit-channel").value,
    });
    result("audit-result", data.output, data.ok ? "success" : "error");
    await refreshAudit();
  } catch (error) {
    result("audit-result", error.message, "error");
  }
}

async function verifyAudit() {
  try {
    const data = await request("/api/audit/verify", {});
    result("audit-result", data.output, data.ok ? "success" : "error");
  } catch (error) {
    result("audit-result", error.message, "error");
  }
}

async function tamperAudit() {
  if (!window.confirm("Change the first demo record_hash without fixing the chain?")) return;
  try {
    const data = await request("/api/audit/tamper", { confirm: true });
    result("audit-result", data.output, data.ok ? "warning" : "error");
    await refreshAudit();
  } catch (error) {
    result("audit-result", error.message, "error");
  }
}

async function resetAudit() {
  if (!window.confirm("Delete only the demo audit log? This cannot be undone.")) return;
  try {
    const data = await request("/api/audit/reset", { confirm: true });
    result("audit-result", data.output, data.ok ? "warning" : "error");
    await refreshAudit();
  } catch (error) {
    result("audit-result", error.message, "error");
  }
}

async function initialize() {
  document.querySelectorAll(".tab").forEach((button) => button.addEventListener("click", () => activateTab(button.dataset.tab)));
  document.querySelectorAll("[data-go]").forEach((button) => button.addEventListener("click", () => activateTab(button.dataset.go)));
  document.querySelectorAll("[data-scenario]").forEach((button) => button.addEventListener("click", () => loadScenario(button.dataset.scenario)));
  $("check-policy").addEventListener("click", checkPolicy);
  $("intent-form").addEventListener("submit", (event) => { event.preventDefault(); checkPolicy(); });
  $("issue-token").addEventListener("click", issueToken);
  $("validate-token").addEventListener("click", () => validateToken(false));
  $("validate-wrong-hash").addEventListener("click", () => validateToken(true));
  $("use-intent-hash").addEventListener("click", () => { $("token-hash").value = $("intent-hash").value; });
  $("audit-form").addEventListener("submit", appendAudit);
  $("verify-audit").addEventListener("click", verifyAudit);
  $("refresh-audit").addEventListener("click", refreshAudit);
  $("tamper-audit").addEventListener("click", tamperAudit);
  $("reset-audit").addEventListener("click", resetAudit);

  try {
    const data = await request("/api/demo");
    $("policy-json").value = JSON.stringify(data.policy, null, 2);
    setIntent(data.intent);
    $("token-hash").value = data.intent.file_hash;
    $("audit-hash").value = data.intent.file_hash;
    globalStatus("Connected to the local Rust-backed demo. No external services are used.", "success");
    await refreshAudit();
  } catch (error) {
    globalStatus(`Demo initialization failed: ${error.message}`, "error");
  }
}

initialize();
