"use strict";

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = { error: text || `HTTP ${response.status}` };
  }
  if (!response.ok) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

function post(path, body = {}) {
  return api(path, { method: "POST", body: JSON.stringify(body) });
}

function showOutput(id, value) {
  const element = document.getElementById(id);
  element.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

function boolCell(value) {
  const span = document.createElement("span");
  span.textContent = String(value);
  span.className = value ? "true" : "false";
  return span;
}

function textCell(value) {
  const td = document.createElement("td");
  td.textContent = String(value);
  return td;
}

function renderState(state) {
  document.getElementById("priority").textContent = (state.priority || []).join(" → ");
  document.getElementById("selected").textContent = state.selected || "none";
  document.getElementById("clock").textContent = `${state.clock_ms ?? 0} ms`;
  document.getElementById("primary").textContent = String(state.primary_attempts ?? 0);
  document.getElementById("secondary").textContent = String(state.secondary_attempts ?? 0);

  const body = document.getElementById("health-body");
  body.replaceChildren();
  for (const health of state.health || []) {
    const row = document.createElement("tr");
    row.appendChild(textCell(health.transport));
    const managerTd = document.createElement("td");
    managerTd.appendChild(boolCell(health.manager_healthy));
    row.appendChild(managerTd);
    const backendTd = document.createElement("td");
    backendTd.appendChild(boolCell(health.backend_healthy));
    row.appendChild(backendTd);
    row.appendChild(textCell(`${health.cooldown_remaining_ms} ms`));
    row.appendChild(textCell(health.consecutive_failures));
    row.appendChild(textCell(health.high_rtt_strikes));
    body.appendChild(row);
  }

  const events = state.events || [];
  showOutput(
    "events",
    events.length
      ? events.map((event, index) => `${String(index + 1).padStart(2, " ")}. ${event}`).join("\n")
      : "No manager events yet. Click Step Connect.",
  );
}

async function refresh() {
  try {
    renderState(await api("/api/state"));
  } catch (error) {
    showOutput("events", `State error: ${error.message}`);
  }
}

async function runAction(action, outputId = null) {
  try {
    const result = await action();
    if (outputId) showOutput(outputId, result);
    await refresh();
  } catch (error) {
    showOutput("events", `Action error: ${error.message}`);
  }
}

document.getElementById("step-btn").addEventListener("click", () =>
  runAction(() => post("/api/step")),
);

document.getElementById("advance-btn").addEventListener("click", () =>
  runAction(() => post("/api/advance", { ms: 2100 })),
);

document.getElementById("reset-btn").addEventListener("click", () =>
  runAction(() => post("/api/reset")),
);

document.getElementById("refresh-btn").addEventListener("click", () => runAction(() => api("/api/state")));

document.getElementById("vpn-btn").addEventListener("click", () => {
  const name = document.getElementById("vpn-name").value.trim() || "lo";
  runAction(() => api(`/api/vpn?name=${encodeURIComponent(name)}`), "vpn-output");
});

document.getElementById("config-btn").addEventListener("click", () =>
  runAction(() => api("/api/config"), "config-output"),
);

// No automatic polling: state changes only when the operator clicks a button.
refresh();
