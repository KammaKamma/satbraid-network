"use strict";

const byId = (id) => document.getElementById(id);
const getInvoke = () => window.__TAURI__?.core?.invoke ?? null;

function showMessage(container, message) {
  const paragraph = document.createElement("p");
  paragraph.className = "empty-msg";
  paragraph.textContent = String(message);
  container.replaceChildren(paragraph);
}

function appendTextCell(row, value, code = false) {
  const cell = document.createElement("td");
  const target = code ? document.createElement("code") : cell;
  target.textContent = String(value ?? "");
  if (code) cell.append(target);
  row.append(cell);
}

// Requested TTL with the daemon's visibility data: remaining countdown plus the
// long-lived nudge. Unknown fields (older daemons) degrade to the plain duration.
function formatTtl(item) {
  if (item.ttl_secs === null || item.ttl_secs === undefined) return "Until Revoked";
  let text = `${item.ttl_secs}s`;
  if (typeof item.remaining_secs === "number" && item.remaining_secs < item.ttl_secs) {
    text += ` (${item.remaining_secs}s left)`;
  }
  if (item.long_lived) text += " — long-lived";
  return text;
}

function makeTable(headers) {
  const table = document.createElement("table");
  const head = table.createTHead();
  const row = head.insertRow();
  for (const label of headers) {
    const th = document.createElement("th");
    th.textContent = label;
    row.append(th);
  }
  const body = table.createTBody();
  return { table, body };
}

function log(message) {
  const logElement = byId("log");
  const time = new Date().toLocaleTimeString();
  logElement.textContent = `[${time}] ${String(message)}\n${logElement.textContent}`;
}

async function sendDaemonRequest(line) {
  log(`> ${line}`);
  const invoke = getInvoke();
  if (!invoke) {
    log("ERROR: Tauri IPC unavailable (browser preview mode)");
    return "ERROR_NO_IPC";
  }
  // Injected by src-tauri/src/main.rs's `initialization_script` before this file ever runs.
  // daemon_request refuses to act on any line unless this exact per-launch token is presented.
  const token = window.__SATBRAID_SESSION_TOKEN__;
  if (!token) {
    log("ERROR: session token unavailable (not launched via the Tauri window?)");
    return "ERROR_NO_SESSION_TOKEN";
  }
  try {
    const reply = await invoke("daemon_request", { token, line });
    log(`< ${reply}`);
    return reply;
  } catch (error) {
    log(`< ERROR: ${error}`);
    return `ERROR ${error}`;
  }
}

async function fetchPendingRequests() {
  const container = byId("pending-container");
  const reply = await sendDaemonRequest("LIST_PENDING");
  if (!reply.startsWith("PENDINGS ")) {
    showMessage(container, `Failed to load pending requests: ${reply}`);
    return;
  }
  try {
    const items = JSON.parse(reply.substring("PENDINGS ".length));
    if (!Array.isArray(items) || items.length === 0) {
      showMessage(container, "No pending capability requests.");
      return;
    }
    const { table, body } = makeTable([
      "Req ID", "Name it gives itself (not checked)", "Resource Kind", "Where", "Requested TTL", "Approval Mode", "Actions",
    ]);
    for (const item of items) {
      const row = body.insertRow();
      appendTextCell(row, item.id);
      appendTextCell(row, item.agent_id, true);
      appendTextCell(row, item.resource_kind);
      appendTextCell(row, item.scope);
      appendTextCell(row, formatTtl(item));
      appendTextCell(row, item.approval_mode);
      const actions = row.insertCell();
      actions.className = "actions";
      const approve = document.createElement("button");
      approve.textContent = "Approve";
      approve.addEventListener("click", async () => {
        await sendDaemonRequest(`APPROVE ${item.id}`);
        await fetchPendingRequests();
      });
      const deny = document.createElement("button");
      deny.className = "deny";
      deny.textContent = "Deny";
      deny.addEventListener("click", async () => {
        await sendDaemonRequest(`DENY ${item.id}`);
        await fetchPendingRequests();
      });
      actions.append(approve, deny);
    }
    container.replaceChildren(table);
  } catch (error) {
    showMessage(container, `Error parsing pending requests JSON: ${error}`);
  }
}

async function fetchMcpCatalog() {
  const container = byId("mcp-catalog-container");
  const reply = await sendDaemonRequest("LIST_MCP_SERVERS");
  if (!reply.startsWith("MCP_SERVERS ")) {
    showMessage(container, `Failed to load catalog: ${reply}`);
    return;
  }
  try {
    const items = JSON.parse(reply.substring("MCP_SERVERS ".length));
    if (!Array.isArray(items) || items.length === 0) {
      showMessage(container, "No catalog entries.");
      return;
    }
    const { table, body } = makeTable(["Name", "Program", "Description", "Actions"]);
    for (const item of items) {
      const row = body.insertRow();
      appendTextCell(row, item.name, true);
      appendTextCell(row, item.program);
      appendTextCell(row, item.description);
      const actions = row.insertCell();
      actions.className = "actions";
      const start = document.createElement("button");
      start.textContent = "Start";
      start.addEventListener("click", async () => {
        const leaseId = byId("mcp-lease-id").value.trim();
        const cwd = byId("mcp-cwd").value.trim() || ".";
        if (!leaseId) return log("ERROR: Lease ID is required to start an MCP server.");
        await sendDaemonRequest(`START_MCP_SERVER ${leaseId} ${cwd} ${item.name}`);
      });
      actions.append(start);
    }
    container.replaceChildren(table);
  } catch (error) {
    showMessage(container, `Error parsing catalog JSON: ${error}`);
  }
}

byId("refresh").addEventListener("click", fetchPendingRequests);
byId("refresh-mcp").addEventListener("click", fetchMcpCatalog);
byId("submit-grant").addEventListener("click", async () => {
  const agentId = byId("agent-id").value.trim() || "agent-1";
  const ttl = byId("ttl-secs").value.trim() || "60";
  const mode = byId("approval-mode").value;
  const prefix = byId("cwd-prefix").value.trim();
  await sendDaemonRequest(prefix ? `GRANT ${agentId} ${ttl} ${mode} ${prefix}` : `GRANT ${agentId} ${ttl} ${mode}`);
  await fetchPendingRequests();
});
byId("gateway-run").addEventListener("click", async () => {
  const lease = byId("gateway-lease-id").value.trim();
  const cwd = byId("gateway-cwd").value.trim() || ".";
  const harness = byId("gateway-harness").value;
  const objective = byId("gateway-objective").value.trim();
  if (!lease || !objective) return log("ERROR: Lease ID and Objective are required to run a gateway task.");
  await sendDaemonRequest(`RUN_GATEWAY ${lease} ${cwd} ${harness} ${objective}`);
});
byId("sandbox-spawn").addEventListener("click", async () => {
  const lease = byId("sandbox-lease-id").value.trim();
  const cwd = byId("sandbox-cwd").value.trim() || ".";
  const program = byId("sandbox-program").value.trim();
  const args = byId("sandbox-args").value.trim();
  if (!lease || !program) return log("ERROR: Lease ID and Program are required to spawn.");
  await sendDaemonRequest(args ? `SPAWN ${lease} ${cwd} ${program} ${args}` : `SPAWN ${lease} ${cwd} ${program}`);
});
byId("sandbox-revoke").addEventListener("click", async () => {
  const lease = byId("revoke-lease-id").value.trim();
  if (!lease) return log("ERROR: Lease ID is required to revoke.");
  await sendDaemonRequest(`REVOKE ${lease}`);
  await fetchPendingRequests();
});
byId("sandbox-kill-all").addEventListener("click", () => sendDaemonRequest("KILL_ALL"));
byId("clear-log").addEventListener("click", () => { byId("log").textContent = "Log cleared."; });

if (getInvoke()) {
  fetchPendingRequests();
  fetchMcpCatalog();
} else {
  showMessage(byId("pending-container"), "Tauri IPC unavailable (browser preview mode). Run via npm run tauri dev for a real window.");
  showMessage(byId("mcp-catalog-container"), "Tauri IPC unavailable (browser preview mode).");
}
