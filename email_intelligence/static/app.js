const state = { key: "", status: "", job: sessionStorage.getItem("activeJob") || "", offset: 0, limit: 50, rows: [], jobs: [], items: [], loading: false, detailItem: null, preview: null, previewVersion: 0 };
const labels = { VALID: "Valid", INVALID: "Invalid", CATCH_ALL: "Catch-all", UNKNOWN: "Unknown", DISPOSABLE: "Disposable" };
const colors = { VALID: "#238467", INVALID: "#c44e58", CATCH_ALL: "#b68623", UNKNOWN: "#75838c", DISPOSABLE: "#92608f" };
const select = (selector) => document.querySelector(selector);
const icons = () => window.lucide?.createIcons();
const text = (tag, value, className = "") => { const element = document.createElement(tag); element.textContent = value; element.className = className; return element; };
const date = (value) => new Date(value).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

async function api(path, options = {}) {
  const headers = { ...(state.key ? { "X-API-Key": state.key } : {}), ...options.headers };
  const response = await fetch(path, { ...options, headers });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    if (response.status === 401) select("#settings-dialog").showModal();
    throw new Error(typeof body.detail === "string" ? body.detail : `Request failed (${response.status})`);
  }
  return response;
}

function notify(message, error = false) {
  const notice = select("#notice"); notice.hidden = false; notice.className = error ? "error" : ""; notice.textContent = message;
}

function query() {
  const params = new URLSearchParams({ limit: state.limit, offset: state.offset });
  if (state.status) params.set("status", state.status);
  if (state.job) params.set("job_id", state.job);
  return params;
}

function badge(status) { return text("span", labels[status] || ({ queued: "Queued", running: "Checking", failed: "Failed", done: "Completed" })[status] || status, `badge ${status.toLowerCase()}`); }

function chart(summary) {
  const canvas = select("#status-chart"), context = canvas.getContext("2d");
  context.clearRect(0, 0, canvas.width, canvas.height);
  const total = Object.values(summary).reduce((sum, count) => sum + count, 0);
  context.lineWidth = 17; context.strokeStyle = "#e2e9e4";
  context.beginPath(); context.arc(80, 80, 59, 0, Math.PI * 2); context.stroke();
  let angle = -Math.PI / 2;
  for (const [status, count] of Object.entries(summary)) {
    if (!count) continue;
    const end = angle + (count / total) * Math.PI * 2;
    context.strokeStyle = colors[status]; context.beginPath(); context.arc(80, 80, 59, angle, end); context.stroke(); angle = end;
  }
  context.fillStyle = "#315b46"; context.font = "500 27px Bahnschrift, sans-serif"; context.textAlign = "center"; context.fillText(total ? "@" : "0", 80, 89);
  canvas.setAttribute("aria-label", `${total} checks. ${Object.entries(summary).map(([status, count]) => `${labels[status]}: ${count}`).join(", ")}`);
}

async function refresh() {
  if (state.loading) return;
  state.loading = true;
  try {
    const jobId = state.job;
    const [results, summary, jobs] = await Promise.all([
      api(jobId ? `/api/jobs/${encodeURIComponent(jobId)}/items` : `/api/results?${query()}`).then(response => response.json()),
      api("/api/summary").then(response => response.json()),
      api("/api/jobs").then(response => response.json())
    ]);
    if (jobId !== state.job) return;
    if (jobId) state.items = results; else state.rows = results;
    state.jobs = jobs;
    select("#total-count").textContent = Object.values(summary).reduce((sum, count) => sum + count, 0).toLocaleString();
    for (const status of Object.keys(labels)) select(`#count-${status}`).textContent = (summary[status] || 0).toLocaleString();
    chart(summary); renderResults(); renderJobs();
    if (state.detailItem !== null && select("#detail-dialog").open) {
      const item = state.items.find(entry => entry.id === state.detailItem);
      if (item) await showItem(item);
    }
  } catch (error) { notify(error.message, true); }
  finally { state.loading = false; }
}

function renderResults() {
  select("#live-job-heading").hidden = !state.job;
  select("#results-section").classList.toggle("bulk-live", !!state.job);
  const headers = state.job ? ["Email address", "Processing", "Category", "Reason", "Attempt", "Details"] : ["Email address", "Status", "Signals", "Confidence", "Checked", "Details"];
  select("#results-section thead tr").replaceChildren(...headers.map(label => text("th", label)));
  if (state.job) { renderJobItems(); return; }
  const body = select("#results-body"); body.replaceChildren();
  for (const result of state.rows) {
    const row = document.createElement("tr");
    const email = text("td", result.normalized_email || result.email, "email-cell"); email.title = result.email;
    const statusCell = document.createElement("td"); statusCell.append(badge(result.status));
    const signalCell = document.createElement("td"), signals = document.createElement("div"); signals.className = "signals";
    for (const [flag, label] of [["role_based", "Role"], ["free_provider", "Free"], ["smtp_accepted", "SMTP"], ["temporary_error", "Temporary"]]) {
      if (result[flag]) signals.append(text("span", label, "signal"));
    }
    if (!signals.childNodes.length) signals.append(text("span", "None", "muted"));
    signalCell.append(signals);
    const action = document.createElement("td"), button = document.createElement("button");
    button.className = "icon-button"; button.title = `View ${result.email}`; button.setAttribute("aria-label", button.title);
    button.innerHTML = '<i data-lucide="arrow-up-right"></i>'; action.append(button);
    row.append(email, statusCell, signalCell, text("td", result.confidence.toLowerCase(), "muted"), text("td", date(result.created_at), "muted"), action);
    row.addEventListener("click", () => showDetail(result)); body.append(row);
  }
  select("#empty-state").hidden = state.rows.length > 0;
  select("#empty-state h3").textContent = state.status || state.job ? "No matching results" : "No verifications yet";
  select("#visible-count").textContent = state.rows.length;
  select("#page-label").textContent = state.rows.length ? `${state.offset + 1} - ${state.offset + state.rows.length}` : "0 results";
  select("#previous-page").disabled = state.offset === 0; select("#next-page").disabled = state.rows.length < state.limit;
  select("#clear-job").hidden = !state.job; icons();
}

async function openJob(jobId) {
  state.job = jobId; state.items = []; state.offset = 0; state.detailItem = null;
  sessionStorage.setItem("activeJob", jobId); setStatus(""); navigate("results"); renderResults();
  while (state.loading) await new Promise(resolve => setTimeout(resolve, 50));
  await refresh();
}

function setStatus(status) {
  state.status = status;
  document.querySelectorAll("[data-status]").forEach(tab => { const selected = tab.dataset.status === status; tab.classList.toggle("selected", selected); tab.setAttribute("aria-selected", String(selected)); });
}

function renderJobItems() {
  const job = state.jobs.find(entry => entry.id === state.job);
  select("#live-job-name").textContent = job?.name || "Bulk verification";
  select("#live-job-counts").textContent = job ? `${job.total} rows / ${job.queued} queued / ${job.running} checking / ${job.completed} completed / ${job.failed} failed` : "Loading rows...";
  const body = select("#results-body"); body.replaceChildren();
  const items = state.items.filter(item => !state.status || item.result?.status === state.status);
  for (const item of items) {
    const row = document.createElement("tr"); row.className = "live-row";
    const email = document.createElement("td"), identity = document.createElement("div"); identity.className = "bulk-email";
    identity.append(text("span", item.row_number, "row-number"), text("span", item.email || "(empty address)", "email-cell")); email.append(identity);
    const processing = document.createElement("td"); processing.append(badge(item.state));
    const category = document.createElement("td"); category.append(item.result ? badge(item.result.status) : text("span", "Not established", "muted"));
    const reason = item.result?.reason || item.error || (item.state === "running" ? "Verification in progress" : "Waiting for a worker");
    const action = document.createElement("td"), button = document.createElement("button"); button.className = "icon-button"; button.title = `View row ${item.row_number}`; button.setAttribute("aria-label", button.title); button.innerHTML = '<i data-lucide="arrow-up-right"></i>'; action.append(button);
    row.append(email, processing, category, text("td", reason, "row-reason"), text("td", item.attempts, "muted"), action);
    row.addEventListener("click", () => { state.detailItem = item.id; showItem(item).catch(error => notify(error.message, true)); }); body.append(row);
  }
  select("#empty-state").hidden = items.length > 0;
  select("#empty-state h3").textContent = "No matching rows";
  select("#visible-count").textContent = items.length; select("#clear-job").hidden = false;
  icons();
}

async function showItem(item) {
  if (item.result_id) {
    const result = await api(`/api/results/${item.result_id}`).then(response => response.json());
    if (state.detailItem !== item.id) return;
    showDetail(result); state.detailItem = null; return;
  }
  select("#detail-email").textContent = item.email || "Empty address";
  select("#detail-content").replaceChildren(badge(item.state), text("p", item.error || (item.state === "running" ? "Verification in progress" : "Waiting for a worker"), "detail-reason"), text("span", `Row ${item.row_number} / Attempt ${item.attempts}`, "muted"));
  if (!select("#detail-dialog").open) select("#detail-dialog").showModal();
}

function showDetail(result) {
  select("#detail-email").textContent = result.normalized_email || result.email;
  const content = select("#detail-content"); content.replaceChildren(badge(result.status), text("p", result.reason, "detail-reason"));
  content.append(text("span", `Confidence: ${result.confidence.toLowerCase()} | ${date(result.created_at)}`, "muted"));
  const grid = document.createElement("div"); grid.className = "flag-grid";
  for (const flag of ["syntax_valid", "domain_exists", "mx_found", "implicit_mx", "smtp_accepted", "smtp_rejected", "catch_all_detected", "role_based", "free_provider", "disposable", "temporary_error", "delivery_test_attempted", "delivery_accepted", "bounce_received"]) {
    const item = document.createElement("div"); item.className = "flag";
    const value = result[flag]; item.append(text("span", flag.replaceAll("_", " ")), text("strong", value === null ? "Unknown" : value ? "Yes" : "No", value ? "yes" : "no")); grid.append(item);
  }
  content.append(grid, text("h3", "Evidence trail"));
  for (const observation of result.observations) {
    const details = document.createElement("details");
    details.append(text("summary", `${observation.stage.toUpperCase()} / ${observation.outcome}`), text("pre", JSON.stringify(observation.details, null, 2))); content.append(details);
  }
  if (result.temporary_error) {
    const retry = text("button", "Retry temporary failure", "primary"); retry.style.marginTop = "20px";
    retry.addEventListener("click", async () => {
      retry.disabled = true;
      try { const response = await api(`/api/results/${result.id}/retry`, { method: "POST" }); showDetail(await response.json()); await refresh(); }
      catch (error) { notify(error.message, true); } finally { retry.disabled = false; }
    }); content.append(retry);
  }
  const raw = document.createElement("details"); raw.append(text("summary", "Full result JSON"), text("pre", JSON.stringify(result, null, 2))); content.append(raw);
  if (!select("#detail-dialog").open) select("#detail-dialog").showModal();
}

function renderJobs() {
  const list = select("#jobs-list"); list.replaceChildren();
  select("#job-count").textContent = state.jobs.length; select("#jobs-empty").hidden = state.jobs.length > 0;
  for (const job of state.jobs) {
    const row = document.createElement("div"); row.className = "job-row";
    const identity = document.createElement("div"), name = text("button", job.name, "job-open"); name.addEventListener("click", () => openJob(job.id)); identity.append(name, text("div", date(job.created_at), "job-date"));
    const progress = document.createElement("div"); progress.className = "job-progress";
    progress.append(text("span", `${job.total} rows / ${job.completed} completed`), text("span", `${job.queued} queued / ${job.running} checking / ${job.failed} failed`));
    const actions = document.createElement("div"); actions.className = "job-actions";
    const view = text("button", "Open live list", "text-button"); view.addEventListener("click", () => openJob(job.id));
    const retry = text("button", "Retry failures", "text-button"); retry.disabled = !!(job.queued + job.running);
    retry.addEventListener("click", async () => { retry.disabled = true; try { await api(`/api/jobs/${job.id}/retry`, { method: "POST" }); notify("Retry job queued."); await refresh(); } catch (error) { notify(error.message, true); } finally { retry.disabled = false; } });
    actions.append(view, retry); row.append(identity, progress, actions); list.append(row);
  }
}

function navigate(section) {
  select("#results-section").hidden = section !== "results"; select("#jobs-section").hidden = section !== "jobs";
  select("#results-nav").classList.toggle("active", section === "results"); select("#jobs-nav").classList.toggle("active", section === "jobs");
  select("h1").textContent = section === "results" ? "Verifications" : "Bulk activity";
}

async function connect() {
  try {
    const health = await api("/api/health").then(response => response.json());
    select("#connection").textContent = "Connected";
    select("#mode-label").textContent = health.smtp_enabled ? "DNS + SMTP" : "Syntax + DNS";
    select("#smtp-label").textContent = health.smtp_enabled ? "SMTP probing on / no email sent" : "SMTP probing off";
    select("#concurrency-label").textContent = `${health.concurrency} workers / ${health.max_bulk_rows.toLocaleString()} rows per job`;
    await refresh();
  } catch (error) { select("#connection").textContent = "Disconnected"; notify(error.message, true); }
}

document.querySelectorAll("[data-mode]").forEach(button => button.addEventListener("click", () => {
  document.querySelectorAll("[data-mode]").forEach(tab => tab.setAttribute("aria-selected", String(tab === button)));
  for (const mode of ["single", "bulk", "csv"]) select(`#${mode}-form`).hidden = mode !== button.dataset.mode;
}));
document.querySelectorAll("[data-status]").forEach(button => button.addEventListener("click", () => {
  setStatus(button.dataset.status); state.offset = 0;
  if (state.job) renderResults(); else refresh();
}));
select("#single-form").addEventListener("submit", async event => {
  event.preventDefault(); const button = select("#verify-button"); button.disabled = true; button.querySelector("span").textContent = "Checking...";
  try {
    const result = await api("/api/verify", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: select("#email-input").value }) }).then(response => response.json());
    state.job = ""; sessionStorage.removeItem("activeJob"); state.detailItem = null; setStatus(""); state.offset = 0; notify(`${labels[result.status]}: ${result.reason}`); navigate("results"); await refresh(); showDetail(result);
  } catch (error) { notify(error.message, true); }
  finally { button.disabled = false; button.querySelector("span").textContent = "Verify address"; }
});
const bulkEmails = () => select("#bulk-input").value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
select("#bulk-input").addEventListener("input", () => { select("#bulk-counter").textContent = `${bulkEmails().length} addresses`; });
function renderColumnPreview() {
  const column = state.preview?.columns.find(entry => entry.index === Number(select("#email-column").value));
  select("#csv-preview-body").replaceChildren(...(column?.samples || []).map(value => { const row = document.createElement("tr"); row.append(text("td", value || "(empty value)")); return row; }));
  select("#csv-submit").disabled = !column;
}
select("#email-column").addEventListener("change", renderColumnPreview);
select("#csv-input").addEventListener("change", async () => {
  const version = ++state.previewVersion; state.preview = null;
  select("#csv-submit").disabled = true; select("#email-column").disabled = true; select("#column-mapping").hidden = true;
  const file = select("#csv-input").files[0]; if (!file) return;
  try {
    const data = new FormData(); data.append("file", file);
    const preview = await api("/api/csv/preview", { method: "POST", body: data }).then(response => response.json());
    if (version !== state.previewVersion) return;
    state.preview = preview; const picker = select("#email-column"); picker.replaceChildren();
    for (const column of preview.columns) { const option = text("option", `${column.index + 1}. ${column.name || "(unnamed column)"}`); option.value = column.index; picker.append(option); }
    const suggested = preview.columns.find(column => /email|e-mail/i.test(column.name));
    picker.value = suggested ? suggested.index : 0; picker.disabled = false;
    select("#column-mapping").hidden = false; select("#csv-row-count").textContent = `${preview.total.toLocaleString()} rows`; renderColumnPreview();
  } catch (error) { if (version === state.previewVersion) notify(error.message, true); }
});
for (const mode of ["bulk", "csv"]) select(`#${mode}-form`).addEventListener("submit", async event => {
  event.preventDefault(); const button = event.currentTarget.querySelector("button[type=submit]"); button.disabled = true;
  try {
    let response;
    if (mode === "csv") { if (!state.preview) throw new Error("Select a CSV and email column first"); const data = new FormData(); data.append("file", select("#csv-input").files[0]); data.append("column_index", select("#email-column").value); response = await api("/api/jobs/csv", { method: "POST", body: data }); }
    else response = await api("/api/jobs", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ emails: bulkEmails() }) });
    const job = await response.json(); notify(`Job ${job.id.slice(0, 8)} queued.`); await openJob(job.id);
  } catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});
document.querySelectorAll("[data-export]").forEach(button => button.addEventListener("click", async () => {
  button.disabled = true;
  try {
    const params = query(); params.set("limit", "10000"); params.set("offset", "0");
    const response = await api(`/api/export/${button.dataset.export}?${params}`), url = URL.createObjectURL(await response.blob());
    const link = document.createElement("a"); link.href = url; link.download = `verification-results.${button.dataset.export}`; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) { notify(error.message, true); } finally { button.disabled = false; }
}));
select("#settings-button").addEventListener("click", () => select("#settings-dialog").showModal());
select("#settings-form").addEventListener("submit", event => { event.preventDefault(); state.key = select("#api-key").value; select("#api-key").value = ""; select("#settings-dialog").close(); connect(); });
document.querySelectorAll("[data-close]").forEach(button => button.addEventListener("click", () => select(`#${button.dataset.close}`).close()));
for (const target of ["#refresh-button", "#refresh-jobs"]) select(target).addEventListener("click", refresh);
select("#results-nav").addEventListener("click", () => navigate("results")); select("#jobs-nav").addEventListener("click", () => { navigate("jobs"); refresh(); });
select("#clear-job").addEventListener("click", () => { state.job = ""; sessionStorage.removeItem("activeJob"); state.detailItem = null; state.offset = 0; refresh(); });
select("#previous-page").addEventListener("click", () => { state.offset = Math.max(0, state.offset - state.limit); refresh(); });
select("#next-page").addEventListener("click", () => { state.offset += state.limit; refresh(); });
select("#today").textContent = new Date().toLocaleDateString(undefined, { month: "long", day: "numeric", year: "numeric" });
select("#detail-dialog").addEventListener("close", () => { state.detailItem = null; });
setInterval(() => { if (!document.hidden && (state.job || state.jobs.some(job => job.queued + job.running > 0))) refresh(); }, 2000);
icons(); connect();