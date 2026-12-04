const $ = (id) => document.getElementById(id);
const scanBtn = $("scanBtn"), input = $("urlInput"), loader = $("loader");
const resultCard = $("resultCard"), errorBox = $("errorMessage");

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[ch]));
}
function statusClass(status) {
  return status === "SAFE WEBSITE" ? "safe" : status === "SUSPICIOUS WEBSITE" ? "suspicious" : "phishing";
}
function renderResult(data) {
  const cls = statusClass(data.status);
  resultCard.innerHTML = `
    <div class="result-top"><div class="result-status ${cls}">● &nbsp;${escapeHtml(data.status)}</div>
    <div class="risk">RISK SCORE &nbsp;<strong>${Number(data.risk_score)}/100</strong></div></div>
    <div class="result-url">${escapeHtml(data.normalized_url || data.url)}</div>
    <div class="result-columns">
      <div><h4>WHY THIS RESULT</h4><ul>${(data.reasons || []).map(x=>`<li>${escapeHtml(x)}</li>`).join("")}</ul></div>
      <div><h4>RECOMMENDED ACTIONS</h4><ul>${(data.recommendations || []).map(x=>`<li>${escapeHtml(x)}</li>`).join("")}</ul></div>
    </div>
    <p class="input-hint">Scanned: ${escapeHtml(data.scanned_at || "")} · ${escapeHtml(data.analysis_type || "Local analysis")} · External lookup: ${escapeHtml(data.external_lookup || "Not performed")}</p>
    <div class="result-actions"><button class="small-btn primary" id="copyResult">Copy result</button><button class="small-btn" id="scanAnother">Scan another URL</button></div>`;
  resultCard.classList.remove("hidden");
  $("copyResult").addEventListener("click", async () => {
    const text = `${data.status}\nURL: ${data.normalized_url || data.url}\nRisk score: ${data.risk_score}/100\nReasons:\n${(data.reasons||[]).join("\n")}\nRecommendations:\n${(data.recommendations||[]).join("\n")}`;
    try { await navigator.clipboard.writeText(text); $("copyResult").textContent = "Copied ✓"; }
    catch { $("copyResult").textContent = "Copy unavailable"; }
  });
  $("scanAnother").addEventListener("click", () => { input.value=""; input.focus(); resultCard.classList.add("hidden"); });
  resultCard.scrollIntoView({behavior:"smooth",block:"nearest"});
}
async function scanUrl() {
  const url = input.value.trim();
  errorBox.classList.add("hidden"); resultCard.classList.add("hidden");
  if (!url) { errorBox.textContent = "Please enter a website URL first."; errorBox.classList.remove("hidden"); input.focus(); return; }
  scanBtn.disabled = true; loader.classList.remove("hidden");
  try {
    const response = await fetch("/api/scan", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url})});
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Unable to scan this URL.");
    renderResult(data); await refreshDashboard();
  } catch (err) {
    errorBox.textContent = err.message || "Something went wrong. Please try again.";
    errorBox.classList.remove("hidden");
  } finally { scanBtn.disabled = false; loader.classList.add("hidden"); }
}
async function refreshDashboard() {
  const rows = await (await fetch("/api/history")).json();
  const counts = {total:rows.length,safe:0,suspicious:0,phishing:0};
  rows.forEach(r => { if(r.status==="SAFE WEBSITE")counts.safe++; else if(r.status==="SUSPICIOUS WEBSITE")counts.suspicious++; else counts.phishing++; });
  $("totalCount").textContent=counts.total; $("safeCount").textContent=counts.safe;
  $("suspiciousCount").textContent=counts.suspicious; $("phishingCount").textContent=counts.phishing;
  const body=$("historyBody");
  body.innerHTML = rows.slice(0,8).map(r=>`<tr><td class="url-cell">${escapeHtml(r.url)}</td><td><span class="status-chip ${statusClass(r.status)}">${escapeHtml(r.status)}</span></td><td>${r.risk_score}/100</td><td>${escapeHtml((r.scanned_at||"").slice(0,19).replace("T"," "))}</td><td><button class="view-btn" data-id="${r.id}">View</button></td></tr>`).join("") || `<tr class="empty-row"><td colspan="5">No scans yet. Your scan history will appear here.</td></tr>`;
}
scanBtn.addEventListener("click",scanUrl);
input.addEventListener("keydown",e=>{if(e.key==="Enter")scanUrl();});
$("historyBody").addEventListener("click",async e=>{
  const btn=e.target.closest("[data-id]"); if(!btn)return;
  const response=await fetch(`/api/scan/${btn.dataset.id}`); const data=await response.json();
  if(response.ok)renderResult(data); else alert(data.error || "Could not load scan.");
});
$("clearHistory").addEventListener("click",async()=>{
  if(!confirm("Clear all saved scan history? This cannot be undone."))return;
  const response=await fetch("/api/history",{method:"DELETE"});
  if(response.ok){resultCard.classList.add("hidden");await refreshDashboard();}
});
