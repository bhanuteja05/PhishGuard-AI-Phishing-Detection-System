const API_BASE =
  window.location.protocol === "file:"
    ? "http://localhost:8000"
    : window.location.origin;

const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanButton = document.getElementById("scan-button");
const errorMessage = document.getElementById("error-message");
const threatLabel = document.getElementById("threat-label");
const riskReasons = document.getElementById("risk-reasons");
const scanDetails = document.getElementById("scan-details");
const historyBody = document.getElementById("history-body");
const themeToggle = document.getElementById("theme-toggle");
const gaugeCanvas = document.getElementById("threat-gauge");
const gaugeCtx = gaugeCanvas.getContext("2d");

function drawGauge(score, classification) {
  const ctx = gaugeCtx;
  const width = gaugeCanvas.width;
  const height = gaugeCanvas.height;
  ctx.clearRect(0, 0, width, height);

  const cx = width / 2;
  const cy = height * 0.9;
  const radius = Math.min(width * 0.45, height * 0.9);

  const startAngle = Math.PI;
  const endAngle = 0;

  ctx.beginPath();
  ctx.arc(cx, cy, radius, startAngle, endAngle, false);
  ctx.lineWidth = 12;
  const grad = ctx.createLinearGradient(0, 0, width, 0);
  grad.addColorStop(0, "#22c55e");
  grad.addColorStop(0.5, "#eab308");
  grad.addColorStop(1, "#ef4444");
  ctx.strokeStyle = grad;
  ctx.stroke();

  const clamped = Math.max(0, Math.min(score, 100));
  const angle = startAngle + (clamped / 100) * (endAngle - startAngle);

  ctx.save();
  ctx.translate(cx, cy);
  ctx.rotate(angle - Math.PI / 2);
  ctx.beginPath();
  ctx.moveTo(0, 8);
  ctx.lineTo(0, -radius + 14);
  ctx.lineWidth = 4;
  ctx.strokeStyle = "#e5e7eb";
  ctx.stroke();
  ctx.restore();

  ctx.beginPath();
  ctx.arc(cx, cy, 6, 0, 2 * Math.PI);
  ctx.fillStyle = "#e5e7eb";
  ctx.fill();

  ctx.fillStyle = "#9ca3af";
  ctx.font = "11px system-ui";
  ctx.textAlign = "center";
  ctx.fillText("0", cx - radius + 16, cy + 12);
  ctx.fillText("50", cx, cy + 12);
  ctx.fillText("100", cx + radius - 16, cy + 12);

  const labelText = `${classification} (${clamped})`;
  let labelClass = "badge badge-safe";
  if (classification === "SUSPICIOUS") labelClass = "badge badge-suspicious";
  if (classification === "PHISHING") labelClass = "badge badge-phishing";
  threatLabel.textContent = labelText;
  threatLabel.className = `threat-label ${labelClass}`;
}

async function fetchHistory() {
  try {
    const res = await fetch(`${API_BASE}/scan-history`);
    if (!res.ok) return;
    const data = await res.json();
    renderHistory(data);
  } catch {
    // ignore history fetch failures
  }
}

function renderHistory(items) {
  historyBody.innerHTML = "";
  if (!items || !items.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 4;
    cell.textContent = "No scans yet.";
    row.appendChild(cell);
    historyBody.appendChild(row);
    return;
  }

  for (const item of items) {
    const row = document.createElement("tr");

    const ts = new Date(item.timestamp);
    const tsCell = document.createElement("td");
    tsCell.textContent = ts.toISOString().slice(0, 19).replace("T", " ");

    const urlCell = document.createElement("td");
    urlCell.textContent = item.url;

    const classCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.textContent = item.classification;
    badge.className =
      "badge " +
      (item.classification === "PHISHING"
        ? "badge-phishing"
        : item.classification === "SUSPICIOUS"
        ? "badge-suspicious"
        : "badge-safe");
    classCell.appendChild(badge);

    const scoreCell = document.createElement("td");
    scoreCell.textContent = item.threat_score;

    row.appendChild(tsCell);
    row.appendChild(urlCell);
    row.appendChild(classCell);
    row.appendChild(scoreCell);

    historyBody.appendChild(row);
  }
}

function renderDetails(result) {
  const { details } = result;
  const f = details.features || {};
  const heur = details.heuristics || {};
  const ml = details.ml_prediction || "";
  const mlProba = (details.ml_proba || 0) * 100;

  const vt = details.reputation?.virustotal;
  const op = details.reputation?.openphish;
  const pt = details.reputation?.phishtank;

  scanDetails.innerHTML = `
    <dl>
      <dt>URL length</dt><dd>${f.url_length ?? "-"}</dd>
      <dt>Dots in URL</dt><dd>${f.num_dots ?? "-"}</dd>
      <dt>Hyphens in URL</dt><dd>${f.num_hyphens ?? "-"}</dd>
      <dt>HTTPS</dt><dd>${f.has_https ? "Yes" : "No"}</dd>
      <dt>Uses IP address</dt><dd>${f.is_ip ? "Yes" : "No"}</dd>
      <dt>Domain age (days)</dt><dd>${f.domain_age_days ?? "-"}</dd>
      <dt>Suspicious keyword count</dt><dd>${f.keyword_count ?? 0}</dd>
      <dt>Heuristic score</dt><dd>${heur.heuristic_score ?? "-"}</dd>
      <dt>Heuristic label</dt><dd>${heur.heuristic_label ?? "-"}</dd>
      <dt>ML prediction</dt><dd>${ml} (${mlProba.toFixed(1)}%)</dd>
      <dt>VirusTotal votes</dt><dd>${
        vt?.enabled
          ? `${vt.malicious_votes} malicious / ${vt.suspicious_votes} suspicious`
          : "Not configured"
      }</dd>
      <dt>OpenPhish</dt><dd>${
        op?.enabled ? (op.listed ? "Listed" : "Not listed") : "Not configured"
      }</dd>
      <dt>PhishTank</dt><dd>${
        pt?.enabled ? (pt.listed ? "Listed" : "Not listed") : "Not configured"
      }</dd>
    </dl>
  `;

  riskReasons.innerHTML = "";
  const reasons = heur.reasons || [];
  if (reasons.length) {
    for (const r of reasons) {
      const li = document.createElement("li");
      li.textContent = r;
      riskReasons.appendChild(li);
    }
  }
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  errorMessage.textContent = "";
  const url = urlInput.value.trim();
  if (!url) {
    errorMessage.textContent = "Please enter a URL to scan.";
    return;
  }

  scanButton.disabled = true;
  scanButton.textContent = "Scanning...";

  try {
    const res = await fetch(`${API_BASE}/scan-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Scan failed");
    }
    const result = await res.json();
    drawGauge(result.threat_score, result.classification);
    renderDetails(result);
    await fetchHistory();
  } catch (err) {
    errorMessage.textContent = err.message || "Scan failed. Check console.";
    console.error(err);
  } finally {
    scanButton.disabled = false;
    scanButton.textContent = "Scan URL";
  }
});

themeToggle.addEventListener("click", () => {
  const body = document.body;
  const isDark = body.classList.toggle("body-light");
  if (isDark) {
    body.classList.remove("dark");
  } else {
    body.classList.add("dark");
  }
});

drawGauge(0, "SAFE");
fetchHistory();

