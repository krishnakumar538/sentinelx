async function loadStats() {
    const response = await fetch("/api/stats");
    const data = await response.json();

    document.getElementById("networkCount").textContent =
        data.network_records;

    document.getElementById("threatCount").textContent =
        data.threat_alerts;

    document.getElementById("loginCount").textContent =
        data.login_alerts;
}

async function loadNetwork() {
    const response = await fetch("/api/network");
    const data = await response.json();

    const table = document.getElementById("networkTable");

    if (!data.length) {
        table.innerHTML =
            '<tr><td colspan="6">No network records available</td></tr>';
        return;
    }

    table.innerHTML = data.map(row => `
        <tr>
            <td>${row.protocol ?? "-"}</td>
            <td>${row.local_ip ?? "-"}</td>
            <td>${row.local_port ?? "-"}</td>
            <td>${row.remote_ip ?? "-"}</td>
            <td>${row.remote_port ?? "-"}</td>
            <td>${row.status ?? "-"}</td>
        </tr>
    `).join("");
}

async function loadThreats() {
    const response = await fetch("/api/alerts");
    const data = await response.json();

    const table = document.getElementById("threatTable");

    if (!data.length) {
        table.innerHTML =
            '<tr><td colspan="3">No threat alerts available</td></tr>';
        return;
    }

    table.innerHTML = data.map(row => `
        <tr>
            <td>
                <span class="badge ${row.severity}">
                    ${row.severity}
                </span>
            </td>
            <td>${row.alert_type ?? "-"}</td>
            <td>${row.details ?? "-"}</td>
        </tr>
    `).join("");
}

async function loadLoginAlerts() {
    const response = await fetch("/api/login-alerts");
    const data = await response.json();

    const table = document.getElementById("loginTable");

    if (!data.length) {
        table.innerHTML =
            '<tr><td colspan="4">No login alerts available</td></tr>';
        return;
    }

    table.innerHTML = data.map(row => `
        <tr>
            <td>
                <span class="badge ${row.severity}">
                    ${row.severity}
                </span>
            </td>
            <td>${row.source_ip ?? "-"}</td>
            <td>${row.failed_attempts ?? 0}</td>
            <td>${row.message ?? "-"}</td>
        </tr>
    `).join("");
}

async function refreshDashboard() {
    const button = document.getElementById("refreshBtn");

    button.disabled = true;
    button.textContent = "Loading...";

    try {
        await Promise.all([
            loadStats(),
            loadNetwork(),
            loadThreats(),
            loadLoginAlerts()
        ]);

        document.getElementById("lastUpdated").textContent =
            "Updated: " + new Date().toLocaleTimeString();
    } catch (error) {
        document.getElementById("lastUpdated").textContent =
            "Connection error";
        console.error("Dashboard error:", error);
    } finally {
        button.disabled = false;
        button.textContent = "↻ Refresh";
    }
}

refreshDashboard();
