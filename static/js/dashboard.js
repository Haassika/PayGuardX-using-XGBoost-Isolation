document.addEventListener('DOMContentLoaded', async () => {
  let trendChart = null;
  let distChart = null;

  try {
    const data = await PayGuardAPI.request('/api/dashboard');
    const user = data.user;
    const stats = data.application_stats;
    const ref = data.paysim_reference_summary;

    document.getElementById('dashBalance').textContent = PayGuardAPI.formatINR(user.balance);
    document.getElementById('dashUpi').textContent = `${user.upi_id} · ${user.home_city}, ${user.home_state}`;
    const tb = document.getElementById('topbarBalance');
    if (tb) tb.textContent = `Balance: ${PayGuardAPI.formatINR(user.balance)}`;

    document.getElementById('kpiTotalTx').textContent = stats.total_transactions;
    document.getElementById('kpiTotalAmt').textContent = PayGuardAPI.formatINR(stats.total_amount);
    document.getElementById('kpiGenuine').textContent = stats.genuine_transactions;
    document.getElementById('kpiSuspicious').textContent = stats.suspicious_transactions;
    document.getElementById('kpiFraudulent').textContent = stats.fraudulent_transactions;
    document.getElementById('kpiDetectRate').textContent = `${stats.fraud_detection_rate_percent}%`;
    document.getElementById('kpiOpenAlerts').textContent = stats.open_alerts;

    document.getElementById('paysimRows').textContent = Number(ref.total_records).toLocaleString('en-IN');
    document.getElementById('paysimPrAuc').textContent = ref.test_pr_auc;
    document.getElementById('paysimF1').textContent = ref.test_f1;

    // Trend Chart
    const trend = stats.activity_trend || [];
    const trendCtx = document.getElementById('trendChart').getContext('2d');
    if (trendChart) trendChart.destroy();
    trendChart = new Chart(trendCtx, {
      type: 'line',
      data: {
        labels: trend.length ? trend.map(t => t.label) : ['No Data'],
        datasets: [
          {
            label: 'Risk Score (0-100)',
            data: trend.length ? trend.map(t => t.risk_score) : [0],
            borderColor: '#7c3aed',
            backgroundColor: 'rgba(124, 58, 237, 0.14)',
            fill: true,
            tension: 0.3,
            yAxisID: 'y',
          },
          {
            label: 'Amount (₹)',
            data: trend.length ? trend.map(t => t.amount) : [0],
            borderColor: '#0ea5e9',
            backgroundColor: 'rgba(14, 165, 233, 0.15)',
            type: 'bar',
            yAxisID: 'y1',
          }
        ]
      },
      options: {
        responsive: true,
        scales: {
          y: { beginAtZero: true, max: 100, title: { display: true, text: 'Risk Score' } },
          y1: { beginAtZero: true, position: 'right', grid: { drawOnChartArea: false }, title: { display: true, text: 'Amount (₹)' } }
        }
      }
    });

    // Distribution Chart
    const dist = stats.risk_distribution || {};
    const distCtx = document.getElementById('riskDistChart').getContext('2d');
    if (distChart) distChart.destroy();
    distChart = new Chart(distCtx, {
      type: 'doughnut',
      data: {
        labels: ['LOW RISK', 'MEDIUM RISK', 'HIGH RISK', 'VERY HIGH RISK'],
        datasets: [{
          data: [
            dist['LOW RISK'] || 0,
            dist['MEDIUM RISK'] || 0,
            dist['HIGH RISK'] || 0,
            dist['VERY HIGH RISK'] || 0,
          ],
          backgroundColor: ['#10b981', '#f59e0b', '#f97316', '#ef4444'],
        }]
      },
      options: { responsive: true }
    });

    // Recent table
    const tbody = document.getElementById('recentTxBody');
    const txs = data.recent_transactions || [];
    if (!txs.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);">No transactions recorded yet. Try Send Money!</td></tr>';
      return;
    }
    tbody.innerHTML = txs.map(t => `
      <tr>
        <td><code>${PayGuardAPI.escapeHtml(t.tx_reference)}</code></td>
        <td><strong>${PayGuardAPI.escapeHtml(t.receiver_name)}</strong><br><small style="color:var(--muted);">${PayGuardAPI.escapeHtml(t.receiver_upi)}</small></td>
        <td>${PayGuardAPI.escapeHtml(t.tx_type)}</td>
        <td><strong>${PayGuardAPI.formatINR(t.amount)}</strong></td>
        <td><span class="badge ${PayGuardAPI.riskBadgeClass(t.risk_level)}">${t.risk_score}/100 · ${PayGuardAPI.escapeHtml(t.risk_level)}</span></td>
        <td><span class="badge ${PayGuardAPI.statusBadgeClass(t.status)}">${PayGuardAPI.escapeHtml(t.status)}</span></td>
        <td><a class="btn btn-secondary btn-sm" href="/risk-analysis?tx=${t.id}">Inspect</a></td>
      </tr>
    `).join('');
  } catch (err) {
    document.getElementById('recentTxBody').innerHTML = `<tr><td colspan="7" style="color:var(--crit-text);">${PayGuardAPI.escapeHtml(err.message)}</td></tr>`;
  }
});
