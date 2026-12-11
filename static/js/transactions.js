document.addEventListener('DOMContentLoaded', () => {
  async function loadTransactions() {
    const status = document.getElementById('filterStatus').value;
    const risk = document.getElementById('filterRisk').value;
    const params = new URLSearchParams();
    if (status) params.set('status', status);
    if (risk) params.set('risk_level', risk);

    const tbody = document.getElementById('txHistoryBody');
    try {
      const data = await PayGuardAPI.request(`/api/transactions?${params.toString()}`);
      const txs = data.transactions || [];
      if (!txs.length) {
        tbody.innerHTML = '<tr><td colspan="9" style="text-align:center;color:var(--muted);">No matching transactions.</td></tr>';
        return;
      }
      tbody.innerHTML = txs.map(t => `
        <tr>
          <td><small>${t.created_at ? new Date(t.created_at + 'Z').toLocaleString() : ''}</small></td>
          <td><code>${PayGuardAPI.escapeHtml(t.tx_reference)}</code></td>
          <td><strong>${PayGuardAPI.escapeHtml(t.receiver_name)}</strong><br><small style="color:var(--muted);">${PayGuardAPI.escapeHtml(t.receiver_upi)}</small></td>
          <td>${PayGuardAPI.escapeHtml(t.tx_type)}</td>
          <td><strong>${PayGuardAPI.formatINR(t.amount)}</strong></td>
          <td><small>XGB ${(t.xgb_fraud_prob * 100).toFixed(1)}% · Iso ${t.iso_anomaly_score}</small></td>
          <td><span class="badge ${PayGuardAPI.riskBadgeClass(t.risk_level)}">${t.risk_score} (${PayGuardAPI.escapeHtml(t.risk_level)})</span></td>
          <td><span class="badge ${PayGuardAPI.statusBadgeClass(t.status)}">${PayGuardAPI.escapeHtml(t.status)}</span></td>
          <td><a class="btn btn-secondary btn-sm" href="/risk-analysis?tx=${t.id}">Analysis</a></td>
        </tr>
      `).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="9" style="color:var(--crit-text);">${PayGuardAPI.escapeHtml(err.message)}</td></tr>`;
    }
  }

  document.getElementById('applyFiltersBtn').addEventListener('click', loadTransactions);
  loadTransactions();
});
