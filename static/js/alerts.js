document.addEventListener('DOMContentLoaded', () => {
  const msgEl = document.getElementById('alertsMsg');

  async function loadAlerts() {
    const tbody = document.getElementById('alertsBody');
    try {
      const data = await PayGuardAPI.request('/api/alerts');
      const alerts = data.alerts || [];
      if (!alerts.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);">No security alerts generated for your account.</td></tr>';
        return;
      }
      tbody.innerHTML = alerts.map(a => `
        <tr>
          <td><small>${a.created_at ? new Date(a.created_at + 'Z').toLocaleString() : ''}</small></td>
          <td><span class="badge ${a.severity === 'CRITICAL' ? 'badge-critical' : (a.severity === 'HIGH' ? 'badge-high' : 'badge-medium')}">${PayGuardAPI.escapeHtml(a.severity)}</span></td>
          <td><strong>${PayGuardAPI.escapeHtml(a.title)}</strong></td>
          <td><small>${PayGuardAPI.escapeHtml(a.description)}</small></td>
          <td><span class="badge ${a.status === 'OPEN' ? 'badge-pending' : (a.status === 'CONFIRMED_FRAUD' ? 'badge-blocked' : 'badge-low')}">${PayGuardAPI.escapeHtml(a.status)}</span></td>
          <td>
            <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">
              <a class="btn btn-secondary btn-sm" href="/risk-analysis?tx=${a.transaction_id}">Inspect</a>
              ${a.status === 'OPEN' ? `
                <button class="btn btn-primary btn-sm alert-act" data-id="${a.id}" data-status="VERIFIED_SAFE">Mark Safe</button>
                <button class="btn btn-danger btn-sm alert-act" data-id="${a.id}" data-status="CONFIRMED_FRAUD">Confirm Fraud</button>
              ` : ''}
            </div>
          </td>
        </tr>
      `).join('');

      document.querySelectorAll('.alert-act').forEach(btn => {
        btn.addEventListener('click', async () => {
          try {
            await PayGuardAPI.request(`/api/alerts/${btn.dataset.id}/resolve`, {
              method: 'POST',
              body: JSON.stringify({ status: btn.dataset.status }),
            });
            msgEl.textContent = 'Alert status updated.';
            msgEl.className = 'alert-box alert-success';
            loadAlerts();
          } catch (err) {
            msgEl.textContent = err.message;
            msgEl.className = 'alert-box alert-error';
          }
        });
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" style="color:var(--crit-text);">${PayGuardAPI.escapeHtml(err.message)}</td></tr>`;
    }
  }

  loadAlerts();
});
