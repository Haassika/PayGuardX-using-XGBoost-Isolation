document.addEventListener('DOMContentLoaded', async () => {
  try {
    const data = await PayGuardAPI.request('/api/behavior/profile');
    const p = data.profile || {};
    const u = data.user || {};

    document.getElementById('bpCount').textContent = p.tx_count || 0;
    document.getElementById('bpDaily').textContent = p.avg_daily_tx || 0;
    document.getElementById('bpAvg').textContent = PayGuardAPI.formatINR(p.avg_amount || 0);
    document.getElementById('bpStd').textContent = PayGuardAPI.formatINR(p.std_amount || 0);
    document.getElementById('bpMax').textContent = PayGuardAPI.formatINR(p.max_usual_amount || 0);
    document.getElementById('bpSuspicious').textContent = p.suspicious_tx_count || 0;
    document.getElementById('bpHome').textContent = `${u.home_city || ''}, ${u.home_state || ''}`;

    const hours = p.typical_hours || {};
    const hLabels = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}:00`);
    const hCounts = Array.from({ length: 24 }, (_, i) => hours[String(i)] || 0);
    new Chart(document.getElementById('hoursChart').getContext('2d'), {
      type: 'bar',
      data: {
        labels: hLabels,
        datasets: [{ label: 'Transactions by Hour', data: hCounts, backgroundColor: '#7c3aed' }]
      },
      options: { responsive: true, scales: { y: { beginAtZero: true } } }
    });

    const types = p.preferred_types || {};
    const tKeys = Object.keys(types);
    new Chart(document.getElementById('typesChart').getContext('2d'), {
      type: 'pie',
      data: {
        labels: tKeys.length ? tKeys : ['No Completed Transactions'],
        datasets: [{ data: tKeys.length ? tKeys.map(k => types[k]) : [1], backgroundColor: ['#7c3aed', '#0ea5e9', '#10b981', '#f59e0b', '#ef4444'] }]
      },
      options: { responsive: true }
    });

    const devBody = document.getElementById('bpDevicesBody');
    const devs = data.devices || [];
    devBody.innerHTML = devs.length ? devs.map(d => `
      <tr>
        <td>${PayGuardAPI.escapeHtml(d.device_label)}</td>
        <td>${PayGuardAPI.escapeHtml(d.device_type)}</td>
        <td><span class="badge ${d.is_trusted ? 'badge-low' : 'badge-medium'}">${d.is_trusted ? 'Trusted' : 'Unverified'}</span></td>
        <td><small>${d.last_seen_at ? new Date(d.last_seen_at + 'Z').toLocaleString() : ''}</small></td>
      </tr>
    `).join('') : '<tr><td colspan="4" style="color:var(--muted);">None recorded</td></tr>';

    const locBody = document.getElementById('bpLocationsBody');
    const locs = data.recent_locations || [];
    locBody.innerHTML = locs.length ? locs.map(l => `
      <tr>
        <td>${PayGuardAPI.escapeHtml(l.city)}, ${PayGuardAPI.escapeHtml(l.state)}</td>
        <td>${PayGuardAPI.escapeHtml(l.country)}</td>
        <td><span class="badge badge-brand">${PayGuardAPI.escapeHtml(l.source_type)}</span></td>
        <td><small>${l.observed_at ? new Date(l.observed_at + 'Z').toLocaleString() : ''}</small></td>
      </tr>
    `).join('') : '<tr><td colspan="4" style="color:var(--muted);">None recorded</td></tr>';
  } catch (err) {
    document.getElementById('bpHome').textContent = err.message;
  }
});
