document.addEventListener('DOMContentLoaded', () => {
  const msgEl = document.getElementById('benMsg');
  const showMsg = (text, isErr) => {
    msgEl.textContent = text;
    msgEl.className = `alert-box ${isErr ? 'alert-error' : 'alert-success'}`;
  };

  async function loadBeneficiaries() {
    const tbody = document.getElementById('benTableBody');
    try {
      const data = await PayGuardAPI.request('/api/beneficiaries');
      const list = data.beneficiaries || [];
      if (!list.length) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);">No saved beneficiaries yet.</td></tr>';
        return;
      }
      tbody.innerHTML = list.map(b => `
        <tr>
          <td><strong>${PayGuardAPI.escapeHtml(b.name)}</strong></td>
          <td><code>${PayGuardAPI.escapeHtml(b.upi_id)}</code></td>
          <td>${PayGuardAPI.escapeHtml(b.beneficiary_type)}</td>
          <td><span class="badge ${b.trust_status === 'TRUSTED' ? 'badge-low' : (b.trust_status === 'ESTABLISHED' ? 'badge-brand' : 'badge-medium')}">${PayGuardAPI.escapeHtml(b.trust_status)}</span></td>
          <td>${b.successful_tx_count}</td>
          <td>${PayGuardAPI.formatINR(b.total_transferred)}</td>
          <td><button class="btn btn-danger btn-sm del-ben-btn" data-id="${b.id}">Remove</button></td>
        </tr>
      `).join('');

      document.querySelectorAll('.del-ben-btn').forEach(btn => {
        btn.addEventListener('click', async () => {
          try {
            await PayGuardAPI.request(`/api/beneficiaries/${btn.dataset.id}`, { method: 'DELETE' });
            showMsg('Beneficiary removed.', false);
            loadBeneficiaries();
          } catch (err) {
            showMsg(err.message, true);
          }
        });
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" style="color:var(--crit-text);">${PayGuardAPI.escapeHtml(err.message)}</td></tr>`;
    }
  }

  document.getElementById('addBeneficiaryForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await PayGuardAPI.request('/api/beneficiaries', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('benName').value.trim(),
          upi_id: document.getElementById('benUpi').value.trim(),
          phone_number: document.getElementById('benPhone').value.trim(),
          beneficiary_type: document.getElementById('benType').value,
        }),
      });
      e.target.reset();
      showMsg('Beneficiary added to your profile.', false);
      loadBeneficiaries();
    } catch (err) {
      showMsg(err.message, true);
    }
  });

  loadBeneficiaries();
});
