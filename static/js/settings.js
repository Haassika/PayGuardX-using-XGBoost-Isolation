document.addEventListener('DOMContentLoaded', () => {
  const msgEl = document.getElementById('settingsMsg');
  const showMsg = (text, isErr) => {
    msgEl.textContent = text;
    msgEl.className = `alert-box ${isErr ? 'alert-error' : 'alert-success'}`;
  };

  async function loadSettings() {
    const data = await PayGuardAPI.request('/api/settings');
    const u = data.user;
    document.getElementById('setFullName').value = u.full_name;
    const locSel = document.getElementById('setHomeLocation');
    locSel.innerHTML = (data.available_locations || []).map(l => `<option value="${PayGuardAPI.escapeHtml(l)}">${PayGuardAPI.escapeHtml(l)}</option>`).join('');
    const homeStr = `${u.home_city}, ${u.home_state}`;
    if ([...locSel.options].some(o => o.value === homeStr)) locSel.value = homeStr;

    const devBody = document.getElementById('settingsDevicesBody');
    const devs = data.devices || [];
    devBody.innerHTML = devs.map(d => `
      <tr>
        <td>${PayGuardAPI.escapeHtml(d.device_label)}</td>
        <td>${PayGuardAPI.escapeHtml(d.device_type)}</td>
        <td><span class="badge ${d.is_trusted ? 'badge-low' : 'badge-medium'}">${d.is_trusted ? 'Trusted' : 'Untrusted'}</span></td>
        <td><button class="btn btn-secondary btn-sm toggle-dev" data-id="${d.id}">${d.is_trusted ? 'Revoke' : 'Trust'}</button></td>
      </tr>
    `).join('') || '<tr><td colspan="4" style="color:var(--muted);">No devices</td></tr>';

    document.querySelectorAll('.toggle-dev').forEach(btn => {
      btn.addEventListener('click', async () => {
        try {
          await PayGuardAPI.request('/api/settings', {
            method: 'POST',
            body: JSON.stringify({ action: 'TOGGLE_DEVICE_TRUST', device_id: btn.dataset.id }),
          });
          showMsg('Device trust updated.', false);
          loadSettings();
        } catch (err) {
          showMsg(err.message, true);
        }
      });
    });
  }

  document.getElementById('profileForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await PayGuardAPI.request('/api/settings', {
        method: 'POST',
        body: JSON.stringify({
          action: 'UPDATE_PROFILE',
          full_name: document.getElementById('setFullName').value.trim(),
          home_location: document.getElementById('setHomeLocation').value,
        }),
      });
      showMsg('Profile updated.', false);
    } catch (err) { showMsg(err.message, true); }
  });

  document.getElementById('pinForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await PayGuardAPI.request('/api/settings', {
        method: 'POST',
        body: JSON.stringify({
          action: 'UPDATE_PIN',
          current_password: document.getElementById('pinCurrentPwd').value,
          new_tx_pin: document.getElementById('newTxPin').value.trim(),
        }),
      });
      e.target.reset();
      showMsg('Transaction Security PIN updated.', false);
    } catch (err) { showMsg(err.message, true); }
  });

  document.getElementById('pwdForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await PayGuardAPI.request('/api/settings', {
        method: 'POST',
        body: JSON.stringify({
          action: 'CHANGE_PASSWORD',
          current_password: document.getElementById('curPwd').value,
          new_password: document.getElementById('newPwd').value,
        }),
      });
      e.target.reset();
      showMsg('Password changed successfully.', false);
    } catch (err) { showMsg(err.message, true); }
  });

  loadSettings().catch(err => showMsg(err.message, true));
});
