document.addEventListener('DOMContentLoaded', () => {
  const errEl = document.getElementById('devError');
  const outEl = document.getElementById('devOutput');

  document.getElementById('devSimForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    errEl.classList.add('hidden');
    try {
      const res = await PayGuardAPI.request('/api/dev/simulate-analyze', {
        method: 'POST',
        body: JSON.stringify({
          amount: parseFloat(document.getElementById('devAmount').value),
          tx_type: document.getElementById('devTxType').value,
          simulated_prev_location: document.getElementById('devPrevLoc').value,
          simulated_location: document.getElementById('devCurLoc').value,
          simulated_travel_hours: parseFloat(document.getElementById('devTravelHours').value),
          simulated_hour: parseInt(document.getElementById('devHour').value, 10),
          simulated_device_type: document.getElementById('devDeviceType').value,
          simulated_device_id: document.getElementById('devDeviceId').value.trim(),
          is_vpn_simulated: document.getElementById('devVpn').checked,
        }),
      });
      outEl.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });
});
