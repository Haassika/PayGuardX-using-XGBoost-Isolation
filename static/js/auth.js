document.addEventListener('DOMContentLoaded', () => {
  const msgEl = document.getElementById('authMessage');
  const showError = (text) => {
    msgEl.textContent = text;
    msgEl.classList.remove('hidden');
  };

  const loginForm = document.getElementById('loginForm');
  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      msgEl.classList.add('hidden');
      const btn = document.getElementById('loginSubmit');
      btn.disabled = true;
      try {
        await PayGuardAPI.request('/api/login', {
          method: 'POST',
          body: JSON.stringify({
            identifier: document.getElementById('identifier').value.trim(),
            password: document.getElementById('password').value,
          }),
        });
        window.location.href = '/dashboard';
      } catch (err) {
        showError(err.message);
      } finally {
        btn.disabled = false;
      }
    });
  }

  const regForm = document.getElementById('registerForm');
  if (regForm) {
    regForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      msgEl.classList.add('hidden');
      const btn = document.getElementById('registerSubmit');
      btn.disabled = true;
      try {
        await PayGuardAPI.request('/api/register', {
          method: 'POST',
          body: JSON.stringify({
            full_name: document.getElementById('full_name').value.trim(),
            phone_number: document.getElementById('phone_number').value.trim(),
            email: document.getElementById('email').value.trim(),
            upi_id: document.getElementById('upi_id').value.trim(),
            home_location: document.getElementById('home_location').value,
            password: document.getElementById('password').value,
            tx_pin: document.getElementById('tx_pin').value.trim(),
          }),
        });
        window.location.href = '/dashboard';
      } catch (err) {
        showError(err.message);
      } finally {
        btn.disabled = false;
      }
    });
  }
});
