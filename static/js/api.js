// Shared Fetch API helper with automatic CSRF header injection and INR formatting

const PayGuardAPI = {
  getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') : '';
  },

  setCsrfToken(token) {
    if (!token) return;
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) meta.setAttribute('content', token);
  },

  async request(url, options = {}) {
    const headers = Object.assign(
      { 'Content-Type': 'application/json' },
      options.headers || {}
    );
    const method = (options.method || 'GET').toUpperCase();
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      headers['X-CSRF-Token'] = this.getCsrfToken();
    }

    const res = await fetch(url, Object.assign({}, options, {
      method,
      headers,
      credentials: 'same-origin',
    }));

    let data = {};
    try {
      data = await res.json();
    } catch (_) {
      data = {};
    }
    if (data.csrf_token) this.setCsrfToken(data.csrf_token);
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    return data;
  },

  formatINR(value) {
    return new Intl.NumberFormat('en-IN', {
      style: 'currency',
      currency: 'INR',
      maximumFractionDigits: 2,
    }).format(Number(value || 0));
  },

  riskBadgeClass(level) {
    if (!level) return 'badge-brand';
    if (level.includes('LOW')) return 'badge-low';
    if (level.includes('MEDIUM')) return 'badge-medium';
    if (level.includes('VERY HIGH')) return 'badge-critical';
    return 'badge-high';
  },

  statusBadgeClass(status) {
    if (status === 'SUCCESS') return 'badge-success';
    if (status === 'PENDING_VERIFICATION' || status === 'UNDER_REVIEW') return 'badge-pending';
    return 'badge-blocked';
  },

  escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }
};

document.addEventListener('DOMContentLoaded', () => {
  const logoutBtn = document.getElementById('logoutBtn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      try {
        await PayGuardAPI.request('/api/logout', { method: 'POST', body: '{}' });
      } finally {
        window.location.href = '/login';
      }
    });
  }
});
