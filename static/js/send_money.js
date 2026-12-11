document.addEventListener('DOMContentLoaded', async () => {
  const benSelect = document.getElementById('beneficiary_id');
  const recName = document.getElementById('receiver_name');
  const recUpi = document.getElementById('receiver_upi');
  const amountInput = document.getElementById('amount');
  const txTypeSelect = document.getElementById('tx_type');
  const sendError = document.getElementById('sendError');
  const sendSuccess = document.getElementById('sendSuccess');
  const confirmBtn = document.getElementById('confirmBtn');
  const analyzeBtn = document.getElementById('analyzeBtn');

  let beneficiariesCache = [];
  let activeIdempotencyKey = null;
  let activeAnalysisId = null;
  let activeChallengeId = null;
  let activeChallengeType = null;

  // Persistent application-specific random device identifier (non-invasive, stored in localStorage)
  function getOrCreateAppDeviceId() {
    const storageKey = 'payguardx_device_id';
    let id = localStorage.getItem(storageKey);
    if (id && /^[a-zA-Z0-9_-]{16,64}$/.test(id)) {
      return id;
    }
    if (window.crypto && crypto.randomUUID) {
      id = crypto.randomUUID().replace(/-/g, '');
    } else if (window.crypto && crypto.getRandomValues) {
      const arr = new Uint8Array(16);
      crypto.getRandomValues(arr);
      id = Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
    } else {
      id = `pgxdev_${Date.now()}_${Math.random().toString(36).slice(2, 12)}`;
    }
    localStorage.setItem(storageKey, id);
    return id;
  }

  function collectDeviceMetadata() {
    const ua = navigator.userAgent || '';
    const isMobileHint = (navigator.userAgentData && navigator.userAgentData.mobile)
      || /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
    let deviceType = 'DESKTOP';
    if (isMobileHint) {
      deviceType = 'MOBILE';
    } else if (/Macintosh|Windows|Linux/i.test(ua) && window.screen && window.screen.width <= 1600) {
      deviceType = 'LAPTOP';
    }

    let browser = 'Browser';
    if (/Edg\//i.test(ua)) browser = 'Edge';
    else if (/Chrome\//i.test(ua)) browser = 'Chrome';
    else if (/Firefox\//i.test(ua)) browser = 'Firefox';
    else if (/Safari\//i.test(ua)) browser = 'Safari';

    let osName = 'OS';
    if (/Windows/i.test(ua)) osName = 'Windows';
    else if (/Android/i.test(ua)) osName = 'Android';
    else if (/iPhone|iPad|iOS/i.test(ua)) osName = 'iOS';
    else if (/Mac OS/i.test(ua)) osName = 'macOS';
    else if (/Linux/i.test(ua)) osName = 'Linux';

    const osBrowser = `${browser} on ${osName}`;
    return {
      device_id: getOrCreateAppDeviceId(),
      device_type: deviceType,
      os_browser: osBrowser,
      device_label: `${deviceType.charAt(0) + deviceType.slice(1).toLowerCase()} (${osBrowser})`,
    };
  }

  function collectBrowserGps() {
    return new Promise((resolve) => {
      if (!('geolocation' in navigator)) {
        resolve({ status: 'UNSUPPORTED' });
        return;
      }
      navigator.geolocation.getCurrentPosition(
        (pos) => {
          resolve({
            status: 'GRANTED',
            latitude: pos.coords.latitude,
            longitude: pos.coords.longitude,
            accuracy: pos.coords.accuracy,
            collected_at_iso: new Date(pos.timestamp || Date.now()).toISOString(),
          });
        },
        (err) => {
          let status = 'UNAVAILABLE';
          if (err && err.code === 1) status = 'DENIED';
          else if (err && err.code === 3) status = 'TIMEOUT';
          resolve({ status });
        },
        { enableHighAccuracy: true, timeout: 8000, maximumAge: 60000 }
      );
    });
  }

  function invalidateSnapshot() {
    activeAnalysisId = null;
    confirmBtn.classList.add('hidden');
  }

  // Load saved beneficiaries only
  try {
    const benData = await PayGuardAPI.request('/api/beneficiaries');
    beneficiariesCache = benData.beneficiaries || [];
    beneficiariesCache.forEach(b => {
      const opt = document.createElement('option');
      opt.value = b.id;
      opt.textContent = `${b.name} (${b.upi_id}) · ${b.trust_status}`;
      benSelect.appendChild(opt);
    });
  } catch (err) {
    sendError.textContent = err.message;
    sendError.classList.remove('hidden');
  }

  benSelect.addEventListener('change', () => {
    invalidateSnapshot();
    const ben = beneficiariesCache.find(b => String(b.id) === benSelect.value);
    if (ben) {
      recName.value = ben.name;
      recUpi.value = ben.upi_id;
      recName.readOnly = true;
      recUpi.readOnly = true;
      txTypeSelect.value = ben.beneficiary_type === 'MERCHANT' ? 'PAYMENT' : 'TRANSFER';
    } else {
      recName.readOnly = false;
      recUpi.readOnly = false;
    }
  });

  [recName, recUpi, amountInput, txTypeSelect].forEach(el => {
    el.addEventListener('input', invalidateSnapshot);
    el.addEventListener('change', invalidateSnapshot);
  });

  function buildPaymentDetails() {
    return {
      beneficiary_id: benSelect.value || null,
      receiver_name: recName.value.trim(),
      receiver_upi: recUpi.value.trim(),
      amount: parseFloat(amountInput.value),
      tx_type: txTypeSelect.value,
    };
  }

  function renderAnalysis(analysis) {
    document.getElementById('analysisPlaceholder').classList.add('hidden');
    document.getElementById('analysisPanel').classList.remove('hidden');

    const ctx = analysis.context_status || {};
    const pills = [];
    if (ctx.location_status === 'GPS_GRANTED' || ctx.location_status === 'POOR_ACCURACY') {
      pills.push(`📍 Location detected: ${ctx.location_label}`);
    } else {
      pills.push(`📍 Location unavailable (${String(ctx.location_status || 'UNAVAILABLE').toLowerCase()})`);
    }
    pills.push(ctx.device_status === 'NEW_DEVICE' ? `💻 New device: ${ctx.device_label}` : `💻 Device recognized: ${ctx.device_label}`);
    pills.push(`📊 Account history retrieved (${ctx.history_tx_count ?? 0} prior completed tx)`);
    document.getElementById('contextStatusPills').innerHTML = pills
      .map(p => `<span class="ctx-pill">${PayGuardAPI.escapeHtml(p)}</span>`).join('');

    const badge = document.getElementById('resRiskBadge');
    badge.textContent = analysis.risk_level;
    badge.className = `badge ${PayGuardAPI.riskBadgeClass(analysis.risk_level)}`;

    document.getElementById('resActionText').textContent = `Recommended Action: ${analysis.recommended_action}`;
    document.getElementById('resRiskScore').textContent = analysis.final_risk_score;
    document.getElementById('resSummary').textContent = analysis.summary;

    const bar = document.getElementById('resRiskBar');
    bar.style.width = `${Math.min(100, analysis.final_risk_score)}%`;
    bar.style.background = analysis.final_risk_score <= 29 ? '#10b981' : (analysis.final_risk_score <= 59 ? '#f59e0b' : '#ef4444');

    const xgb = analysis.xgboost_fraud_signal;
    const iso = analysis.isolation_forest_anomaly;
    document.getElementById('resXgbProb').textContent = `${xgb.calibrated_percent}%`;
    document.getElementById('resXgbNote').textContent = xgb.note;
    document.getElementById('resIsoScore').textContent = `${iso.normalized_score_0_100}/100`;
    document.getElementById('resIsoBand').textContent = iso.percentile_band;

    const c = analysis.component_scores;
    document.getElementById('cMl').textContent = c.ml_pattern;
    document.getElementById('cBeh').textContent = c.behaviour;
    document.getElementById('cLoc').textContent = c.location_device;
    document.getElementById('cVel').textContent = c.velocity;
    document.getElementById('cBen').textContent = c.beneficiary;

    document.getElementById('resFactors').innerHTML = (analysis.detected_risk_factors || [])
      .map(r => `<li style="margin-bottom:0.3rem;">${PayGuardAPI.escapeHtml(r)}</li>`).join('');
  }

  document.getElementById('sendMoneyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    sendError.classList.add('hidden');
    sendSuccess.classList.add('hidden');

    const details = buildPaymentDetails();
    if (!details.receiver_name || !details.receiver_upi || !(details.amount > 0)) {
      sendError.textContent = 'Please enter recipient details and a valid amount.';
      sendError.classList.remove('hidden');
      return;
    }

    analyzeBtn.disabled = true;
    analyzeBtn.textContent = 'Collecting context & analyzing...';
    try {
      const gps = await collectBrowserGps();
      const device = collectDeviceMetadata();

      const res = await PayGuardAPI.request('/api/transactions/analyze', {
        method: 'POST',
        body: JSON.stringify(Object.assign(details, { gps, device })),
      });
      renderAnalysis(res.analysis);
      activeAnalysisId = res.analysis_id;
      activeIdempotencyKey = (crypto.randomUUID ? crypto.randomUUID() : `idem_${Date.now()}_${Math.random()}`);
      confirmBtn.classList.remove('hidden');
    } catch (err) {
      sendError.textContent = err.message;
      sendError.classList.remove('hidden');
      invalidateSnapshot();
    } finally {
      analyzeBtn.disabled = false;
      analyzeBtn.textContent = 'Analyze Transaction';
    }
  });

  confirmBtn.addEventListener('click', async () => {
    sendError.classList.add('hidden');
    sendSuccess.classList.add('hidden');
    if (!activeAnalysisId) {
      sendError.textContent = 'Please analyze the transaction first.';
      sendError.classList.remove('hidden');
      return;
    }
    confirmBtn.disabled = true;
    try {
      const payload = Object.assign(buildPaymentDetails(), {
        idempotency_key: activeIdempotencyKey,
        analysis_id: activeAnalysisId,
      });
      const res = await PayGuardAPI.request('/api/transactions/confirm', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (res.analysis) renderAnalysis(res.analysis);

      if (res.verification_required) {
        activeChallengeId = res.challenge_id;
        activeChallengeType = res.challenge_type;
        const modal = document.getElementById('verifyModal');
        const pwdGroup = document.getElementById('verifyPwdGroup');
        const desc = document.getElementById('verifyModalDesc');
        document.getElementById('verifyError').classList.add('hidden');
        document.getElementById('verifyPinInput').value = '';
        document.getElementById('verifyPwdInput').value = '';

        if (activeChallengeType === 'STRONG_VERIFICATION' || activeChallengeType === 'MANUAL_REVIEW') {
          pwdGroup.classList.remove('hidden');
          document.getElementById('verifyPwdInput').required = true;
          desc.textContent = `Risk Level: ${res.transaction.risk_level} (${res.transaction.risk_score}/100). Strong verification requires both your Security PIN and Account Password.`;
        } else {
          pwdGroup.classList.add('hidden');
          document.getElementById('verifyPwdInput').required = false;
          desc.textContent = `Risk Level: ${res.transaction.risk_level} (${res.transaction.risk_score}/100). Enter your Transaction Security PIN to approve this simulated transfer.`;
        }
        modal.classList.add('open');
      } else {
        sendSuccess.textContent = `Simulated transaction ${res.transaction.tx_reference} completed! New Balance: ${PayGuardAPI.formatINR(res.transaction.new_balance_orig)}`;
        sendSuccess.classList.remove('hidden');
        invalidateSnapshot();
        const tb = document.getElementById('topbarBalance');
        if (tb) tb.textContent = `Balance: ${PayGuardAPI.formatINR(res.transaction.new_balance_orig)}`;
      }
    } catch (err) {
      sendError.textContent = err.message;
      sendError.classList.remove('hidden');
    } finally {
      confirmBtn.disabled = false;
    }
  });

  document.getElementById('verifyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const verr = document.getElementById('verifyError');
    verr.classList.add('hidden');
    try {
      const res = await PayGuardAPI.request('/api/transactions/verify-otp', {
        method: 'POST',
        body: JSON.stringify({
          challenge_id: activeChallengeId,
          action: 'VERIFY',
          otp_or_pin: document.getElementById('verifyPinInput').value.trim(),
          account_password: document.getElementById('verifyPwdInput').value,
        }),
      });
      document.getElementById('verifyModal').classList.remove('open');
      sendSuccess.textContent = `${res.message} Ref: ${res.transaction.tx_reference}. New Balance: ${PayGuardAPI.formatINR(res.new_balance)}`;
      sendSuccess.classList.remove('hidden');
      invalidateSnapshot();
      const tb = document.getElementById('topbarBalance');
      if (tb) tb.textContent = `Balance: ${PayGuardAPI.formatINR(res.new_balance)}`;
    } catch (err) {
      verr.textContent = err.message;
      verr.classList.remove('hidden');
      if (err.status === 403 || err.status === 410) {
        setTimeout(() => document.getElementById('verifyModal').classList.remove('open'), 1800);
      }
    }
  });

  document.getElementById('verifyCancelBtn').addEventListener('click', async () => {
    try {
      await PayGuardAPI.request('/api/transactions/verify-otp', {
        method: 'POST',
        body: JSON.stringify({ challenge_id: activeChallengeId, action: 'CANCEL' }),
      });
    } finally {
      document.getElementById('verifyModal').classList.remove('open');
      sendError.textContent = 'Transaction cancelled and marked as BLOCKED.';
      sendError.classList.remove('hidden');
      invalidateSnapshot();
    }
  });
});
