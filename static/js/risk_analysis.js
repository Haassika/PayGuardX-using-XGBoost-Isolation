document.addEventListener('DOMContentLoaded', async () => {
  let breakdownChart = null;
  let allTx = [];

  const txSelect = document.getElementById('txSelect');
  const urlParams = new URLSearchParams(window.location.search);
  const preselectId = urlParams.get('tx');

  function renderTx(t) {
    if (!t) return;
    document.getElementById('raRiskScore').textContent = `${t.risk_score}/100`;
    const badge = document.getElementById('raRiskBadge');
    badge.textContent = `${t.risk_level} · ${t.recommended_action}`;
    badge.className = `badge ${PayGuardAPI.riskBadgeClass(t.risk_level)}`;

    const exp = t.explanation || {};
    const xgb = exp.xgboost_fraud_signal || {};
    const iso = exp.isolation_forest_anomaly || {};
    document.getElementById('raXgbProb').textContent = `${((t.xgb_fraud_prob || 0) * 100).toFixed(2)}%`;
    document.getElementById('raXgbNote').textContent = xgb.note || 'PaySim model output';
    document.getElementById('raIsoScore').textContent = `${t.iso_anomaly_score}/100`;
    document.getElementById('raIsoBand').textContent = iso.percentile_band || 'Anomaly score';

    document.getElementById('raSummary').textContent = exp.summary || '';
    document.getElementById('raFactors').innerHTML = (exp.detected_risk_factors || [])
      .map(f => `<li style="margin-bottom:0.35rem;">${PayGuardAPI.escapeHtml(f)}</li>`).join('');

    const comp = exp.component_scores || {
      ml_pattern: 0,
      behaviour: t.behaviour_score,
      location_device: t.location_device_score,
      beneficiary: t.beneficiary_score,
      velocity: t.velocity_score,
    };

    const ctx = document.getElementById('raBreakdownChart').getContext('2d');
    if (breakdownChart) breakdownChart.destroy();
    breakdownChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: ['ML Pattern (max 35)', 'Behaviour (max 20)', 'Location/Device (max 20)', 'Velocity (max 15)', 'Beneficiary (max 10)'],
        datasets: [{
          label: 'Risk Points',
          data: [comp.ml_pattern, comp.behaviour, comp.location_device, comp.velocity, comp.beneficiary],
          backgroundColor: ['#7c3aed', '#8b5cf6', '#0ea5e9', '#f59e0b', '#10b981'],
        }]
      },
      options: { indexAxis: 'y', responsive: true, scales: { x: { beginAtZero: true, max: 35 } } }
    });
  }

  try {
    const [txRes, metricsRes] = await Promise.all([
      PayGuardAPI.request('/api/transactions'),
      PayGuardAPI.request('/api/model/metrics'),
    ]);
    allTx = txRes.transactions || [];
    if (!allTx.length) {
      txSelect.innerHTML = '<option value="">No transactions yet — send money first</option>';
    } else {
      txSelect.innerHTML = allTx.map(t =>
        `<option value="${t.id}">${PayGuardAPI.escapeHtml(t.tx_reference)} · ${PayGuardAPI.escapeHtml(t.receiver_name)} · ${PayGuardAPI.formatINR(t.amount)} (${t.risk_score}/100)</option>`
      ).join('');
      const selected = allTx.find(t => String(t.id) === preselectId) || allTx[0];
      txSelect.value = String(selected.id);
      renderTx(selected);
    }

    txSelect.addEventListener('change', () => {
      const found = allTx.find(t => String(t.id) === txSelect.value);
      renderTx(found);
    });

    const xm = metricsRes.metrics.xgboost.test_calibrated_optimal_threshold;
    const im = metricsRes.metrics.isolation_forest.test_evaluation;
    document.getElementById('modelMetricsGrid').innerHTML = `
      <div class="card"><p class="card-title">XGBoost PR-AUC / ROC-AUC</p><p class="kpi-value">${xm.pr_auc} / ${xm.roc_auc}</p><p class="kpi-sub">F1: ${xm.f1_score}</p></div>
      <div class="card"><p class="card-title">XGBoost Precision / Recall</p><p class="kpi-value">${xm.precision} / ${xm.recall}</p><p class="kpi-sub">FPR: ${xm.false_positive_rate} · FNR: ${xm.false_negative_rate}</p></div>
      <div class="card"><p class="card-title">XGBoost Confusion Matrix</p><p class="kpi-value" style="font-size:1.1rem;">TN ${xm.confusion_matrix.tn} · FP ${xm.confusion_matrix.fp}<br>FN ${xm.confusion_matrix.fn} · TP ${xm.confusion_matrix.tp}</p></div>
      <div class="card"><p class="card-title">Isolation Forest (p99)</p><p class="kpi-value">ROC ${im.roc_auc}</p><p class="kpi-sub">PR-AUC: ${im.pr_auc} · FPR: ${im.false_positive_rate}</p></div>
    `;
  } catch (err) {
    txSelect.innerHTML = `<option>${PayGuardAPI.escapeHtml(err.message)}</option>`;
  }
});
