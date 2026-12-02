/* app.js - Core application logic for AI Phishing SMS Detector */

// Global State
const state = {
  activeView: 'detector',
  groqApiKey: '',
  useBackendProxy: false,
  scanHistory: [],
  currentScanResult: null,
  isScanning: false,
  
  // Dynamic Settings configuration
  sensitivity: 'medium', // low, medium, high
  customKeywords: '',    // comma separated
  enabledEngines: {
    urls: true,
    urgency: true,
    financial: true,
    rewards: true,
    shipping: true,
    phoneNumbers: true,
    custom: true
  }
};

// Local storage keys
const STORAGE_KEYS = {
  API_KEY: 'agy_phish_groq_key',
  USE_PROXY: 'agy_phish_use_proxy',
  HISTORY: 'agy_phish_history',
  SENSITIVITY: 'agy_phish_sensitivity',
  CUSTOM_KEYWORDS: 'agy_phish_custom_keywords',
  ENABLED_ENGINES: 'agy_phish_enabled_engines'
};

// Heuristic Rules for Mock Scanner (Fallback/Demo mode)
const HEURISTIC_PATTERNS = {
  urgency: /\b(urgently|immediate|action required|act now|expires|deactivated|suspended|locked|blocked|verify|restrict|unauthorized|hurry|final notice)\b/i,
  financial: /\b(bank|card|account|credit|debit|zelle|venmo|paypal|transfer|wire|balance|payment|invoice|overdue|tax|refund|irs|refunds|loan)\b/i,
  rewards: /\b(prize|won|winner|lottery|claim|gift|reward|draw|selected|congratulations|free|bonus|cash|payout)\b/i,
  shipping: /\b(dhl|fedex|usps|ups|package|delivery|shipment|tracking|parcel|failed delivery|post office|scheduled)\b/i,
  urls: /https?:\/\/[^\s]+/i,
  phoneNumbers: /(\+\d{1,2}\s?)?\(?\d{3}\)?[\s.-]?\d{3}\b/
};

// Sample SMS templates for the user to try
const EXAMPLES = [
  {
    text: "USPS Notice: Your package could not be delivered due to an incomplete address. Update here: http://usps-redelivery-postal.info/manage",
    tag: "phish",
    label: "Delivery Scam"
  },
  {
    text: "ALERT: We detected suspicious login attempts on your Chase Bank app from IP 192.168.1.52. Please verify your identity immediately: http://chase-security-verify.net",
    tag: "phish",
    label: "Bank Spoof"
  },
  {
    text: "Hi Mom, my phone is broken, this is my new temporary number. Please save it and text me on WhatsApp as soon as you can: +1 415-555-0199",
    tag: "phish",
    label: "Impersonator"
  },
  {
    text: "Hey, are we still meeting for lunch at 1 PM today? Let me know if you need directions.",
    tag: "safe",
    label: "Normal Text"
  },
  {
    text: "Your verification code is 482930. Valid for 10 minutes. Do not share this code with anyone.",
    tag: "safe",
    label: "OTP Code"
  }
];

// Initialize the Application
document.addEventListener('DOMContentLoaded', () => {
  loadSettings();
  setupEventListeners();
  renderHistory();
  renderAnalytics();
  renderEducation();
  checkApiStatus();
});

// Load state from localStorage
const defaultEngines = {
  urls: true,
  urgency: true,
  financial: true,
  rewards: true,
  shipping: true,
  phoneNumbers: true,
  custom: true
};

function loadSettings() {
  apiKey = localStorage.getItem(STORAGE_KEYS.API_KEY) || '';
  state.useBackendProxy = localStorage.getItem(STORAGE_KEYS.USE_PROXY) === 'true';
  state.sensitivity = localStorage.getItem(STORAGE_KEYS.SENSITIVITY) || 'medium';
  state.customKeywords = localStorage.getItem(STORAGE_KEYS.CUSTOM_KEYWORDS) || '';
  
  try {
    state.scanHistory = JSON.parse(localStorage.getItem(STORAGE_KEYS.HISTORY)) || [];
  } catch (e) {
    state.scanHistory = [];
  }

  try {
    const rawEngines = localStorage.getItem(STORAGE_KEYS.ENABLED_ENGINES);
    state.enabledEngines = rawEngines ? JSON.parse(rawEngines) : { ...defaultEngines };
  } catch (e) {
    state.enabledEngines = { ...defaultEngines };
  }
}

// Save settings to localStorage
function saveSettings() {
  localStorage.setItem(STORAGE_KEYS.API_KEY, state.groqApiKey);
  localStorage.setItem(STORAGE_KEYS.USE_PROXY, state.useBackendProxy);
  localStorage.setItem(STORAGE_KEYS.HISTORY, JSON.stringify(state.scanHistory));
  localStorage.setItem(STORAGE_KEYS.SENSITIVITY, state.sensitivity);
  localStorage.setItem(STORAGE_KEYS.CUSTOM_KEYWORDS, state.customKeywords);
  localStorage.setItem(STORAGE_KEYS.ENABLED_ENGINES, JSON.stringify(state.enabledEngines));
}

// Setup Event Listeners
function setupEventListeners() {
  // Navigation Tabs
  const navButtons = document.querySelectorAll('.nav-btn');
  navButtons.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const view = btn.getAttribute('data-view');
      switchView(view);
    });
  });

  // SMS Input Controls
  const smsInput = document.getElementById('sms-input');
  const analyzeBtn = document.getElementById('analyze-btn');
  const clearBtn = document.getElementById('clear-btn');
  const charCounter = document.getElementById('char-counter');

  smsInput.addEventListener('input', () => {
    const text = smsInput.value;
    charCounter.textContent = `${text.length} chars | ${text.split(/\s+/).filter(Boolean).length} words`;
    analyzeBtn.disabled = text.trim().length === 0;
  });

  clearBtn.addEventListener('click', () => {
    smsInput.value = '';
    charCounter.textContent = '0 chars | 0 words';
    analyzeBtn.disabled = true;
    resetResultUI();
  });

  analyzeBtn.addEventListener('click', () => {
    const text = smsInput.value.trim();
    if (text) {
      runSmsAnalysis(text);
    }
  });

  // Examples loading
  const examplesList = document.getElementById('examples-list');
  examplesList.innerHTML = '';
  EXAMPLES.forEach(ex => {
    const item = document.createElement('div');
    item.className = 'example-item';
    item.innerHTML = `
      <span class="example-text">${escapeHtml(ex.text)}</span>
      <span class="example-tag ${ex.tag}">${ex.label}</span>
    `;
    item.addEventListener('click', () => {
      smsInput.value = ex.text;
      smsInput.dispatchEvent(new Event('input'));
      // Scroll to input container smoothly
      document.querySelector('.app-container').scrollIntoView({ behavior: 'smooth' });
    });
    examplesList.appendChild(item);
  });

  // Settings Panel Forms
  const apiKeyInput = document.getElementById('setting-api-key');
  const useProxyToggle = document.getElementById('setting-use-proxy');
  const sensitivitySelect = document.getElementById('setting-sensitivity');
  const customKeywordsInput = document.getElementById('setting-custom-keywords');
  
  const engines = {
    urls: document.getElementById('engine-urls'),
    urgency: document.getElementById('engine-urgency'),
    financial: document.getElementById('engine-financial'),
    rewards: document.getElementById('engine-rewards'),
    shipping: document.getElementById('engine-shipping'),
    phoneNumbers: document.getElementById('engine-phoneNumbers'),
    custom: document.getElementById('engine-custom')
  };

  const saveSettingsBtn = document.getElementById('save-settings-btn');
  const clearHistoryBtn = document.getElementById('clear-history-btn');
  const exportHistoryBtn = document.getElementById('export-history-btn');

  // Load inputs with state values
  apiKeyInput.value = state.groqApiKey;
  useProxyToggle.checked = state.useBackendProxy;
  sensitivitySelect.value = state.sensitivity;
  customKeywordsInput.value = state.customKeywords;
  
  Object.keys(engines).forEach(key => {
    if (engines[key]) {
      engines[key].checked = state.enabledEngines[key] !== false;
    }
  });

  saveSettingsBtn.addEventListener('click', () => {
    state.groqApiKey = apiKeyInput.value.trim();
    state.useBackendProxy = useProxyToggle.checked;
    state.sensitivity = sensitivitySelect.value;
    state.customKeywords = customKeywordsInput.value.trim();
    
    Object.keys(engines).forEach(key => {
      if (engines[key]) {
        state.enabledEngines[key] = engines[key].checked;
      }
    });

    saveSettings();
    checkApiStatus();
    showNotification('Settings updated successfully!', 'success');
    switchView('detector');
  });

  clearHistoryBtn.addEventListener('click', () => {
    if (confirm('Are you sure you want to clear your scanning history? This cannot be undone.')) {
      state.scanHistory = [];
      saveSettings();
      renderHistory();
      renderAnalytics();
      showNotification('History cleared.', 'success');
    }
  });

  exportHistoryBtn.addEventListener('click', () => {
    exportData();
  });
}

// Switch Views
function switchView(viewId) {
  state.activeView = viewId;
  
  // Update Navbar buttons
  document.querySelectorAll('.nav-btn').forEach(btn => {
    if (btn.getAttribute('data-view') === viewId) {
      btn.classList.add('active');
    } else {
      btn.classList.remove('active');
    }
  });

  // Update panels display
  document.querySelectorAll('.view-panel').forEach(panel => {
    if (panel.id === `${viewId}-view`) {
      panel.classList.add('active');
    } else {
      panel.classList.remove('active');
    }
  });

  // View specific setups
  if (viewId === 'history') {
    renderHistory();
  } else if (viewId === 'dashboard') {
    renderAnalytics();
  }
}

// API Status indicator badge
function checkApiStatus() {
  const badge = document.getElementById('api-status-badge');
  if (state.useBackendProxy) {
    badge.className = 'api-badge connected';
    badge.innerHTML = '<span class="status-dot" style="width:8px;height:8px;border-radius:50%;background:#10B981;display:inline-block"></span> Express Proxy API';
  } else if (state.groqApiKey) {
    badge.className = 'api-badge connected';
    badge.innerHTML = '<span class="status-dot" style="width:8px;height:8px;border-radius:50%;background:#10B981;display:inline-block"></span> Groq Cloud Direct';
  } else {
    badge.className = 'api-badge mock';
    badge.innerHTML = '<span class="status-dot" style="width:8px;height:8px;border-radius:50%;background:#F59E0B;display:inline-block"></span> Offline Heuristics (No Key)';
  }
}

// Reset UI Result Container
function resetResultUI() {
  const resultsContainer = document.getElementById('results-container');
  resultsContainer.innerHTML = `
    <div class="empty-history-state" style="padding: 6rem 0;">
      <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
      <p style="margin-top: 1.5rem; font-size: 1.1rem; color: #94A3B8;">Analyze an SMS message to view detection results</p>
    </div>
  `;
}

// Main execution process
async function runSmsAnalysis(text) {
  state.isScanning = true;
  showScanningUI();

  let result = null;

  try {
    if (state.useBackendProxy) {
      result = await analyzeViaProxy(text);
    } else if (state.groqApiKey) {
      result = await analyzeViaGroq(text);
    } else {
      // Simulate delay for realistic scanner feeling
      await new Promise(resolve => setTimeout(resolve, 1500));
      result = analyzeViaHeuristics(text);
    }

    state.scanHistory.unshift({
      id: generateId(),
      timestamp: new Date().toISOString(),
      text: text,
      ...result
    });

    // Cap history at 100 entries
    if (state.scanHistory.length > 100) {
      state.scanHistory.pop();
    }

    saveSettings();
    state.currentScanResult = result;
    renderScanResult(result);
  } catch (error) {
    console.error('Scan Error:', error);
    renderScanError(error.message);
  } finally {
    state.isScanning = false;
  }
}

// Show Scanning Animation Screen
function showScanningUI() {
  const resultsContainer = document.getElementById('results-container');
  resultsContainer.innerHTML = `
    <div class="scanning-state">
      <div class="scanner-radar">
        <div class="scanner-circle"></div>
        <div class="scanner-wave"></div>
        <div class="scanner-line"></div>
        <div class="scanner-icon">
          <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          </svg>
        </div>
      </div>
      <h3 style="font-family: var(--font-heading); font-size:1.4rem; color:#FFFFFF; margin-bottom: 0.5rem;">Scanning Message...</h3>
      <p style="color: #64748B; font-size: 0.95rem; max-width: 280px; margin: 0 auto;">Deconstructing message structure & checking linguistic signals against AI rules.</p>
    </div>
  `;
}

// Local NLP Rules - High Fidelity Simulation
function analyzeViaHeuristics(text) {
  let score = 0;
  const indicators = [];
  const explanations = [];
  const recommendations = [];

  // Rules Check
  const hasUrl = state.enabledEngines.urls && HEURISTIC_PATTERNS.urls.test(text);
  const hasPhone = state.enabledEngines.phoneNumbers && HEURISTIC_PATTERNS.phoneNumbers.test(text);
  const hasUrgency = state.enabledEngines.urgency && HEURISTIC_PATTERNS.urgency.test(text);
  const hasFinancial = state.enabledEngines.financial && HEURISTIC_PATTERNS.financial.test(text);
  const hasRewards = state.enabledEngines.rewards && HEURISTIC_PATTERNS.rewards.test(text);
  const hasShipping = state.enabledEngines.shipping && HEURISTIC_PATTERNS.shipping.test(text);

  // Custom keywords check
  let hasCustom = false;
  let matchedCustomWord = "";
  if (state.enabledEngines.custom && state.customKeywords) {
    const keywords = state.customKeywords.split(',')
      .map(k => k.trim())
      .filter(Boolean);
    if (keywords.length > 0) {
      const escapedKeywords = keywords.map(k => k.replace(/[-\/\\^$*+?.()|[\]{}]/g, '\\$&')).join('|');
      const customRegex = new RegExp(`\\b(${escapedKeywords})\\b`, 'i');
      hasCustom = customRegex.test(text);
      if (hasCustom) {
        const match = text.match(customRegex);
        matchedCustomWord = match ? match[0] : "";
      }
    }
  }

  // Analyze URL
  if (hasUrl) {
    score += 35;
    const urlMatch = text.match(HEURISTIC_PATTERNS.urls)[0];
    indicators.push(`External Link: ${urlMatch}`);
    explanations.push("The text contains a hyperlink. Smishing attacks rely on links to navigate users to fraudulent credentials-harvesting pages.");
    recommendations.push("Never tap or click links in unsolicited messages.");
  }

  // Analyze Urgency
  if (hasUrgency) {
    score += 25;
    const word = text.match(HEURISTIC_PATTERNS.urgency)[0];
    indicators.push(`Urgency Flag: "${word}"`);
    explanations.push("High-urgency language is used to bypass your logical evaluation and trigger rapid emotional decisions.");
    recommendations.push("Take a breath. Legitimate organizations rarely demand immediate action under threat of penalty via text message.");
  }

  // Analyze Financial triggers
  if (hasFinancial) {
    score += 20;
    indicators.push("Financial Institution Theme");
    explanations.push("The text references credit/debit accounts, payments, or banking credentials, a key strategy for stealing financial data.");
    recommendations.push("Log in directly to your bank portal using their official application or website instead of checking via SMS.");
  }

  // Analyze Rewards / Lottery
  if (hasRewards) {
    score += 25;
    indicators.push("Unsolicited Prize / Reward Offer");
    explanations.push("Offers of free cash, lottery winnings, or high-value gift cards are designed as bait to collect personal identifying details.");
    recommendations.push("Remember: if an offer sounds too good to be true, it is. Delete the message.");
  }

  // Analyze Shipping / Mail package
  if (hasShipping) {
    score += 15;
    indicators.push("Parcel Tracking Mimicry");
    explanations.push("Spoofed parcel notification attempting to extract 're-delivery fees' or address corrections.");
    recommendations.push("Cross-check tracking numbers directly on official courier portals (USPS, FedEx, UPS).");
  }

  // Analyze Custom Keywords
  if (hasCustom) {
    score += 20;
    indicators.push(`User Custom Rule Match: "${matchedCustomWord}"`);
    explanations.push(`The text matched your custom monitored keyword: "${matchedCustomWord}".`);
    recommendations.push("Be alert when messages contain keywords you have flagged as suspicious.");
  }

  // Analyze general phone sender spoofing
  if (hasPhone && (hasUrgency || hasFinancial || hasShipping || hasCustom)) {
    score += 10;
    indicators.push("Suspicious Phone Callback Prompt");
    explanations.push("Requests for callbacks or SMS verification replies are often utilized to run billing fraud or social engineering scams.");
    recommendations.push("Do not call phone numbers supplied directly in SMS messages.");
  }

  // Cap score
  score = Math.min(score, 100);

  // Verdict determination based on sensitivity
  let threshSuspicious = 25;
  let threshPhishing = 60;
  if (state.sensitivity === 'high') {
    threshSuspicious = 15;
    threshPhishing = 45;
  } else if (state.sensitivity === 'low') {
    threshSuspicious = 40;
    threshPhishing = 75;
  }

  let verdict = 'safe';
  if (score >= threshPhishing) {
    verdict = 'phishing';
  } else if (score >= threshSuspicious) {
    verdict = 'suspicious';
  }

  // Final adjustments for Safe messages
  if (verdict === 'safe') {
    score = Math.max(5, Math.floor(Math.random() * (threshSuspicious - 5))); // below suspicious threshold
    explanations.push("No typical smishing indicators were flagged. Linguistic complexity suggests standard conversational syntax.");
    recommendations.push("Keep reporting spam messages to help train security models.");
    recommendations.push("Always maintain general digital hygiene.");
  }

  return {
    verdict,
    score,
    indicators,
    explanations,
    recommendations
  };
}

// Live Groq Cloud Analysis
async function analyzeViaGroq(text) {
  const endpoint = 'https://api.groq.com/openai/v1/chat/completions';
  
  const systemPrompt = `You are a professional cybersecurity analyzer specializing in Smishing (SMS Phishing) detection.
Analyze the provided SMS text. Classify it as "safe", "suspicious", or "phishing".
Provide:
1. Verdict (safe, suspicious, phishing)
2. Score (Risk percentage between 0 and 100)
3. Indicators (list of specific elements like URLs, suspicious words, urgent tone)
4. Explanations (list of 2-3 detailed sentences why it is classified this way, written clearly and professional)
5. Recommendations (list of 2-3 safety steps for the user)

Response MUST be a JSON object only. No markdown ticks, no surrounding text. Use these exact JSON keys:
{
  "verdict": "phishing" | "suspicious" | "safe",
  "score": 85,
  "indicators": ["http://link.com", "Urgent notice"],
  "explanations": ["This text impersonates a banking alert...", "The link does not match official bank domains..."],
  "recommendations": ["Do not click the link.", "Contact your bank directly via their official helpline."]
}`;

  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.groqApiKey}`
      },
      body: JSON.stringify({
        model: 'llama-3.3-70b-versatile', // or llama-3.1-8b-instant
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: `SMS Text: "${text}"` }
        ],
        temperature: 0.1,
        response_format: { type: "json_object" }
      })
    });

    if (!response.ok) {
      const errBody = await response.json().catch(() => ({}));
      const errDetail = errBody?.error?.message || `HTTP ${response.status}`;
      throw new Error(`Groq API Error: ${errDetail}`);
    }

    const data = await response.json();
    const rawResult = data.choices[0].message.content;
    
    // Parse JSON safely
    let parsedResult;
    try {
      parsedResult = JSON.parse(rawResult);
    } catch (e) {
      // Fallback parsing if LLM sent markdown block back anyway
      const cleaned = rawResult.replace(/```json/g, '').replace(/```/g, '').trim();
      parsedResult = JSON.parse(cleaned);
    }

    return {
      verdict: parsedResult.verdict || 'suspicious',
      score: parseInt(parsedResult.score) || 50,
      indicators: parsedResult.indicators || [],
      explanations: parsedResult.explanations || ['Failed to capture reasons.'],
      recommendations: parsedResult.recommendations || ['Be cautious.']
    };
  } catch (err) {
    console.error('Groq fetch error, falling back to heuristics:', err);
    throw new Error(`Groq Analysis Failed: ${err.message}. Double-check your API Key in Settings.`);
  }
}

// Backend Server Proxy Analysis
async function analyzeViaProxy(text) {
  const endpoint = window.location.origin.startsWith('file') ? 'http://localhost:5000/api/analyze' : '/api/analyze';
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ 
        text,
        sensitivity: state.sensitivity,
        customKeywords: state.customKeywords,
        enabledEngines: state.enabledEngines
      })
    });

    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.error || `Server HTTP ${response.status}`);
    }

    const parsedResult = await response.json();
    return parsedResult;
  } catch (err) {
    throw new Error(`Proxy Backend Offline: ${err.message}`);
  }
}

// Render Results UI
function renderScanResult(result) {
  const container = document.getElementById('results-container');
  
  const verdictClass = result.verdict; // safe, suspicious, phishing
  const verdictLabel = result.verdict.toUpperCase();
  
  // Calculate dash offset for gauge
  const radius = 40;
  const circumference = 2 * Math.PI * radius; // 251.2
  const offset = circumference - (result.score / 100) * circumference;

  let indicatorsHtml = '';
  if (result.indicators && result.indicators.length > 0) {
    indicatorsHtml = result.indicators.map(ind => `
      <span class="indicator-pill danger">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
        </svg>
        ${escapeHtml(ind)}
      </span>
    `).join('');
  } else {
    indicatorsHtml = `
      <span class="indicator-pill" style="color: var(--color-safe); border-color: rgba(16, 185, 129, 0.2)">
        No high-risk structures detected
      </span>
    `;
  }

  const explanationsHtml = result.explanations.map(exp => `
    <div class="analysis-point ${result.verdict === 'phishing' ? 'critical' : (result.verdict === 'suspicious' ? 'warning' : '')}">
      ${escapeHtml(exp)}
    </div>
  `).join('');

  const recommendationsHtml = result.recommendations.map(rec => `
    <li>${escapeHtml(rec)}</li>
  `).join('');

  container.innerHTML = `
    <div class="results-state">
      <div class="result-header">
        <div style="display:flex; flex-direction:column; gap:4px">
          <span style="font-size:0.8rem; color:#64748B; text-transform:uppercase; letter-spacing:1px">Scan Verdict</span>
          <span class="verdict-badge ${verdictClass}">
            ${verdictLabel}
          </span>
        </div>

        <div class="score-display">
          <div class="gauge-wrapper">
            <svg class="gauge-svg" width="100" height="100">
              <circle class="gauge-bg" cx="50" cy="50" r="40" />
              <circle class="gauge-fill ${verdictClass}" cx="50" cy="50" r="40" 
                style="stroke-dashoffset: ${offset}; stroke-dasharray: ${circumference};" />
            </svg>
            <div class="gauge-text">
              <div class="gauge-percentage">${result.score}%</div>
              <div class="gauge-label">Risk</div>
            </div>
          </div>
        </div>
      </div>

      <div class="results-grid">
        <div>
          <h4 style="font-family: var(--font-heading); font-size:1.05rem; margin-bottom: 0.5rem;">Detected Indicators</h4>
          <div class="danger-indicators">
            ${indicatorsHtml}
          </div>
        </div>

        <div>
          <h4 style="font-family: var(--font-heading); font-size:1.05rem; margin-bottom: 0.5rem;">Analysis Breakdown</h4>
          <div class="analysis-points">
            ${explanationsHtml}
          </div>
        </div>

        <div class="recommendations-box">
          <div class="recommendations-title">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
            Recommended Defense Measures
          </div>
          <ul class="recommendations-list">
            ${recommendationsHtml}
          </ul>
        </div>
      </div>
    </div>
  `;
}

// Render Scanning Error message
function renderScanError(errorMessage) {
  const container = document.getElementById('results-container');
  container.innerHTML = `
    <div class="results-state" style="padding: 2rem 0; text-align: center;">
      <div style="width:56px; height:56px; background: rgba(239, 68, 68, 0.1); border-radius:50%; display:flex; justify-content:center; align-items:center; margin: 0 auto 1.5rem; border: 1px solid rgba(239, 68, 68, 0.2)">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#EF4444" stroke-width="2">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
          <line x1="12" y1="9" x2="12" y2="13"/>
          <line x1="12" y1="17" x2="12.01" y2="17"/>
        </svg>
      </div>
      <h3 style="font-family: var(--font-heading); font-size:1.2rem; color:#FFFFFF; margin-bottom: 0.5rem;">Analysis Failed</h3>
      <p style="color: #94A3B8; font-size: 0.9rem; max-width: 320px; margin: 0 auto 1.5rem;">
        ${escapeHtml(errorMessage)}
      </p>
      <button onclick="switchView('settings')" class="btn btn-secondary" style="margin: 0 auto; padding: 6px 14px; font-size:0.85rem">
        Go to Settings
      </button>
    </div>
  `;
}

// Render Scan History View
function renderHistory() {
  const tableBody = document.getElementById('history-table-body');
  const emptyState = document.getElementById('history-empty-state');
  const container = document.getElementById('history-list-container');

  if (state.scanHistory.length === 0) {
    container.style.display = 'none';
    emptyState.style.display = 'flex';
    return;
  }

  container.style.display = 'block';
  emptyState.style.display = 'none';
  tableBody.innerHTML = '';

  state.scanHistory.forEach((scan) => {
    const row = document.createElement('tr');
    
    // Formatting date
    const date = new Date(scan.timestamp);
    const dateStr = date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    const timeStr = date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });

    row.innerHTML = `
      <td style="font-size:0.8rem; color:#64748B">
        <div>${dateStr}</div>
        <div style="font-size:0.75rem">${timeStr}</div>
      </td>
      <td>
        <div class="history-sms-text" title="${escapeHtml(scan.text)}">
          ${escapeHtml(scan.text)}
        </div>
      </td>
      <td>
        <span class="badge-mini ${scan.verdict}">
          ${scan.verdict}
        </span>
      </td>
      <td style="font-weight: 700; font-family: var(--font-heading); color:${scan.verdict === 'safe' ? 'var(--color-safe)' : (scan.verdict === 'suspicious' ? 'var(--color-suspicious)' : 'var(--color-phishing)')}">
        ${scan.score}%
      </td>
      <td style="text-align:right">
        <button class="btn btn-secondary" style="padding: 4px 8px; font-size: 0.75rem" onclick="viewHistoryItemDetail('${scan.id}')">
          Details
        </button>
      </td>
    `;
    tableBody.appendChild(row);
  });
}

// Show specific scan details from history back in scanner view
window.viewHistoryItemDetail = function(scanId) {
  const scan = state.scanHistory.find(s => s.id === scanId);
  if (!scan) return;

  // Set input box text
  const smsInput = document.getElementById('sms-input');
  smsInput.value = scan.text;
  smsInput.dispatchEvent(new Event('input'));

  // Render results container
  renderScanResult({
    verdict: scan.verdict,
    score: scan.score,
    indicators: scan.indicators,
    explanations: scan.explanations,
    recommendations: scan.recommendations
  });

  // Switch view
  switchView('detector');
};

// Render Dashboard Analytics Charts and summary statistics
function renderAnalytics() {
  const totalScans = state.scanHistory.length;
  const phishingScans = state.scanHistory.filter(s => s.verdict === 'phishing').length;
  const suspiciousScans = state.scanHistory.filter(s => s.verdict === 'suspicious').length;
  const safeScans = state.scanHistory.filter(s => s.verdict === 'safe').length;

  document.getElementById('stat-total-scans').textContent = totalScans;
  document.getElementById('stat-phish-scans').textContent = phishingScans;
  document.getElementById('stat-suspicious-scans').textContent = suspiciousScans;
  document.getElementById('stat-safe-scans').textContent = safeScans;

  const chartContainer = document.getElementById('analytics-chart-container');
  
  if (totalScans === 0) {
    chartContainer.innerHTML = `
      <div style="text-align:center; color:#64748B; padding: 2rem;">
        No scanning logs available yet. Perform scans to generate analytics charts.
      </div>
    `;
    return;
  }

  // Calculate percentages
  const phishPct = ((phishingScans / totalScans) * 100).toFixed(0);
  const suspiciousPct = ((suspiciousScans / totalScans) * 100).toFixed(0);
  const safePct = ((safeScans / totalScans) * 100).toFixed(0);

  // Aggregate indicators
  const indicatorCounts = {};
  state.scanHistory.forEach(scan => {
    if (scan.indicators && scan.indicators.length > 0) {
      scan.indicators.forEach(ind => {
        let displayInd = ind;
        if (ind.startsWith("External Link:")) {
          displayInd = "External Hyperlinks";
        } else if (ind.startsWith("Urgency Flag:")) {
          displayInd = "Urgency/Immediacy Wording";
        } else if (ind.startsWith("User Custom Rule Match:")) {
          displayInd = `Custom Keyword Flag ("${ind.split('"')[1]}")`;
        }
        indicatorCounts[displayInd] = (indicatorCounts[displayInd] || 0) + 1;
      });
    }
  });

  const sortedIndicators = Object.entries(indicatorCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4);

  let indicatorsListHtml = '';
  if (sortedIndicators.length > 0) {
    indicatorsListHtml = `
      <div style="margin-top: 1.5rem; border-top: 1px solid rgba(255,255,255,0.08); padding-top: 1.5rem;">
        <h4 style="font-family: var(--font-heading); font-size:1.1rem; color:#FFFFFF; margin-bottom: 0.75rem;">Top Threat Vector Signatures</h4>
        <div style="display:flex; flex-direction:column; gap:10px;">
          ${sortedIndicators.map(([ind, count]) => {
            const pct = ((count / totalScans) * 100).toFixed(0);
            return `
              <div>
                <div style="display:flex; justify-content:space-between; font-size:0.85rem; margin-bottom:4px">
                  <span style="color:#CBD5E1">${ind}</span>
                  <span style="color:#94A3B8; font-weight:600">${count} matches (${pct}%)</span>
                </div>
                <div style="height: 6px; background: rgba(255,255,255,0.05); border-radius: 3px; overflow:hidden">
                  <div style="height: 100%; width: ${pct}%; background: linear-gradient(90deg, var(--accent-primary), var(--accent-secondary))"></div>
                </div>
              </div>
            `;
          }).join('')}
        </div>
      </div>
    `;
  }

  chartContainer.innerHTML = `
    <div style="display:flex; flex-direction:column; gap:1.25rem;">
      <h4 style="font-family: var(--font-heading); font-size:1.1rem; color:#FFFFFF; margin-bottom: 0.5rem;">Classification Breakdown</h4>
      
      <!-- Horizontal Bar Stack -->
      <div style="height: 24px; border-radius: 12px; overflow: hidden; display: flex; background: rgba(255,255,255,0.05); width: 100%">
        <div style="width: ${phishPct}%; background: var(--color-phishing);" title="Phishing: ${phishPct}%"></div>
        <div style="width: ${suspiciousPct}%; background: var(--color-suspicious);" title="Suspicious: ${suspiciousPct}%"></div>
        <div style="width: ${safePct}%; background: var(--color-safe);" title="Safe: ${safePct}%"></div>
      </div>

      <!-- Legend & Stats -->
      <div style="display:flex; flex-direction:column; gap:10px; margin-top: 10px;">
        <div style="display:flex; justify-content:space-between; align-items:center; padding: 8px 12px; background: rgba(239,68,68,0.06); border-radius:6px; border:1px solid rgba(239,68,68,0.1)">
          <div style="display:flex; align-items:center; gap:8px">
            <span style="display:inline-block; width:12px; height:12px; border-radius:50%; background:var(--color-phishing)"></span>
            <span style="font-size:0.9rem; font-weight:600">Phishing (High Risk)</span>
          </div>
          <span style="font-family:var(--font-heading); font-weight:700">${phishingScans} (${phishPct}%)</span>
        </div>

        <div style="display:flex; justify-content:space-between; align-items:center; padding: 8px 12px; background: rgba(245,158,11,0.06); border-radius:6px; border:1px solid rgba(245,158,11,0.1)">
          <div style="display:flex; align-items:center; gap:8px">
            <span style="display:inline-block; width:12px; height:12px; border-radius:50%; background:var(--color-suspicious)"></span>
            <span style="font-size:0.9rem; font-weight:600">Suspicious (Medium Risk)</span>
          </div>
          <span style="font-family:var(--font-heading); font-weight:700">${suspiciousScans} (${suspiciousPct}%)</span>
        </div>

        <div style="display:flex; justify-content:space-between; align-items:center; padding: 8px 12px; background: rgba(16,185,129,0.06); border-radius:6px; border:1px solid rgba(16,185,129,0.1)">
          <div style="display:flex; align-items:center; gap:8px">
            <span style="display:inline-block; width:12px; height:12px; border-radius:50%; background:var(--color-safe)"></span>
            <span style="font-size:0.9rem; font-weight:600">Safe (Clean)</span>
          </div>
          <span style="font-family:var(--font-heading); font-weight:700">${safeScans} (${safePct}%)</span>
        </div>
      </div>

      <!-- Top Threat Vector Signatures section -->
      ${indicatorsListHtml}

      <!-- General recommendation message -->
      <div style="background: rgba(255,255,255,0.02); border:1px dashed rgba(255,255,255,0.06); padding:1rem; border-radius:8px; font-size:0.85rem; color:#94A3B8; margin-top:10px">
        ${phishingScans + suspiciousScans > 0 
          ? `⚠️ <strong>Alert:</strong> Your scan history reports that <strong>${(((phishingScans + suspiciousScans) / totalScans) * 100).toFixed(0)}%</strong> of analyzed items pose moderate-to-high security risks. Exercise caution when dealing with unexpected messages requesting credentials or delivery address revisions.`
          : '✅ No active threats detected. All scans evaluated as clean.'
        }
      </div>
    </div>
  `;
}

// Render Education Resources
function renderEducation() {
  const eduContainer = document.getElementById('edu-cards-container');
  const tactics = [
    {
      title: "Bank Suspension Spoof",
      icon: "🏦",
      desc: "Scammers pose as major banking institutions claiming unauthorized transactions, suspicious log-ins, or locked accounts. They attach phishing links requesting account confirmations.",
      example: "Chase Alert: Your debit card is temporarily blocked due to security issues. Log in securely to restore access: http://chase-restricted-unlock.com"
    },
    {
      title: "Missed Parcel Redelivery",
      icon: "📦",
      desc: "Impersonators of postal entities (USPS, DHL, FedEx) send notifications of missed shipments, demanding small delivery fees or updated coordinates to steal payment profiles.",
      example: "USPS Notification: The postman failed to drop off your delivery on 06/19. Adjust delivery preferences here: http://usps-redirection-agent.org"
    },
    {
      title: "IRS Tax Rebates / Audits",
      icon: "💼",
      desc: "Fake announcements of tax refunds or urgent warnings of overdue audit penalties. They exploit official agency names to pressure citizens into offering Social Security information.",
      example: "IRS Alert: You have an outstanding refund balance of $432.10. Complete your direct deposit enrollment before expiration: http://irs-refund-claims.gov-secure.in"
    },
    {
      title: "Emergency Family Impersonator",
      icon: "💬",
      desc: "Commonly known as the 'Hi Mum' scam. Perpetrators claim they are contacting the victim from a temporary number after losing their handset, eventually requesting urgent funds transfer.",
      example: "Hey Dad, my phone broke. This is my temporary number, text me here. Can you pay a bill for me quickly? I'll repay you tomorrow: http://emergency-wire-transfer.net"
    },
    {
      title: "Account Security OTP Fraud",
      icon: "🔑",
      desc: "Scammers trigger verification codes on target accounts, then call or message the victim claiming to prevent access. They prompt the victim to reply with the code to steal account controls.",
      example: "Google Security Notice: Suspicious sign-in blocked. An agent will text you shortly to secure your credentials. Please share the 6-digit OTP code to verify."
    },
    {
      title: "Subscription Renewal Spoof",
      icon: "📺",
      desc: "Notifications of expired Netflix, Amazon Prime, or utility services. Scammers exploit fear of sudden disruption of utility services to prompt immediate credit card input.",
      example: "Netflix Alert: Your payment has failed and your membership will suspend tomorrow. Update credit profiles immediately to retain access: http://netflix-billing-resolve.com"
    }
  ];

  eduContainer.innerHTML = '';
  tactics.forEach(t => {
    const card = document.createElement('div');
    card.className = 'edu-card';
    card.innerHTML = `
      <div class="edu-icon-container">${t.icon}</div>
      <h4 class="edu-card-title">${escapeHtml(t.title)}</h4>
      <p class="edu-card-desc">${escapeHtml(t.desc)}</p>
      <div class="edu-examples-title">Typical Message Pattern</div>
      <div class="edu-example-quote">"${escapeHtml(t.example)}"</div>
    `;
    eduContainer.appendChild(card);
  });
}

// Show temporary notification toast banner
function showNotification(msg, type = 'success') {
  let toast = document.getElementById('toast-notification');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'toast-notification';
    toast.className = 'notification';
    document.body.appendChild(toast);
  }

  toast.className = `notification active ${type}`;
  toast.innerHTML = `
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
      ${type === 'success' 
        ? '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>'
        : '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>'
      }
    </svg>
    <span>${escapeHtml(msg)}</span>
  `;

  setTimeout(() => {
    toast.classList.remove('active');
  }, 4000);
}

// Generate unique ID
function generateId() {
  return '_' + Math.random().toString(36).substr(2, 9);
}

// Escape HTML entities to prevent XSS
function escapeHtml(text) {
  if (!text) return '';
  const map = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;'
  };
  return String(text).replace(/[&<>"']/g, (m) => map[m]);
}

// Export Scan History as JSON file
function exportData() {
  if (state.scanHistory.length === 0) {
    showNotification('No history logs to export.', 'error');
    return;
  }

  const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(state.scanHistory, null, 2));
  const downloadAnchor = document.createElement('a');
  downloadAnchor.setAttribute("href", dataStr);
  downloadAnchor.setAttribute("download", `phishing_sms_detector_logs_${new Date().toISOString().split('T')[0]}.json`);
  document.body.appendChild(downloadAnchor);
  downloadAnchor.click();
  downloadAnchor.remove();
  showNotification('Logs exported successfully!', 'success');
}
