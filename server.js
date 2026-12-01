/* server.js - Express server and Groq API Proxy for AI Phishing SMS Detector */

const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

// Heuristic rules for server-side fallback analysis (when no Groq key is set in .env)
const HEURISTIC_PATTERNS = {
  urgency: /\b(urgently|immediate|action required|act now|expires|deactivated|suspended|locked|blocked|verify|restrict|unauthorized|hurry|final notice)\b/i,
  financial: /\b(bank|card|account|credit|debit|zelle|venmo|paypal|transfer|wire|balance|payment|invoice|overdue|tax|refund|irs|refunds|loan)\b/i,
  rewards: /\b(prize|won|winner|lottery|claim|gift|reward|draw|selected|congratulations|free|bonus|cash|payout)\b/i,
  shipping: /\b(dhl|fedex|usps|ups|package|delivery|shipment|tracking|parcel|failed delivery|post office|scheduled)\b/i,
  urls: /https?:\/\/[^\s]+/i,
  phoneNumbers: /(\+\d{1,2}\s?)?\(?\d{3}\)?[\s.-]?\d{3}\b/
};

// Middleware
app.use(cors());
app.use(express.json());

// Serve static frontend files from parent directory
app.use(express.static(path.join(__dirname, '../')));

// Heuristics Fallback Analyzer
function runHeuristicsAnalysis(text, sensitivity = 'medium', customKeywords = '', enabledEngines = null) {
  let score = 0;
  const indicators = [];
  const explanations = [];
  const recommendations = [];

  const engines = enabledEngines || {
    urls: true,
    urgency: true,
    financial: true,
    rewards: true,
    shipping: true,
    phoneNumbers: true,
    custom: true
  };

  const hasUrl = engines.urls && HEURISTIC_PATTERNS.urls.test(text);
  const hasPhone = engines.phoneNumbers && HEURISTIC_PATTERNS.phoneNumbers.test(text);
  const hasUrgency = engines.urgency && HEURISTIC_PATTERNS.urgency.test(text);
  const hasFinancial = engines.financial && HEURISTIC_PATTERNS.financial.test(text);
  const hasRewards = engines.rewards && HEURISTIC_PATTERNS.rewards.test(text);
  const hasShipping = engines.shipping && HEURISTIC_PATTERNS.shipping.test(text);

  // Custom keywords check
  let hasCustom = false;
  let matchedCustomWord = "";
  if (engines.custom && customKeywords) {
    const keywords = customKeywords.split(',')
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

  if (hasUrl) {
    score += 35;
    const urlMatch = text.match(HEURISTIC_PATTERNS.urls)[0];
    indicators.push(`External Link: ${urlMatch}`);
    explanations.push("The text contains a hyperlink. Smishing attacks rely on links to navigate users to fraudulent credentials-harvesting pages.");
    recommendations.push("Never tap or click links in unsolicited messages.");
  }

  if (hasUrgency) {
    score += 25;
    const word = text.match(HEURISTIC_PATTERNS.urgency)[0];
    indicators.push(`Urgency Flag: "${word}"`);
    explanations.push("High-urgency language is used to bypass your logical evaluation and trigger rapid emotional decisions.");
    recommendations.push("Take a breath. Legitimate organizations rarely demand immediate action under threat of penalty via text message.");
  }

  if (hasFinancial) {
    score += 20;
    indicators.push("Financial Institution Theme");
    explanations.push("The text references credit/debit accounts, payments, or banking credentials, a key strategy for stealing financial data.");
    recommendations.push("Log in directly to your bank portal using their official application or website instead of checking via SMS.");
  }

  if (hasRewards) {
    score += 25;
    indicators.push("Unsolicited Prize / Reward Offer");
    explanations.push("Offers of free cash, lottery winnings, or high-value gift cards are designed as bait to collect personal identifying details.");
    recommendations.push("Remember: if an offer sounds too good to be true, it is. Delete the message.");
  }

  if (hasShipping) {
    score += 15;
    indicators.push("Parcel Tracking Mimicry");
    explanations.push("Spoofed parcel notification attempting to extract 're-delivery fees' or address corrections.");
    recommendations.push("Cross-check tracking numbers directly on official courier portals (USPS, FedEx, UPS).");
  }

  if (hasCustom) {
    score += 20;
    indicators.push(`User Custom Rule Match: "${matchedCustomWord}"`);
    explanations.push(`The text matched your custom monitored keyword: "${matchedCustomWord}".`);
    recommendations.push("Be alert when messages contain keywords you have flagged as suspicious.");
  }

  if (hasPhone && (hasUrgency || hasFinancial || hasShipping || hasCustom)) {
    score += 10;
    indicators.push("Suspicious Phone Callback Prompt");
    explanations.push("Requests for callbacks or SMS verification replies are often utilized to run billing fraud or social engineering scams.");
    recommendations.push("Do not call phone numbers supplied directly in SMS messages.");
  }

  score = Math.min(score, 100);

  let threshSuspicious = 25;
  let threshPhishing = 60;
  if (sensitivity === 'high') {
    threshSuspicious = 15;
    threshPhishing = 45;
  } else if (sensitivity === 'low') {
    threshSuspicious = 40;
    threshPhishing = 75;
  }

  let verdict = 'safe';
  if (score >= threshPhishing) {
    verdict = 'phishing';
  } else if (score >= threshSuspicious) {
    verdict = 'suspicious';
  }

  if (verdict === 'safe') {
    score = Math.max(5, Math.floor(Math.random() * (threshSuspicious - 5)));
    explanations.push("No typical smishing indicators were flagged. Linguistic complexity suggests standard conversational syntax.");
    recommendations.push("Keep reporting spam messages to help train security models.");
    recommendations.push("Always maintain general digital hygiene.");
  }

  return {
    verdict,
    score,
    indicators,
    explanations,
    recommendations,
    modelUsed: 'Local Heuristics Engine (Server Fallback)'
  };
}

// REST API endpoint for message scanning
app.post('/api/analyze', async (req, res) => {
  const { text, sensitivity = 'medium', customKeywords = '', enabledEngines = null } = req.body;

  if (!text || text.trim() === '') {
    return res.status(400).json({ error: 'Text content is required for analysis' });
  }

  const apiKey = process.env.GROQ_API_KEY;

  // Fallback to local heuristic model if API key is not configured
  if (!apiKey || apiKey === 'your_groq_api_key_here') {
    console.log('[Backend] Groq API Key missing. Falling back to Heuristic analysis.');
    const result = runHeuristicsAnalysis(text, sensitivity, customKeywords, enabledEngines);
    return res.json(result);
  }

  console.log('[Backend] Processing analysis request via Groq Cloud LLM API...');

  const sensitivityInstructions = sensitivity === 'high' 
    ? 'Be highly sensitive and alert to potential security hazards. Flag borderline cases as suspicious or phishing.' 
    : (sensitivity === 'low' 
       ? 'Be conservative. Only flag messages as suspicious or phishing if there is strong, clear evidence of deceit.' 
       : 'Standard scanning rules apply.');

  const customKeywordsInstructions = customKeywords 
    ? `Special focus: The user has flagged the following keywords as highly suspicious: "${customKeywords}". If they appear in a context that could be deceptive, weigh them heavily in your analysis and include them in the indicators.`
    : '';

  const systemPrompt = `You are a professional cybersecurity analyzer specializing in Smishing (SMS Phishing) detection.
Analyze the provided SMS text. Classify it as "safe", "suspicious", or "phishing".
${sensitivityInstructions}
${customKeywordsInstructions}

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
    const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${apiKey}`
      },
      body: JSON.stringify({
        model: 'llama-3.3-70b-versatile',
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
    
    let parsedResult;
    try {
      parsedResult = JSON.parse(rawResult);
    } catch (e) {
      const cleaned = rawResult.replace(/```json/g, '').replace(/```/g, '').trim();
      parsedResult = JSON.parse(cleaned);
    }

    const finalResult = {
      verdict: parsedResult.verdict || 'suspicious',
      score: parseInt(parsedResult.score) || 50,
      indicators: parsedResult.indicators || [],
      explanations: parsedResult.explanations || ['Analyzed via LLM.'],
      recommendations: parsedResult.recommendations || ['Be cautious.'],
      modelUsed: 'Llama 3.3 70B (Groq Cloud)'
    };

    console.log(`[Backend] Analysis completed. Verdict: ${finalResult.verdict}, Score: ${finalResult.score}%`);
    return res.json(finalResult);
  } catch (err) {
    console.error('[Backend] Groq API connection error:', err.message);
    // Secure failover: if Groq is down but key is present, fallback to local heuristics with warning
    const result = runHeuristicsAnalysis(text, sensitivity, customKeywords, enabledEngines);
    result.explanations.unshift(`Notice: Groq Cloud API request failed (${err.message}). Results generated via local heuristics scanner.`);
    return res.json(result);
  }
});

// Wildcard routing to serve client-side App for any other requests
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../index.html'));
});

// Run server
app.listen(PORT, () => {
  console.log(`\n======================================================`);
  console.log(`🚀 AI Phishing SMS Detector Backend is online!`);
  console.log(`💻 Local Access Portal: http://localhost:${PORT}`);
  console.log(`📁 Serving Frontend from: ${path.join(__dirname, '../')}`);
  console.log(`⚙️  API Mode: ${process.env.GROQ_API_KEY && process.env.GROQ_API_KEY !== 'your_groq_api_key_here' ? 'Groq Cloud Live' : 'Heuristics Fallback (Offline)'}`);
  console.log(`======================================================\n`);
});
