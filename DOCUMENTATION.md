# 🛡️ Technical Documentation: AI Phishing SMS Detector

This document provides a comprehensive technical overview of the **AI Phishing SMS Detector** (Smishing Shield) application. It covers the system architecture, technology stack, application features, complete end-to-end execution flow, and setup guides.

---

## 💻 Tech Stack & Architecture

The application is built using a hybrid client-server model. It can be run either as a pure client-side SPA (Single Page Application) with an offline heuristics parser and direct cloud API connectivity, or as a full-stack Node.js + Express application proxy.

### 🎨 Frontend Stack (Client UI & SPA Logic)
- **HTML5 (Semantic Layout)**: Utilizes native semantic structure (`<header>`, `<nav>`, `<main>`, `<footer>`, `<section>`) with distinct identifiers for routing and test automation.
- **CSS3 (Premium Glassmorphism Theme)**:
  - Custom font family integrations: `Outfit` (Headings) and `Plus Jakarta Sans` (Body text) via Google Fonts.
  - CSS custom properties (variables) for theme palettes (Deep Cyber Space, Cyber Cyan, Indigo Glow, status highlights).
  - Advanced CSS styling: CSS Grids, flexbox, glassmorphic blur filters (`backdrop-filter`), keyframe animations for radar scanners, and dynamic SVG vectors.
- **Vanilla JavaScript (SPA State Controller)**:
  - Single state object management (`state` tracking active view, configuration preferences, scan history array, scanning status).
  - Single Page Application client routing (view panels activated/deactivated dynamically via class styling).
  - Storage mapping layers saving API keys, histories, and configured keywords in browser sandbox (`localStorage`).
  - Standard JavaScript Fetch requests executing cross-origin requests directly to remote servers.

### 🛡️ Backend Stack (Node.js API Proxy Server)
- **Express Framework**:
  - Secure port routing (runs on port `5000` by default).
  - CORS (Cross-Origin Resource Sharing) middleware to enable localized debugging.
  - Static file mapping delivering the parent folder's SPA files (`index.html`, `app.js`, `style.css`) directly from the server.
- **Environment Variables (`dotenv`)**:
  - Extracts parameters like `PORT` and `GROQ_API_KEY` from a local `.env` configuration file, ensuring sensitive keys are kept out of client-side source code.
- **Local Heuristics Module**:
  - A server-side mirror of the client heuristics engine using highly-optimized Regular Expressions to evaluate incoming SMS patterns offline if no LLM key is configured in the environment.

### 🧠 AI Engine & Threat Fallbacks
- **Live LLM Model**: `llama-3.3-70b-versatile` hosted on **Groq Cloud API**. It receives system-level instructions demanding JSON structured responses containing verdict tags, risk percentages, and parsed risk justifications.
- **Regex Heuristics Engine**: Multi-vector regular expressions scanning for:
  - **Urgency signals**: e.g., `deactivated`, `suspended`, `action required`, `expires`.
  - **Financial keywords**: e.g., `zelle`, `paypal`, `bank`, `irs`, `tax`.
  - **Prize & Rewards**: e.g., `lottery`, `draw`, `bonus`, `cash`.
  - **Parcel/Shipping**: e.g., `usps`, `failed delivery`, `dhl`, `tracking`.
  - **Hyperlink regexes**: `https?:\/\/[^\s]+` matching external web hooks.
  - **Phone callbacks**: Tracking callback triggers in high-risk contexts.

---

## ⚡ Key Features & Subsystems

```
┌────────────────────────────────────────────────────────────────────────┐
│                        AI Phishing SMS Detector                        │
└──────┬──────────────┬───────────────────┬──────────────┬───────────────┘
       │              │                   │              │
┌──────▼──────┐┌──────▼──────┐     ┌──────▼──────┐┌──────▼──────┐ ┌──────▼──────┐
│  Detector   ││   History   │     │  Dashboard  ││  Education  │ │  Settings   │
│   Console   ││    Logs     │     │  Analytics  ││ Threat Hub  │ │ Preferences │
└─────────────┘└─────────────┘     └─────────────┘└─────────────┘ └─────────────┘
```

### 1. SMS Analysis Console (Detector View)
- **Interactive Workspace**: A clean layout containing a live text area supporting character and word counting.
- **Template Selector**: Pre-coded standard templates (e.g., USPS Delivery Scam, Bank Spoof, Impersonator, and Normal/OTP safe messages) that fill the console immediately on click.
- **Gauge Risk Meter**: A dynamically updating circular SVG gauge showcasing threat risk as a percentage (0% to 100%), alongside colored alert indicators (`safe` [Green], `suspicious` [Yellow], `phishing` [Red]).
- **Security Assessment Report**: Presents the user with three distinct sections:
  - **Detected Indicators**: Colored pills displaying flagged elements (e.g. external link URLs or trigger phrases).
  - **Analysis Breakdown**: High-resolution explanations explaining the verdict logically.
  - **Recommended Defense Measures**: Step-by-step security guidance instructing the user how to respond safely.

### 2. Audit History & Local Logging (History View)
- **Persistent Data Store**: Historical scans are recorded locally in browser memory (`localStorage`), capped at a maximum of 100 entries.
- **Log Table**: Displays records with date/time stamps, message snippets, verdict badges, and threat scores.
- **Action Integrations**:
  - **Audit Detail Reload**: Clicking "Details" pulls historical text and analysis back into the main Detector View.
  - **JSON Log Exporter**: Instantly compiles all logged details into a downloadable JSON file.
  - **Clear Cache**: Securely purges saved logs from local browser storage.

### 3. Metric Visualizations (Dashboard View)
- **Statistical Cards**: Displays high-level counters indicating:
  - Total messages scanned.
  - Count of phishing messages.
  - Count of suspicious messages.
  - Count of verified safe messages.
- **Verdict Stack Bar**: A horizontal percentage-stacked visual bar demonstrating classification distributions across all historical logs.
- **Threat Vector Signature List**: Accumulates all indicators matching specific rules and ranks the top four most frequent threats in the history logs, illustrating them with linear progress indicators.

### 4. Knowledge Center (Education Hub)
- Displays card-based educational breakdowns regarding major SMS scam methodologies, listing descriptions and typical patterns:
  - **Bank Suspension Spoof** (Financial credentials harvesting).
  - **Missed Parcel Redelivery** (Credit card data collection).
  - **IRS Tax Rebates / Audits** (SSN and identity theft).
  - **Emergency Family Impersonator** (Direct money transfers).
  - **Account Security OTP Fraud** (Two-Factor Authentication bypass).
  - **Subscription Renewal Spoof** (Utility and account billing scams).

### 5. Preference Configurator (Settings View)
- **Credential Storage**: Accepts Groq Cloud API Keys securely.
- **Backend Toggle**: A simple checkbox toggle routing scans through the local Express server proxy (which loads keys server-side from `.env`) instead of contacting Groq directly from the browser.
- **Verdict Sensitivity Thresholds**: Sets standard score boundaries dynamically based on select inputs (`Low`, `Medium`, `High`).
- **Custom Flag Dictionary**: A comma-delimited string input defining custom strings that increase risk weight immediately upon matching.
- **Algorithmic Engine Checklist**: Enables/disables specific heuristic scanning engines (URLs, Urgency, Financial themes, Rewards, Parcel updates, Callback requests, and Custom Keywords).

---

## 🔄 End-to-End Application Flow

The flow of data depends on the active settings configured by the user. Below is the complete visual execution pipeline.

```mermaid
graph TD
    A[User Inputs SMS Text & Clicks 'Scan Message'] --> B{Check API Connection Setting}
    
    %% Route 1: Offline Local Heuristics
    B -->|Offline Heuristics / No Key| C[Wait 1500ms for realistic scan delay]
    C --> D[Run analyzeViaHeuristics in app.js]
    D --> E[Evaluate patterns: Urgency, URL, Bank, Prize, Custom, Phone]
    E --> F[Calculate Risk Score & Verdict based on Sensitivity]
    
    %% Route 2: Direct Groq API Client-Side
    B -->|Groq Cloud Direct / Key Present| G[Create System Prompt with Sensitivity & Custom Keywords]
    G --> H[POST request directly to api.groq.com]
    H -->|Fetch Success| I[Parse JSON result from Llama 3.3 70B]
    H -->|Fetch Error| J[Throw Error: Fallback to Local Heuristics with error banner]
    
    %% Route 3: Express Proxy Backend
    B -->|Connect Via Backend Server Proxy| K[POST request to /api/analyze]
    K --> L{Does backend server have GROQ_API_KEY in .env?}
    L -->|No Key configured| M[Run runHeuristicsAnalysis in server.js]
    L -->|Key present| N[POST request to Groq Cloud using server key]
    N -->|Fetch Success| O[Parse server response and return JSON]
    N -->|Fetch Error| P[Failover: Run server-side heuristics + prepend error warning]
    M --> Q[Return Local Verdict JSON]
    O --> R[Return LLM Verdict JSON]
    P --> S[Return Fallback Verdict JSON]
    
    %% Consolidation & Rendering
    F --> T[Inject results into state.scanHistory & save to localStorage]
    I --> T
    J --> T
    Q --> T
    R --> T
    S --> T
    
    T --> U[Update circular risk gauge indicator]
    T --> V[Inject Detected Indicators, Analysis Breakdown, Recommendations]
    T --> W[Refresh Dashboard Stats & History Logs UI]
    W --> X[Scan completed successfully]
```

### Operational Sensitivity Ranges
Verdicts are mapped dynamically based on the sensitivity configured in Settings:

| Sensitivity Level | Suspicious Threshold | Phishing Threshold | Evaluation Guardrails |
| :--- | :---: | :---: | :--- |
| **Low** (Conservative) | $\ge 40\%$ | $\ge 75\%$ | Requires high-weight indicators (e.g. multiple financial + links) to trigger a warning. |
| **Medium** (Standard) | $\ge 25\%$ | $\ge 60\%$ | Standard threat pattern matches will trigger Suspicious; links + financial will trigger Phishing. |
| **High** (Vigilance) | $\ge 15\%$ | $\ge 45\%$ | Borderline or single risk indicators are flagged heavily. |

---

## 🚀 Installation & Execution Guide

### Option A: Standalone Browser Mode (Instant Execution)
This mode requires no command-line tools or servers. The application runs locally inside the browser.

1. Navigate to the project root directory.
2. Locate `index.html`.
3. **Double-click `index.html`** to load the application inside your web browser.
4. Go to the **Settings** view:
   - Provide your private **Groq API Key** (starts with `gsk_...`) to access AI-powered scanning.
   - If left blank, the app will automatically run on the offline local Heuristics engine.

---

### Option B: Node.js Full-Stack Mode (Secure Express Proxy)
This mode is ideal for local server hosting, keeping the API Key secured in environment variables.

#### Prerequisites
- Install **Node.js** (LTS version recommended) and **npm** on your system.

#### Setup Steps
1. Open your terminal and navigate to the `backend` directory inside the project folder:
   ```bash
   cd backend
   ```
2. Install the backend node dependencies:
   ```bash
   npm install
   ```
3. Configure environment settings:
   - Duplicate the `.env.example` file and rename it to `.env`:
     ```bash
     copy .env.example .env
     ```
   - Open `.env` in a text editor and configure your variables:
     ```env
     PORT=5000
     GROQ_API_KEY=gsk_your_actual_api_key_here
     ```
4. Start the backend Node server:
   ```bash
   npm start
   ```
   You should see confirmation output in your console:
   ```text
   ======================================================
   🚀 AI Phishing SMS Detector Backend is online!
   💻 Local Access Portal: http://localhost:5000
   📁 Serving Frontend from: C:\Users\Windows 11\Desktop\project\
   ⚙️  API Mode: Groq Cloud Live
   ======================================================
   ```
5. Open your web browser and navigate to:
   ```
   http://localhost:5000
   ```
6. In the application's **Settings** panel, check the box labeled **"Connect Via Backend Server Proxy"** and click **"Save & Apply Settings"**. The app will now route all scans securely through the Express API endpoint.
