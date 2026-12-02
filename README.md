# 🛡️ AI Phishing SMS Detector

An advanced, premium cyber-security web application designed to analyze, detect, and educate users about **Smishing** (SMS Phishing) threats. It incorporates real-time linguistic pattern scanning and cloud-based Large Language Model evaluations powered by **Groq Cloud API** (`Llama 3.3 70B`).

---

## ⚡ Key Highlights
* **Deep Cognitive Scan**: Extracts URLs, callback prompts, urgency indicators, and financial mimicry.
* **Hybrid Dual-Architecture**:
  1. **Serverless Mode**: Run the app directly inside any browser (double-click `index.html`) using local heuristics or connecting directly to the Groq Cloud API.
  2. **Express Proxy Mode**: Run as a full Node.js stack with an Express server hosting the client and proxying Groq requests to protect your API key.
* **Interactive Dashboard**: Track scan histories, review safety/phishing metrics, and view real-time risk gauges.
* **Threat Education Hub**: Real-world templates showing common SMS attack patterns (e.g. USPS, bank fraud, IRS rebates).
* **Exportable Data Logs**: Save device history as downloadable JSON records.

---

## 📂 Project Structure
```
project/
├── index.html               # Main frontend interface (Standalone Browser SPA)
├── style.css                # Custom visual styling (glassmorphic dark mode, transitions)
├── app.js                   # Client logic (state routing, Groq client, heuristics engine)
├── README.md                # Project manuals and configuration guides
└── backend/                 # Node/Express Backend code
    ├── server.js            # Main server entrypoint (port 5000 API proxy)
    ├── package.json         # Server dependency definitions
    └── .env.example         # Template for environment keys
```

---

## 🚀 How to Run the Project

### Option A: Standalone Browser App (Immediate & No Setup)
1. Navigate to the project folder.
2. Locate `index.html`.
3. **Double-click `index.html`** to open the interface directly in your default web browser (Chrome, Edge, Firefox, Safari).
4. *Optional*: Go to **Settings** within the application and paste your **Groq Cloud API Key** for advanced Llama AI analysis. If left blank, the app runs on a highly-tuned local Heuristics NLP fallback engine automatically!

---

### Option B: Node.js Full-Stack Server (Express API Proxy)
If you have **Node.js** installed on your machine and want to route API calls securely through a local backend proxy:
1. Open your terminal in the `backend/` directory:
   ```bash
   cd backend
   ```
2. Install server dependencies:
   ```bash
   npm install
   ```
3. Configure your Environment Variables:
   * Duplicate `.env.example` and rename the copy to `.env`.
   * Open `.env` and paste your Groq API Key:
     ```env
     PORT=5000
     ```
4. Fire up the Express server:
   ```bash
   npm start
   ```
5. Open your browser and navigate to:
   ```
   http://localhost:5000
   ```
6. Toggle **"Connect Via Backend Server Proxy"** in the app's **Settings** panel to route all message scans through the Node.js server.

---

## ⚙️ Configuration & Security
* **Groq Cloud API Key**: Acquire a free key at [Groq Console](https://console.groq.com/).
* **Data Privacy**: 
  * In **Standalone Mode**, your Groq API key is saved exclusively in your browser's local sandbox (`localStorage`) and is sent directly to the Groq Cloud endpoint.
  * In **Express Proxy Mode**, the API key resides in the server `.env` file, and is never exposed to the client-side browser logs.
