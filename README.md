# CyberShield — Cyber Security Awareness Platform

CyberShield is a responsive, dark-themed cybersecurity awareness platform designed to teach everyday users how to recognize phishing URLs, Digital Arrest scams, malicious APK files, OTP fraud, social engineering, and online payment scams—and how to report cybercrime in India.

> **Current Phase:** **Phase 1 (Frontend Complete)** — Built with pure HTML5, CSS3, and vanilla JavaScript. No backend server, external CDN, or paid API key is required to run it. The Python Flask + SQLite backend (`backend/app.py`) is planned for Phase 2.

---

## Project Structure

```text
CyberShield-Platform/
├── index.html          # Semantic HTML5 layout containing all 7 awareness modules
├── css/
│   └── style.css       # Dark navy theme, neon green/blue accents, responsive layout
├── js/
│   └── script.js       # Local heuristic URL scanner, quiz engine, tabs, checklist & nav
├── backend/
│   └── app.py          # Phase 2 placeholder for Python Flask + SQLite API
├── database/           # Phase 2 directory reserved for SQLite database storage
├── screenshots/        # Verification screenshots (desktop, scanner, mobile)
└── README.md           # Project overview, security notes, and setup instructions
```

---

## File-by-File Explanation

- **`index.html`** — Defines the complete accessible page structure, Content Security Policy (`<meta http-equiv="Content-Security-Policy">`), skip link, sticky header with mobile drawer toggle, and all 7 modules:
  1. Home Dashboard (branding, quick URL jump form, awareness snapshot, module cards)
  2. Phishing URL Scanner (form, non-clickable educational example chips, risk panel, session history)
  3. Digital Arrest Awareness (myth-buster callout, 4 warning signs, playbook, interactive checklist)
  4. Malicious Application Awareness (suspicious APK signs, safe install rules, risky permissions table)
  5. Cyber Safety Education (accessible ARIA tabs for Phishing, Passwords, OTP, Social Engineering, UPI/Payments)
  6. Awareness Quiz (10 scenario-based questions, progress bar, instant explanations, final review)
  7. Reporting Section (India's `1930` helpline + official `https://cybercrime.gov.in/` portal link)
- **`css/style.css`** — Pure CSS3 design system using CSS custom properties for a dark navy palette (`#060b18`, `#091124`, `#0e1931`) with neon green (`#00f59b`) and electric blue (`#38bdf8`) accents, accessible focus outlines, subtle animations respecting `prefers-reduced-motion`, and responsive breakpoints for desktop, tablet, and mobile.
- **`js/script.js`** — Clean, beginner-friendly vanilla JavaScript implementing:
  - Strict URL format validation (rejects missing schemes, spaces, and dangerous schemes like `javascript:`, `data:`, `vbscript:`, `file:`).
  - **13 local heuristic URL checks** (HTTP vs. HTTPS disclaimer, raw IP hosts, `@` obfuscation, punycode `xn--`, URL shorteners, commonly abused TLDs, subdomain depth, phishing keywords, excessive hyphens, non-standard ports, URL length, double-slash redirects, and direct APK/executable download links).
  - Defanged plain-text URL rendering (`hxxps://example[.]com`) so risky links cannot be accidentally clicked.
  - Strictly XSS-safe DOM updates using `textContent` (zero unsafe `innerHTML`).
  - Mobile nav drawer, active scroll highlighting, Digital Arrest checklist counter, arrow-key accessible education tabs, 10-question quiz engine, and one-click `1930` clipboard copy helper.
- **`backend/app.py`** — Phase 2 placeholder documenting the planned Flask + SQLite endpoints and server-side API-key policy.
- **`database/`** — Reserved for Phase 2 SQLite database file (`cybershield.db`).
- **`screenshots/`** — Stores verification screenshots of the running interface.

---

## Prototype vs. Real External Services

| Feature | Type | Details |
| :--- | :--- | :--- |
| Phishing URL Scanner | **Local heuristic prototype** | Runs 100% in your browser using rule-based checks. **No fake live threat API** is used, and URLs are never uploaded externally. |
| Platform & Safety Snapshot Stats | **Educational reference figures** | Clearly labeled as static educational context, not live threat telemetry. |
| Awareness Quiz | **Local interactive module** | Scoring and answer review run in-browser without accounts or tracking. |
| Digital Arrest, APK & Safety Guides | **Static educational content** | Curated awareness content with interactive checklists and tabs. |
| National Cybercrime Portal | **Genuine external link** | Links directly to `https://cybercrime.gov.in/` with `rel="noopener noreferrer"`. |
| National Cybercrime Helpline | **Genuine helpline reference** | Official Indian financial fraud helpline `1930` (`tel:1930` + copy helper). |
| Future Threat-Intel APIs | **Not connected (Phase 2 option)** | If added later, API keys will live strictly in server environment variables inside `backend/`. |

---

## Security Safeguards Implemented

- **No sensitive data collection:** Never asks for real passwords, OTPs, PINs, CVVs, or banking details.
- **Input validation & sanitization:** Strips control characters, enforces length limits, validates URL syntax, and blocks dangerous schemes (`javascript:`, `data:`, `file:`, `vbscript:`).
- **XSS prevention:** All user-supplied values and scanner outputs are inserted via `textContent` / safe DOM builders—never unsafe `innerHTML`.
- **Content Security Policy (CSP):** Local-only asset policy (`default-src 'self'; form-action 'none'`).
- **Never executes or opens submitted URLs:** The URL scanner parses text purely locally and displays defanged output.
- **Honest HTTPS disclaimer:** Explicitly states that HTTPS alone does **not** prove a website is safe and heuristics cannot guarantee safety.
- **No private URL uploads:** Nothing leaves your browser.
- **Zero frontend secrets:** No API keys in HTML, CSS, or JS.

---

## Setup & Execution Instructions (Phase 1)

### Option 1: Open directly in your browser
Double-click `index.html` inside `CyberShield-Platform/` to open it in Chrome, Edge, Firefox, or Safari. Because there are no external CDN dependencies, it works completely offline.

### Option 2: Run with a local HTTP server (recommended)
Open a terminal inside `CyberShield-Platform/` and run:

```bash
python -m http.server 8000
```

Then visit:

```text
http://localhost:8000
```

*(Note: In Phase 2, `python backend/app.py` will serve both the frontend and the Flask/SQLite API.)*

---

## Important Disclaimer

CyberShield is an educational awareness tool. Its local URL scanner relies on pattern-based heuristics and **cannot guarantee** that a URL is safe or malicious. If you experience cyber fraud in India, immediately call **1930** or file an official complaint at [https://cybercrime.gov.in/](https://cybercrime.gov.in/).
