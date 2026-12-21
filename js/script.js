/* =====================================================================
   CyberShield — Client-Side Interactivity & Heuristic URL Scanner
   Phase 1: 100% Local Educational Prototype (Zero External API Calls)

   SECURITY NOTES:
   - User-supplied strings are ALWAYS rendered via textContent (never
     unsafe innerHTML) to prevent Cross-Site Scripting (XSS).
   - Submitted URLs are NEVER fetched, opened, or navigated to.
   - No passwords, OTPs, banking info, or API keys exist in this file.
   ===================================================================== */

"use strict";

/* ---------------------------------------------------------------------
   1. Heuristic Configuration (Educational Ruleset)
   --------------------------------------------------------------------- */
const SUSPICIOUS_TLDS = new Set([
  "top", "xyz", "click", "zip", "mov", "gq", "ml", "tk", "cf", "ga",
  "work", "support", "rest", "surf", "kim", "buzz", "country", "stream",
  "loan", "download", "monster", "live", "quest"
]);

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc"
]);

const PHISHING_KEYWORDS = [
  "login", "signin", "sign-in", "verify", "verification", "update", "kyc",
  "secure", "account", "banking", "bank", "wallet", "upi", "otp", "refund",
  "claim", "prize", "lottery", "reward", "password", "suspended", "urgent",
  "challan", "customs", "aadhaar", "pan-card", "confirm", "unlock"
];

const DANGEROUS_EXTENSIONS = [".apk", ".exe", ".scr", ".bat", ".vbs", ".msi", ".zip"];

const STANDARD_PORTS = new Set(["", "80", "443"]);

// Common two-part country-code suffixes so legitimate sites like www.india.gov.in
// are not miscounted as having deep suspicious subdomain chains.
const TWO_PART_SUFFIXES = new Set([
  "gov.in", "nic.in", "co.in", "ac.in", "edu.in", "org.in", "net.in", "res.in",
  "co.uk", "gov.uk", "org.uk", "ac.uk", "com.au", "gov.au", "edu.au"
]);

/* ---------------------------------------------------------------------
   2. Utility Helpers
   --------------------------------------------------------------------- */

/**
 * Safely escape characters if ever building plain text summaries.
 * (All DOM insertions below also use textContent directly.)
 */
function sanitizeInput(value) {
  return String(value || "")
    .replace(/[\u0000-\u001F\u007F]/g, "")
    .trim();
}

/**
 * Defang a URL so it cannot be accidentally clicked or auto-linked.
 * Example: https://example.com -> hxxps://example[.]com
 */
function defangUrl(rawUrl) {
  return rawUrl
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

/**
 * Check whether a hostname is an IPv4 or IPv6 literal.
 */
function isIpAddress(hostname) {
  const cleanHost = hostname.replace(/^\[|\]$/g, "");
  const ipv4Pattern = /^(\d{1,3}\.){3}\d{1,3}$/;
  const isIpv4 = ipv4Pattern.test(cleanHost) &&
    cleanHost.split(".").every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
  const isIpv6 = cleanHost.includes(":");
  return isIpv4 || isIpv6;
}

/**
 * Helper to create a DOM element with optional className and safe textContent.
 */
function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

/* ---------------------------------------------------------------------
   3. URL Validation & Heuristic Analyzer (13 Local Checks)
   --------------------------------------------------------------------- */

/**
 * Validate input format and return either { error } or { parsed, raw }.
 */
function validateUrlInput(input) {
  const raw = sanitizeInput(input);

  if (!raw) {
    return { error: "Please enter a URL to inspect (for example: https://example.com)." };
  }
  if (raw.length > 2048) {
    return { error: "Input is too long. URLs longer than 2,048 characters cannot be analyzed here." };
  }
  if (/\s/.test(raw)) {
    return { error: "A valid URL cannot contain spaces. Remove any extra whitespace and try again." };
  }

  // Explicitly catch dangerous non-web schemes before parsing
  const lower = raw.toLowerCase();
  if (
    lower.startsWith("javascript:") ||
    lower.startsWith("data:") ||
    lower.startsWith("vbscript:") ||
    lower.startsWith("file:")
  ) {
    return {
      error: `Blocked dangerous scheme ("${lower.split(":")[0]}:"). Executable or local-file schemes should never be opened from untrusted messages.`
    };
  }

  if (!/^https?:\/\//i.test(raw)) {
    return {
      error: "Please include http:// or https:// at the beginning of the URL so its protocol can be analyzed accurately."
    };
  }

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return {
      error: "That does not look like a valid URL format. Check for missing slashes, typos, or invalid characters."
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { error: `Unsupported protocol "${parsed.protocol}". Only http: and https: URLs are analyzed.` };
  }

  if (!parsed.hostname || (!parsed.hostname.includes(".") && !isIpAddress(parsed.hostname) && parsed.hostname !== "localhost")) {
    return { error: "The hostname appears incomplete (missing a domain extension such as .com or .in)." };
  }

  return { parsed, raw };
}

/**
 * Calculate meaningful subdomain depth (ignoring a single leading "www."
 * and recognizing common two-part country suffixes like .gov.in).
 */
function getSubdomainDepth(hostname) {
  if (isIpAddress(hostname)) return 0;
  const hostNoWww = hostname.replace(/^www\./, "");
  const labels = hostNoWww.split(".").filter(Boolean);
  if (labels.length <= 2) return 0;

  const lastTwo = labels.slice(-2).join(".");
  const baseParts = TWO_PART_SUFFIXES.has(lastTwo) ? 3 : 2;
  return Math.max(0, labels.length - baseParts);
}

/**
 * Analyze a validated URL object using transparent, rule-based heuristics.
 */
function analyzeUrlHeuristics(parsed, raw) {
  const findings = [];
  let score = 0;

  const hostname = parsed.hostname.toLowerCase();
  const labels = hostname.split(".").filter(Boolean);
  const tld = labels.length > 1 ? labels[labels.length - 1] : "";
  const subdomainDepth = getSubdomainDepth(hostname);
  const hasQueryParams = parsed.search.length > 1;

  function addFinding(severity, points, title, description) {
    score += points;
    findings.push({ severity, points, title, description });
  }

  // Rule 1: Protocol check (NEVER say HTTPS alone is safe!)
  if (parsed.protocol === "http:") {
    addFinding(
      "med", 18,
      "Unencrypted HTTP Protocol",
      "HTTP does not encrypt data in transit. Avoid entering any personal or login details on HTTP sites."
    );
  } else {
    addFinding(
      "info", 0,
      "Uses HTTPS (Not Proof of Safety)",
      "HTTPS encrypts the connection, which is good practice, but phishing websites routinely use free HTTPS certificates too. Always check the domain itself."
    );
  }

  // Rule 2: Raw IP address host
  if (isIpAddress(hostname)) {
    addFinding(
      "high", 32,
      "Uses Raw IP Address Instead of Domain",
      "Legitimate banks, government portals, and services almost never ask users to log in via a raw IP address."
    );
  }

  // Rule 3: '@' symbol credential obfuscation
  if (raw.includes("@") || parsed.username || parsed.password) {
    addFinding(
      "high", 30,
      "Contains '@' Symbol Obfuscation",
      "Attackers place a trusted name before '@' so browsers ignore it and actually connect to the domain after '@'."
    );
  }

  // Rule 4: Punycode / IDN lookalike domain
  if (hostname.includes("xn--")) {
    addFinding(
      "high", 28,
      "Punycode / Lookalike Characters Detected",
      "Domains starting with 'xn--' use international characters that can visually imitate well-known brands (homograph attack)."
    );
  }

  // Rule 5: URL shortener
  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(hostname.replace(/^www\./, ""))) {
    addFinding(
      "med", 20,
      "URL Shortener Hides True Destination",
      "Shortened links conceal where they actually redirect. Avoid clicking them in unexpected SMS, email, or WhatsApp messages."
    );
  }

  // Rule 6: Suspicious / commonly abused TLD
  if (tld && SUSPICIOUS_TLDS.has(tld)) {
    addFinding(
      "med", 16,
      `Less-Common / Frequently Abused TLD (.${tld})`,
      `The ending '.${tld}' is inexpensive and frequently used in disposable phishing campaigns. Legitimate banks and agencies rarely use it.`
    );
  }

  // Rule 7: Excessive subdomain depth
  if (subdomainDepth >= 3) {
    addFinding(
      "high", 22,
      `Deep Subdomain Chain (${subdomainDepth} levels)`,
      "Scammers stack brand names as subdomains (e.g., bank.login.verify.example.top) while hiding the real domain at the end."
    );
  } else if (subdomainDepth === 2) {
    addFinding(
      "med", 8,
      `Multiple Subdomains (${subdomainDepth} levels)`,
      "Verify that the rightmost two labels match the real organization you expect."
    );
  }

  // Rule 8: Suspicious keywords in hostname
  const hostKeywords = PHISHING_KEYWORDS.filter((kw) => hostname.includes(kw));
  if (hostKeywords.length > 0) {
    const pts = Math.min(24, 10 + hostKeywords.length * 6);
    addFinding(
      hostKeywords.length >= 2 ? "high" : "med",
      pts,
      `Sensitive Keywords in Domain (${hostKeywords.slice(0, 4).join(", ")})`,
      "Phishing domains frequently embed urgency or banking words like 'verify', 'kyc', 'secure', or 'login' to look official."
    );
  }

  // Rule 9: Excessive hyphens in hostname
  const hyphenCount = (hostname.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    addFinding(
      "med", 12,
      `Excessive Hyphens in Domain (${hyphenCount})`,
      "Legitimate brands rarely use three or more hyphens in a single domain name."
    );
  }

  // Rule 10: Non-standard port
  if (!STANDARD_PORTS.has(parsed.port)) {
    addFinding(
      "med", 15,
      `Non-Standard Port (:${parsed.port})`,
      "Public websites normally use port 80 (HTTP) or 443 (HTTPS). Unexpected ports can indicate temporary or unauthorized servers."
    );
  }

  // Rule 11: Overall URL length
  if (raw.length > 100) {
    addFinding(
      "med", 10,
      `Long URL (${raw.length} characters)`,
      "Very long URLs are sometimes used to push suspicious domain details off-screen on mobile browsers."
    );
  }

  // Rule 12: Double-slash redirect in path
  if (parsed.pathname.includes("//")) {
    addFinding(
      "med", 14,
      "Double Slash Found Inside Path",
      "An extra '//' after the domain can signal an open-redirect trick forwarding visitors to another website."
    );
  }

  // Rule 13: Executable / APK file download link
  const pathOnly = parsed.pathname.toLowerCase();
  const matchedExt = DANGEROUS_EXTENSIONS.find((ext) => pathOnly.endsWith(ext));
  if (matchedExt) {
    addFinding(
      "high", 26,
      `Direct Download Link (${matchedExt})`,
      "Links pointing directly to APK, executable, or archive files from messages carry high malware risk."
    );
  }

  // Extra friendly observation if no risk rules fired
  if (score === 0) {
    addFinding(
      "pass", 0,
      "No Common Phishing Patterns Triggered",
      "This URL did not match our basic suspicious-pattern checks. However, newly registered or compromised sites can still look clean—always verify independently."
    );
  }

  // Clamp score to 0..100
  score = Math.max(0, Math.min(100, score));

  let level = "low";
  let levelLabel = "Low Risk Indicators";
  let summary = "Few or no obvious heuristic warning signs were detected. Remember: a low score cannot guarantee a site is safe.";

  if (score >= 45) {
    level = "high";
    levelLabel = "High Risk Indicators";
    summary = "Multiple high-risk URL patterns were detected. Do NOT open this link, download files from it, or enter any personal details.";
  } else if (score >= 18) {
    level = "medium";
    levelLabel = "Medium Risk Indicators";
    summary = "Some suspicious traits were detected. Verify this website independently through an official app or bookmark before trusting it.";
  }

  // Sort findings so high risk appears first
  const order = { high: 0, med: 1, info: 2, pass: 3 };
  findings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));

  return {
    raw,
    defanged: defangUrl(raw),
    score,
    level,
    levelLabel,
    summary,
    breakdown: [
      { label: "Protocol", value: parsed.protocol.replace(":", "").toUpperCase() },
      { label: "Hostname", value: hostname },
      { label: "Port", value: parsed.port || (parsed.protocol === "https:" ? "443 (default)" : "80 (default)") },
      { label: "Subdomain Depth", value: isIpAddress(hostname) ? "N/A (IP)" : String(subdomainDepth) },
      { label: "Path", value: parsed.pathname || "/" },
      { label: "Query Params", value: hasQueryParams ? `Yes (${parsed.search.slice(0, 48)}${parsed.search.length > 48 ? "…" : ""})` : "None" }
    ],
    findings
  };
}

/* ---------------------------------------------------------------------
   4. URL Scanner UI Controller (XSS-Safe DOM Rendering)
   --------------------------------------------------------------------- */
const sessionHistory = [];

function initUrlScanner() {
  const form = document.getElementById("url-scanner-form");
  const input = document.getElementById("url-input");
  const errorEl = document.getElementById("url-error");
  const clearBtn = document.getElementById("url-clear-btn");
  const idleEl = document.getElementById("result-idle");
  const contentEl = document.getElementById("result-content");
  const badgeEl = document.getElementById("risk-badge");
  const scoreEl = document.getElementById("risk-score");
  const meterTrack = document.getElementById("risk-meter-track");
  const meterFill = document.getElementById("risk-meter-fill");
  const summaryEl = document.getElementById("risk-summary");
  const defangedEl = document.getElementById("defanged-url");
  const breakdownEl = document.getElementById("url-breakdown");
  const findingsEl = document.getElementById("findings-list");
  const historyBox = document.getElementById("scan-history-box");
  const historyList = document.getElementById("scan-history-list");
  const clearHistoryBtn = document.getElementById("clear-history-btn");

  const quickForm = document.getElementById("quick-scan-form");
  const quickInput = document.getElementById("quick-url-input");

  function showError(msg) {
    errorEl.textContent = msg;
    errorEl.hidden = false;
  }

  function hideError() {
    errorEl.textContent = "";
    errorEl.hidden = true;
  }

  function renderHistory() {
    historyList.replaceChildren();
    if (sessionHistory.length === 0) {
      historyBox.hidden = true;
      return;
    }
    historyBox.hidden = false;
    sessionHistory.forEach((entry) => {
      const li = createEl("li", "history-item");
      const urlSpan = createEl("span", "history-url", entry.defanged);
      const pillClass = entry.level === "high" ? "pill-high" : entry.level === "medium" ? "pill-med" : "pill-low";
      const badge = createEl("span", `risk-pill ${pillClass}`, entry.level.toUpperCase());
      li.append(urlSpan, badge);
      historyList.appendChild(li);
    });
  }

  function renderResult(result) {
    idleEl.hidden = true;
    contentEl.hidden = false;

    badgeEl.className = `risk-badge risk-${result.level}`;
    badgeEl.textContent = result.levelLabel;
    scoreEl.textContent = `${result.score} / 100`;

    meterTrack.setAttribute("aria-valuenow", String(result.score));
    meterFill.style.width = `${Math.max(result.score, 6)}%`;
    meterFill.style.background =
      result.level === "high"
        ? "var(--risk-high)"
        : result.level === "medium"
        ? "var(--risk-med)"
        : "var(--risk-low)";

    summaryEl.textContent = result.summary;
    defangedEl.textContent = result.defanged;

    // Render URL component breakdown safely
    breakdownEl.replaceChildren();
    result.breakdown.forEach((item) => {
      const wrap = createEl("div", "breakdown-item");
      const dt = createEl("dt", "", item.label);
      const dd = createEl("dd", "", item.value);
      wrap.append(dt, dd);
      breakdownEl.appendChild(wrap);
    });

    // Render itemized findings safely
    findingsEl.replaceChildren();
    result.findings.forEach((f) => {
      const li = createEl("li", `finding-item sev-${f.severity}`);
      const head = createEl("div", "finding-head");
      const title = createEl("span", "finding-title", f.title);

      const tagText =
        f.severity === "high" ? "High Risk" :
        f.severity === "med" ? "Warning" :
        f.severity === "pass" ? "Pass" : "Info";
      const tagClass =
        f.severity === "high" ? "pill-high" :
        f.severity === "med" ? "pill-med" :
        f.severity === "pass" ? "pill-low" : "pill-info";
      const pill = createEl("span", `risk-pill ${tagClass}`, tagText);

      const desc = createEl("p", "finding-desc", f.description);
      head.append(title, pill);
      li.append(head, desc);
      findingsEl.appendChild(li);
    });

    // Record in session-only memory (capped at 5 recent items)
    if (sessionHistory.length === 0 || sessionHistory[0].defanged !== result.defanged) {
      sessionHistory.unshift({ defanged: result.defanged, level: result.level });
      if (sessionHistory.length > 5) sessionHistory.pop();
      renderHistory();
    }
  }

  function runScan(rawValue) {
    const check = validateUrlInput(rawValue);
    if (check.error) {
      showError(check.error);
      idleEl.hidden = false;
      contentEl.hidden = true;
      return;
    }
    hideError();
    const result = analyzeUrlHeuristics(check.parsed, check.raw);
    renderResult(result);
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    runScan(input.value);
  });

  clearBtn.addEventListener("click", () => {
    input.value = "";
    hideError();
    idleEl.hidden = false;
    contentEl.hidden = true;
    input.focus();
  });

  clearHistoryBtn.addEventListener("click", () => {
    sessionHistory.length = 0;
    renderHistory();
  });

  // Quick-launch form in Hero Dashboard
  if (quickForm && quickInput) {
    quickForm.addEventListener("submit", (event) => {
      event.preventDefault();
      const val = sanitizeInput(quickInput.value);
      input.value = val;
      document.getElementById("scanner").scrollIntoView({ behavior: "smooth" });
      if (val) {
        runScan(val);
      } else {
        input.focus();
      }
    });
  }

  // Educational sample chips (never clicked as external links)
  document.querySelectorAll(".chip[data-sample]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const sampleUrl = chip.getAttribute("data-sample") || "";
      input.value = sampleUrl;
      runScan(sampleUrl);
    });
  });
}

/* ---------------------------------------------------------------------
   5. Responsive Navigation & Active Link Highlighting
   --------------------------------------------------------------------- */
function initNavigation() {
  const toggle = document.getElementById("nav-toggle");
  const menu = document.getElementById("nav-menu");
  const navLinks = Array.from(document.querySelectorAll(".nav-link"));

  function closeMenu() {
    menu.classList.remove("open");
    toggle.setAttribute("aria-expanded", "false");
  }

  toggle.addEventListener("click", () => {
    const isOpen = menu.classList.toggle("open");
    toggle.setAttribute("aria-expanded", String(isOpen));
  });

  navLinks.forEach((link) => {
    link.addEventListener("click", () => closeMenu());
  });

  // Close mobile menu on Escape
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menu.classList.contains("open")) {
      closeMenu();
      toggle.focus();
    }
  });

  // Update active nav item while scrolling
  const sections = navLinks
    .map((link) => document.querySelector(link.getAttribute("href")))
    .filter(Boolean);

  if ("IntersectionObserver" in window && sections.length > 0) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const id = entry.target.getAttribute("id");
            navLinks.forEach((link) => {
              link.classList.toggle("active", link.getAttribute("href") === `#${id}`);
            });
          }
        });
      },
      { rootMargin: "-35% 0px -55% 0px" }
    );
    sections.forEach((sec) => observer.observe(sec));
  }
}

/* ---------------------------------------------------------------------
   6. Digital Arrest Interactive Checklist
   --------------------------------------------------------------------- */
function initChecklist() {
  const boxes = Array.from(document.querySelectorAll(".da-check"));
  const counter = document.getElementById("da-progress");
  if (!boxes.length || !counter) return;

  function update() {
    let checked = 0;
    boxes.forEach((box) => {
      const label = box.closest("label");
      if (box.checked) {
        checked += 1;
        label.classList.add("checked");
      } else {
        label.classList.remove("checked");
      }
    });
    counter.textContent = `${checked} / ${boxes.length} reviewed`;
  }

  boxes.forEach((box) => box.addEventListener("change", update));
  update();
}

/* ---------------------------------------------------------------------
   7. Accessible Education Tabs (with Arrow-Key Navigation)
   --------------------------------------------------------------------- */
function initTabs() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  if (!tabs.length) return;

  function activateTab(targetTab) {
    tabs.forEach((tab) => {
      const selected = tab === targetTab;
      tab.classList.toggle("active", selected);
      tab.setAttribute("aria-selected", String(selected));
      tab.setAttribute("tabindex", selected ? "0" : "-1");

      const panelId = tab.getAttribute("aria-controls");
      const panel = document.getElementById(panelId);
      if (panel) {
        panel.hidden = !selected;
        panel.classList.toggle("active", selected);
      }
    });
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => activateTab(tab));
    tab.addEventListener("keydown", (event) => {
      let nextIndex = null;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
      if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
      if (event.key === "Home") nextIndex = 0;
      if (event.key === "End") nextIndex = tabs.length - 1;

      if (nextIndex !== null) {
        event.preventDefault();
        tabs[nextIndex].focus();
        activateTab(tabs[nextIndex]);
      }
    });
  });
}

/* ---------------------------------------------------------------------
   8. Awareness Quiz (10 Questions + Instant Explanations + Review)
   --------------------------------------------------------------------- */
const QUIZ_QUESTIONS = [
  {
    q: "A website URL begins with 'https://' and displays a padlock icon. What does this guarantee?",
    options: [
      "The website is 100% genuine and safe to trust.",
      "The connection is encrypted, but a phishing site can still use HTTPS.",
      "The site is officially verified by the government.",
      "No malware or fake forms can exist on that page."
    ],
    answer: 1,
    explanation: "HTTPS only encrypts traffic between you and the server. Phishing websites frequently obtain free TLS certificates, so always inspect the actual domain name."
  },
  {
    q: "Someone claiming to be a CBI officer calls you on WhatsApp video and places you under 'Digital Arrest' until you transfer money to a verification account. What should you do?",
    options: [
      "Stay on camera and transfer the money to prove innocence.",
      "Share your Aadhaar and bank details to speed up verification.",
      "Disconnect immediately—'Digital Arrest' does not exist—and report to 1930.",
      "Wait in a locked room as instructed and tell nobody."
    ],
    answer: 2,
    explanation: "No Indian law-enforcement agency arrests people over video call or asks for money transfers to verification accounts. Hang up, alert family, and report to 1930."
  },
  {
    q: "You receive an SMS: 'Electricity power will be cut tonight! Pay ₹10 via this APK file to update your bill.' What is the safest action?",
    options: [
      "Download and install the APK quickly so power is not cut.",
      "Forward the APK to a friend to test it on their phone.",
      "Ignore and delete the message; check your bill only via the official utility app or website.",
      "Call the unknown mobile number and share your OTP."
    ],
    answer: 2,
    explanation: "Official utility companies never send APK files over SMS or WhatsApp. Installing unknown APKs can grant scammers access to your SMS OTPs and banking apps."
  },
  {
    q: "A buyer on a classifieds app sends you a QR code and says: 'Scan this and enter your UPI PIN to receive your ₹5,000 payment.' What is true?",
    options: [
      "Entering your UPI PIN is required to receive money.",
      "Scanning a QR code and entering your PIN sends money OUT of your account, never in.",
      "It is safe as long as you do it during daytime.",
      "QR codes only work for refunds."
    ],
    answer: 1,
    explanation: "You NEVER need to scan a QR code or enter your UPI PIN to receive money. Entering your PIN authorizes a debit from your account."
  },
  {
    q: "Which Android permission is most frequently abused by malicious APK spyware to secretly read banking OTPs?",
    options: [
      "Flashlight / Camera toggle",
      "Read / Receive SMS and Accessibility Service",
      "Dark Mode theme preference",
      "Alarm clock ringtone setting"
    ],
    answer: 1,
    explanation: "Read/Receive SMS lets malware steal incoming OTPs silently, while Accessibility Service lets attackers read screens and auto-tap buttons."
  },
  {
    q: "Look at this URL: https://sbi-login.secure-kyc.verify-now.top/auth — what is the REAL domain owning this site?",
    options: [
      "sbi-login",
      "secure-kyc",
      "verify-now.top",
      "https://sbi"
    ],
    answer: 2,
    explanation: "The real domain is always immediately before the first single slash ('/'): 'verify-now.top'. Words like 'sbi-login' placed on the left are just subdomains created by the attacker."
  },
  {
    q: "A stranger calls claiming they accidentally sent a 6-digit OTP to your phone while resetting their account and asks you to read it back. What should you do?",
    options: [
      "Read the OTP politely to help them out.",
      "Refuse to share it—they are likely trying to log in to or hijack YOUR account.",
      "Screenshot the OTP and send it over WhatsApp instead.",
      "Share half the digits now and half later."
    ],
    answer: 1,
    explanation: "Never share an OTP with anyone. Scammers trigger login or password resets on your account and trick you into reading them the code."
  },
  {
    q: "Which of the following is the strongest password practice?",
    options: [
      "Reusing one complex password across every app so you don't forget it.",
      "Using your name and birth year like 'Rahul1998'.",
      "Using a unique, long passphrase for each account plus Multi-Factor Authentication (MFA).",
      "Writing your bank password inside a public note or chat."
    ],
    answer: 2,
    explanation: "Unique long passphrases stop one data breach from unlocking all your accounts, and MFA adds a crucial second layer of protection."
  },
  {
    q: "In India, what is the official 24×7 helpline number to report immediate online financial fraud?",
    options: [
      "1930",
      "1999",
      "1800-000-111",
      "1444"
    ],
    answer: 0,
    explanation: "Call 1930 immediately during the Golden Hour and file a full complaint at https://cybercrime.gov.in/."
  },
  {
    q: "What is the best first step when a message creates extreme urgency (e.g., 'Act in 10 minutes or lose your account!')?",
    options: [
      "Click the link fast before the timer runs out.",
      "Pause, verify through an official independent channel, and never rush to share data or money.",
      "Reply directly asking the sender if they are a scammer.",
      "Post your transaction screenshot publicly in comments."
    ],
    answer: 1,
    explanation: "Urgency and fear are classic social-engineering tactics meant to bypass critical thinking. Always Pause, Verify independently, and Protect your credentials."
  }
];

function initQuiz() {
  const progressText = document.getElementById("quiz-progress-text");
  const liveScoreEl = document.getElementById("quiz-score-live");
  const meterTrack = document.getElementById("quiz-meter-track");
  const meterFill = document.getElementById("quiz-meter-fill");
  const qView = document.getElementById("quiz-question-view");
  const qEl = document.getElementById("quiz-question");
  const optsEl = document.getElementById("quiz-options");
  const fbEl = document.getElementById("quiz-feedback");
  const nextBtn = document.getElementById("quiz-next-btn");
  const resetInlineBtn = document.getElementById("quiz-reset-inline-btn");
  const summaryView = document.getElementById("quiz-summary-view");
  const finalScoreEl = document.getElementById("quiz-final-score");
  const finalMsgEl = document.getElementById("quiz-final-message");
  const reviewList = document.getElementById("quiz-review-list");
  const retakeBtn = document.getElementById("quiz-retake-btn");

  const letters = ["A", "B", "C", "D"];
  let current = 0;
  let score = 0;
  let answered = [];

  function renderQuestion() {
    const item = QUIZ_QUESTIONS[current];
    qView.hidden = false;
    summaryView.hidden = true;
    fbEl.hidden = true;
    nextBtn.hidden = true;

    progressText.textContent = `Question ${current + 1} of ${QUIZ_QUESTIONS.length}`;
    liveScoreEl.textContent = `Score: ${score}`;
    meterTrack.setAttribute("aria-valuenow", String(current + 1));
    meterFill.style.width = `${((current + 1) / QUIZ_QUESTIONS.length) * 100}%`;

    qEl.textContent = item.q;
    optsEl.replaceChildren();

    item.options.forEach((optText, idx) => {
      const btn = createEl("button", "quiz-option");
      btn.type = "button";
      const badge = createEl("span", "option-letter", letters[idx]);
      const text = createEl("span", "", optText);
      btn.append(badge, text);
      btn.addEventListener("click", () => selectOption(idx));
      optsEl.appendChild(btn);
    });
  }

  function selectOption(chosenIdx) {
    const item = QUIZ_QUESTIONS[current];
    const buttons = Array.from(optsEl.querySelectorAll(".quiz-option"));
    const isCorrect = chosenIdx === item.answer;

    if (isCorrect) score += 1;
    answered.push({ chosenIdx, isCorrect });

    buttons.forEach((btn, idx) => {
      btn.disabled = true;
      if (idx === item.answer) btn.classList.add("is-correct");
      else if (idx === chosenIdx && !isCorrect) btn.classList.add("is-wrong");
    });

    liveScoreEl.textContent = `Score: ${score}`;
    fbEl.hidden = false;
    fbEl.className = `quiz-feedback ${isCorrect ? "fb-correct" : "fb-wrong"}`;
    fbEl.textContent = `${isCorrect ? "Correct! " : `Not quite. The correct answer is ${letters[item.answer]}. `}${item.explanation}`;

    nextBtn.textContent = current === QUIZ_QUESTIONS.length - 1 ? "View Final Score" : "Next Question";
    nextBtn.hidden = false;
    nextBtn.focus();
  }

  function showSummary() {
    qView.hidden = true;
    summaryView.hidden = false;
    progressText.textContent = "Completed";
    liveScoreEl.textContent = `Final: ${score} / ${QUIZ_QUESTIONS.length}`;
    meterFill.style.width = "100%";

    finalScoreEl.textContent = `You scored ${score} / ${QUIZ_QUESTIONS.length}`;

    if (score >= 9) {
      finalMsgEl.textContent = "Outstanding cyber awareness! Keep practicing these habits and share them with friends and family.";
    } else if (score >= 6) {
      finalMsgEl.textContent = "Good foundation! Review the missed items below to sharpen your defenses against tricky scams.";
    } else {
      finalMsgEl.textContent = "Great start—cyber threats evolve fast. Revisit the Digital Arrest, APK Safety, and Education tabs, then retake the quiz.";
    }

    reviewList.replaceChildren();
    QUIZ_QUESTIONS.forEach((item, i) => {
      const record = answered[i] || { chosenIdx: -1, isCorrect: false };
      const li = createEl("li", `review-item ${record.isCorrect ? "rev-ok" : "rev-no"}`);
      const qTitle = createEl("div", "review-q", item.q);
      const ansLine = createEl(
        "p",
        "review-a",
        `${record.isCorrect ? "Your answer (Correct)" : "Correct answer"}: ${letters[item.answer]}. ${item.options[item.answer]} — ${item.explanation}`
      );
      li.append(qTitle, ansLine);
      reviewList.appendChild(li);
    });
  }

  function resetQuiz() {
    current = 0;
    score = 0;
    answered = [];
    renderQuestion();
  }

  nextBtn.addEventListener("click", () => {
    if (current < QUIZ_QUESTIONS.length - 1) {
      current += 1;
      renderQuestion();
    } else {
      showSummary();
    }
  });

  resetInlineBtn.addEventListener("click", resetQuiz);
  retakeBtn.addEventListener("click", resetQuiz);

  renderQuestion();
}

/* ---------------------------------------------------------------------
   9. Copy 1930 Helpline Button
   --------------------------------------------------------------------- */
function initReportingHelpers() {
  const copyBtn = document.getElementById("copy-1930-btn");
  const statusEl = document.getElementById("copy-status");
  if (!copyBtn || !statusEl) return;

  copyBtn.addEventListener("click", async () => {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText("1930");
      } else {
        const temp = document.createElement("textarea");
        temp.value = "1930";
        temp.setAttribute("readonly", "");
        temp.style.position = "absolute";
        temp.style.left = "-9999px";
        document.body.appendChild(temp);
        temp.select();
        document.execCommand("copy");
        document.body.removeChild(temp);
      }
      statusEl.textContent = "Copied '1930' to your clipboard.";
    } catch {
      statusEl.textContent = "Could not copy automatically — please dial 1930 directly.";
    }
  });
}

/* ---------------------------------------------------------------------
   10. Bootstrap Everything Safely
   --------------------------------------------------------------------- */
document.addEventListener("DOMContentLoaded", () => {
  initNavigation();
  initUrlScanner();
  initChecklist();
  initTabs();
  initQuiz();
  initReportingHelpers();
});
