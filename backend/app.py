"""
CyberShield — Backend Placeholder (Phase 2)

This file is intentionally a minimal placeholder during Phase 1 (Frontend).
No Flask server is required to run the Phase 1 frontend yet.

Planned Phase 2 Responsibilities:
- Serve the static frontend (index.html, css/, js/) via Python Flask.
- Provide validated JSON endpoints:
    * GET  /api/health      -> server status check
    * POST /api/scan-url    -> server-side heuristic URL analyzer
    * GET  /api/stats       -> anonymous aggregate counts from SQLite
    * POST /api/quiz-score  -> store anonymous quiz score (no personal data)
- Store anonymous aggregates in ../database/cybershield.db using SQLite.
- Keep any future third-party threat-intelligence API keys strictly in
  server-side environment variables (e.g., os.environ.get("THREAT_API_KEY")),
  NEVER inside frontend JavaScript.
- Never store raw private URLs, passwords, OTPs, or banking information.
"""

if __name__ == "__main__":
    print(
        "CyberShield is currently in Phase 1 (Frontend only).\n"
        "Open index.html in a browser, or serve the root folder locally with:\n"
        "  python -m http.server 8000\n"
        "The Python Flask + SQLite backend will be implemented in Phase 2."
    )
