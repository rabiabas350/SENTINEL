# SENTINEL – AI-Powered Secure QR Authentication, AI Text Detection & Humanization, Digital Trust Platform

Flask + SQLite + vanilla JS. Signatures: **ML-DSA-65 (Dilithium)** via `pqcrypto` (no RSA/ECC fallback). Hash: SHA-256.

## New in this version
- **AI Text Detector** (`/ai-text`): AI-like % and human-like %, sentence-level red / yellow / green highlighting with reasons. NLP feature scoring (stock phrases, sentence-length burstiness, contractions, vocabulary variety). Optional TF-IDF + Logistic Regression model: `python train_ai_model.py data.csv` (columns `text,label`), blended automatically. Results are **estimates, not proof**.
- **Humanizer** (`/humanizer`): rewrites the whole text or only the selected part (Light / Standard / Strong). Shows original vs rewritten, word-level diff, AI estimate before/after, **download TXT/PDF**, and **generates a new SHA-256 + ML-DSA-signed QR** for the humanized text. Scanning that QR shows the text with its AI analysis.
- **Reviews & Voting** (`/community`): star feedback + admin-created polls (2-8 options). One vote per user per poll (DB `UNIQUE(poll_id,user_id)`), results (bars + Chart.js) after voting, admin can close/reopen/delete polls and hide feedback. A demo poll is created on first run.
- **Documents** (`/documents`): sign a PDF/TXT (SHA-256 + ML-DSA), verify later: VERIFIED / MODIFIED / UNKNOWN.
- **Security**: private keys are encrypted at rest with **AES-256-GCM**; humanizer records carry an **HMAC-SHA256** tag checked on every view/download/QR; passwords use **PBKDF2-HMAC-SHA256**.
- **UI**: responsive (phone drawer menu), dark/light, animated particle background, CSS-3D rotating QR cube, 3D tilt cards, animated counters/meters. No external fonts or images; only Chart.js/jsQR load from jsDelivr.

## Install (Windows / PowerShell / VS Code)
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1      # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
python -c "from pqcrypto.sign.ml_dsa_65 import generate_keypair; print('ML-DSA OK')"
python app.py
```
Open http://127.0.0.1:5000. First run prints the **admin password** (or set `$env:ADMIN_PASSWORD="..."` first). Register normal users on /register.
Tests: `python -m unittest test_app -v`

## Design notes
- ML-DSA-65 signatures (~3.3 KB) do not fit in a QR, so the QR holds `PQCQR1|<id>|<sha256>`; payload and signature are stored server-side. Scanning checks hash, signature, key version, revocation and expiry.
- Keep `instance/` (DB, `master.key`, encrypted keys) out of version control and back it up. Or set `SENTINEL_MASTER_KEY` (64 hex chars). If an old plain key file exists it still works.
- Phishing: rule-based scoring, URLs are never fetched or opened.
- Password reset has no mail server: the link is shown on screen (demo only).
- Production: run behind HTTPS and set `SESSION_COOKIE_SECURE=True`.
