# SENTINEL – AI-Powered Secure QR Authentication, AI Text Detection & Humanization, Digital Trust Platform

**Building a Safer and More Secure Digital World**

## About the Project

SENTINEL is an AI-powered digital security platform designed to provide secure QR authentication, AI text detection and humanization, phishing prevention, and digital product and document verification.

We developed this project through teamwork and collaboration. All team members worked together, shared ideas, and contributed to different modules to build an integrated digital trust and security platform.

## Project Demo

Watch our project demonstration:
https://youtu.be/qxdz35sK6_g?si=8GzamVhvYZrWuFmj

## Technologies Used

- Python and Flask
- SQLite Database
- HTML, CSS and JavaScript
- Post-Quantum Cryptography (ML-DSA-65)
- SHA-256 Hashing
- AES-256-GCM Encryption
- ChaCha20-Poly1305
- HMAC-SHA256
- PBKDF2-HMAC-SHA256

## Key Features

- Secure QR Code Generation and Verification
- ML-DSA-65 Post-Quantum Digital Signatures
- AI Text Detection with Sentence-Level Analysis
- AI Text Humanization
- Phishing URL Detection
- Product and Document Verification
- SHA-256 Integrity Checking
- AES-256-GCM Private Key Protection
- HMAC-SHA256 Data Authentication
- Reviews and Voting System
- Interactive Responsive Dashboard

## Installation and Setup

### 1. Clone Repository

```powershell
git clone https://github.com/rabiabas350/SENTINEL.git
cd SENTINEL
```

### 2. Create Virtual Environment

```powershell
python -m venv venv
```

### 3. Activate Virtual Environment

```powershell
.\venv\Scripts\Activate.ps1
```

If execution is blocked:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

### 4. Install Dependencies

```powershell
pip install -r requirements.txt
```

### 5. Verify ML-DSA Installation

```powershell
python -c "from pqcrypto.sign.ml_dsa_65 import generate_keypair; print('ML-DSA OK')"
```

### 6. Run Application

```powershell
python app.py
```

Open in browser:

http://127.0.0.1:5000

## Security Notes

- ML-DSA-65 signatures are stored server-side; QR codes contain an identifier and SHA-256 hash.
- Private keys are encrypted using AES-256-GCM.
- Passwords are protected using PBKDF2-HMAC-SHA256.
- Phishing detection uses rule-based URL scoring. URLs are not fetched or opened.
- The AI text detector provides estimates, not guaranteed proof of AI-generated content.
- For production deployment, HTTPS and secure session cookies should be enabled.

## Teamwork & Collaboration

We worked together as a team, divided responsibilities, shared technical ideas, and collaborated throughout the development process.

---

**SENTINEL – Together Towards a Secure Digital Future.**
