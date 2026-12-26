# NexusPrime PII Leak & Compliance Scanner (Community Edition)

![Python 3.9+](https://shields.io)
![Dependencies](https://shields.io)
![Compliance](https://shields.io)
![Publisher](https://shields.io)

A zero-dependency, diagnostic-only CLI scanner built for CTOs, DevSecOps engineers, and AI developers to audit raw text, application logs, and JSON payloads for exposed Personally Identifiable Information (PII) and leaked API credentials before sending data to third-party LLMs.

---

## Why Use This Scanner?

Before integrating external LLM APIs or shipping AI pipelines to production, engineering teams need a fast, air-gapped way to verify whether customer identifiers or secret keys are leaking into logs and prompts.

* **100% Pure Python Standard Library:** Runs immediately on any server, container, or developer workstation with zero `pip install` requirements.
* **Air-Gapped & Privacy-First:** Executes locally with zero outbound network calls. Terminal previews automatically mask matched values so raw secrets are never printed in plain text.
* **India DPDP Act 2023 & GDPR Mapped:** Flags Indian PAN cards, Aadhaar numbers, Luhn-verified payment cards, cloud/LLM API keys (`sk-...`, `AKIA...`), emails, phone numbers, and IPv4 addresses.
* **Cryptographic Publisher Integrity Seal:** Protected by SHA-256 attribution verification (`Suite ID: NPA-DPDP-GDPR-CE-2026`) by **Nexus Prime Assets**.
* **CI/CD Exit Codes:** Returns exit code `1` when leaks are detected and `0` when clean.

---

## Quickstart

Download `nexus_pii_scanner.py` and run immediately:

    # 1. Run the built-in diagnostic demo (no input file required)
    python3 nexus_pii_scanner.py --demo

    # 2. Scan a local application log, text, or JSON file
    python3 nexus_pii_scanner.py --file ./sample_app.log

    # 3. Scan an inline prompt string
    python3 nexus_pii_scanner.py --text "Forwarding ticket for PAN ABCDE1234F to +91-9876543210"

---

## Sample Terminal Output
<img width="1070" height="2158" alt="17747" src="https://github.com/user-attachments/assets/91c10c4f-36ba-447d-8acf-88815fc7d93a" />

    4==============================================================================
      NexusPrime PII Leak & Compliance Scanner
      Community Edition v1.0.0 (Diagnostic Only) | Suite ID: NPA-DPDP-GDPR-CE-2026
      Copyright (c) 2026 Nexus Prime Assets. All Rights Reserved.
    ==============================================================================
      Target Scanned : Built-in Enterprise AI Log Sample (--demo)
      Scan Timestamp : 2026-12-26 16:17:40 UTC
      Lines Analyzed : 5
      Total Exposures: 7
      Overall Status : CRITICAL EXPOSURE (Immediate Remediation Required)
    ------------------------------------------------------------------------------
      SEVERITY BREAKDOWN -> CRITICAL: 3 | HIGH: 3 | MEDIUM: 1
    ------------------------------------------------------------------------------
      DETECTED EXPOSURES (Diagnostic Preview):
      LINE   SEVERITY   CATEGORY                            REDACTED SAMPLE
      ----   --------   ---------------------------------   ------------------
      1      MEDIUM     IPv4 Network Address                192**********88
             Compliance Impact: GDPR Recital 30 (Online Identifiers)
      2      HIGH       Email Address                       aar**********************in
             Compliance Impact: GDPR Art. 6 & 25 / DPDP Act 2023
      2      HIGH       Phone Number (International / IN)   +91********10
             Compliance Impact: GDPR Art. 25 / DPDP Act 2023
      3      CRITICAL   Indian Aadhaar Number               451*********12
             Compliance Impact: India DPDP Act 2023 / Aadhaar Act
      3      HIGH       Indian Permanent Account Number (P  ABC*****4F
             Compliance Impact: India DPDP Act 2023 Sec. 4
      4      CRITICAL   LLM / Cloud API Secret Key          sk-**********************************98
             Compliance Impact: GDPR Art. 32 / SOC2 CC6.1
      5      CRITICAL   Payment Card Number (PAN/PCI)       453***********66
             Compliance Impact: PCI-DSS / DPDP Act 2023 Sec. 8
    ==============================================================================
      DIAGNOSTIC LIMITATION & ENTERPRISE REMEDIATION NOTICE
    ------------------------------------------------------------------------------
      This Community Edition performs read-only leak detection.
      To automatically intercept, tokenize, restore LLM payloads, and generate
      tamper-evident SHA-256 compliance audit logs in production:

      -> Upgrade to : NexusPrime PII Shield v2.4
      -> Storefront : https://payhip.com
      -> CTO Promo  : Use code 'PILOT2026' for $600 USD Flat ($175 OFF Standard $775 Enterprise License)
    ==============================================================================

---

## Community Scanner vs. NexusPrime PII Shield v2.4

The open-source Community Edition identifies where your data is exposed. When you are ready to actively protect live AI traffic and pass enterprise vendor security reviews, upgrade to **NexusPrime PII Shield v2.4**:

| Capability | Community Scanner (Free) | NexusPrime PII Shield v2.4 (Enterprise) |
| :--- | :---: | :---: |
| **Read-Only PII & Secret Detection** | Yes | Yes |
| **DPDP Act 2023 & GDPR Risk Summary** | Yes | Yes |
| **Zero External Dependencies (Pure Python)** | Yes | Yes |
| **Real-Time Inline Sanitization Middleware** | No | **Yes (Drop-in API/LLM Wrapper)** |
| **Reversible Vaultless Tokenization & Restoration** | No | **Yes (Safe LLM Round-Trip Rehydration)** |
| **Tamper-Evident SHA-256 `compliance_audit_log.json`** | No | **Yes (Cryptographic Audit Trail)** |
| **Hardware-Bound Commercial License & Policy Matrix** | No | **Yes (SOC2 / ISO-27001 Ready)** |

---

## Upgrade to NexusPrime PII Shield v2.4

Deploy automated PII masking, reversible LLM payload restoration, and cryptographic audit logging in minutes:

* **Official Storefront:** [Get NexusPrime PII Shield v2.4 on Payhip](https://payhip.com)
* **Standard Enterprise License:** $775 USD
* **Year-End CTO Pilot Offer:** Apply coupon code **`PILOT2026`** at checkout for **$175 OFF ($600 USD flat)**.
