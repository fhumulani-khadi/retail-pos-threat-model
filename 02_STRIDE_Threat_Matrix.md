## 1. Method
Threats are identified per trust boundary (TB1 to TB4, defined in 01_Asset_and_Trust_Boundary_Inventory.md) using *STRIDE*, then scored with the README method:

*Risk score = Likelihood (1-5) × Impact (1-5)*

| Score | Rating |
| :--- | :--- |
| *1-6* | Low |
| *7-12* | Medium |
| *13-18* | High |
| *19-25* | Critical |

* *Inherent risk:* exposure before controls.
* *Residual risk:* exposure after the listed controls are in place and working.
* Scores are analyst judgment based on the assumptions A1 to A3 and are meant to be challenged and re-scored as the design changes.

---

## 2. Threat Summary Matrix

| ID | Threat | STRIDE | Boundary | Assets | Inherent | Residual |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| *T1* | Stolen or cloned terminal authenticating to the cloud | Spoofing | TB2 | AST-02, AST-05 | 15 (High) | 8 (Medium) |
| *T2* | Staff credential theft or phishing | Spoofing | TB1, TB2 | AST-01, AST-04 | 16 (High) | 6 (Low) |
| *T3* | Tampering with queued offline transactions | Tampering | TB1 | AST-03 | 16 (High) | 4 (Low) |
| *T4* | Replay or duplicate transactions on resync | Tampering / Repudiation | TB2 | AST-01, AST-03, AST-04 | 16 (High) | 6 (Low) |
| *T5* | Disputed approvals and unreliable offline timestamps | Repudiation | TB1, TB3 | AST-03, AST-04 | 9 (Medium) | 4 (Low) |
| *T6* | Privileged admin identity compromise or abuse | Elevation of Privilege | TB3 | AST-07, AST-04, AST-06 | 10 (Medium) | 5 (Low) |
| *T7* | Sensitive data exposed in logs and diagnostics | Information Disclosure | TB2, TB3 | AST-01, AST-02, AST-06 | 9 (Medium) | 3 (Low) |
| *T8* | Branch sync flood overwhelming the API | Denial of Service | TB2 | AST-06 | 12 (Medium) | 6 (Low) |
| *T9* | Malware or ransomware halting branch POS | Denial of Service | TB1 | AST-03, AST-05 | 12 (Medium) | 6 (Low) |
| *T10* | Cross-branch data access (BOLA) | Elevation of Privilege | TB3 | AST-04, AST-06 | 12 (Medium) | 4 (Low) |
| *T11* | Compromised terminal attempts to capture card data | Information Disclosure | TB1, TB4 | AST-01, AST-05 | 15 (High) | 5 (Low) |
| *T12* | Tampered or rogue card reader | Tampering / Spoofing | TB4 | AST-01 | 15 (High) | 10 (Medium) |

### STRIDE Coverage

| Category | Threats |
| :--- | :--- |
| Spoofing | T1, T2, T12 |
| Tampering | T3, T4, T12 |
| Repudiation | T4, T5 |
| Information Disclosure | T7, T11 |
| Denial of Service | T8, T9 |
| Elevation of Privilege | T6, T10 |

---

## 3. Detailed Threat Analysis

### T1: Stolen or cloned terminal authenticating to the cloud
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Spoofing |
| *Boundary / Asset* | TB2 / AST-02, AST-05 |
| *Scenario* | A terminal or edge device is stolen, or its client certificate is copied to another machine, and used to submit fake batch sales or request another branch's data. |
| *Inherent risk* | Likelihood 3 × Impact 5 = *15 (High)* |
| *Controls* | TPM-bound, non-exportable device certificates; mTLS over TLS 1.3; Entra ID Conditional Access (compliant device check); short-lived JWTs; certificate revocation and MDM lock/wipe; certificate bound to a single branch_id; APIM per-branch quotas |
| *Detection* | Entra ID sign-in logs showing a new device or location; APIM analytics showing abnormal volume from a branch; certificate used from an unexpected IP; Sentinel alert on both |
| *Residual risk* | Likelihood 2 × Impact 4 = *8 (Medium)* |

### T2: Staff credential theft or phishing
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Spoofing |
| *Boundary / Asset* | TB1, TB2 / AST-01, AST-04 |
| *Scenario* | An attacker obtains a store manager's Entra ID credentials, or a cashier's badge and PIN (phishing, shoulder surfing, shared PINs), and approves fraudulent refunds, voids, or price overrides. |
| *Inherent risk* | Likelihood 4 × Impact 4 = *16 (High)* |
| *Controls* | Entra ID MFA with phishing-resistant methods for managers; Conditional Access; PIN lockout after failed attempts; no shared logins; refund and override limits with dual approval above a threshold; staff awareness training |
| *Detection* | Entra ID risky sign-in and impossible travel alerts; spikes in voids or refunds per user; after-hours approvals |
| *Residual risk* | Likelihood 2 × Impact 3 = *6 (Low)* |

### T3: Tampering with queued offline transactions
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Tampering |
| *Boundary / Asset* | TB1 / AST-03 |
| *Scenario* | Someone with physical or local access changes or deletes queued sales (amounts, SKUs, payment status) while the branch is offline, before they sync. |
| *Inherent risk* | Likelihood 4 × Impact 4 = *16 (High)* |
| *Controls* | AES-256 encrypted queue; per-record HMAC with the key held in the TPM or OS key store; kiosk mode; USB mass-storage blocked; no local admin rights; server-side recalculation of totals and HMAC verification on sync |
| *Detection* | HMAC verification failures on sync; gaps in sequence numbers; EDR file integrity alerts; end-of-day reconciliation variance |
| *Residual risk* | Likelihood 1 × Impact 4 = *4 (Low)* |

### T4: Replay or duplicate transactions on resync
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Tampering / Repudiation |
| *Boundary / Asset* | TB2 / AST-01, AST-03, AST-04 |
| *Scenario* | A captured batch is replayed, or a branch reconnects and resends transactions that were already processed, creating duplicate sales or refunds and inflating revenue. |
| *Inherent risk* | Likelihood 4 × Impact 4 = *16 (High)* |
| *Controls* | Unique transaction IDs and idempotency keys; monotonic per-terminal sequence numbers; server-side duplicate detection; signed batches with a timestamp window; mTLS over TLS 1.3 |
| *Detection* | Duplicate-key rejections in App Service logs; sequence gap or overlap alerts; spike in rejected batches per branch |
| *Residual risk* | Likelihood 2 × Impact 3 = *6 (Low)* |

### T5: Disputed approvals and unreliable offline timestamps
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Repudiation |
| *Boundary / Asset* | TB1, TB3 / AST-03, AST-04 |
| *Scenario* | A manager or cashier denies approving a void or refund, or terminal clock drift (or a deliberate clock change) makes offline timestamps untrustworthy, weakening the audit trail and reconciliation. |
| *Inherent risk* | Likelihood 3 × Impact 3 = *9 (Medium)* |
| *Controls* | Named accounts only; approvals recorded with user ID, terminal ID, and a signed record; server-assigned receipt time stored next to local time; time sync with a drift limit and rejection of batches with excessive skew; append-only audit logging in Azure SQL, forwarded to Log Analytics |
| *Detection* | Clock skew above threshold at sync; approvals with no matching user ID; gaps in audit log sequence |
| *Residual risk* | Likelihood 2 × Impact 2 = *4 (Low)* |

### T6: Privileged admin identity compromise or abuse
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Elevation of Privilege |
| *Boundary / Asset* | TB3 / AST-07, AST-04, AST-06 |
| *Scenario* | A cloud or security admin account is compromised or misused to change APIM policy, weaken Conditional Access, alter SQL data, or tamper with audit logs. |
| *Inherent risk* | Likelihood 2 × Impact 5 = *10 (Medium)* |
| *Controls* | PIM just-in-time role activation with approval; FIDO2 MFA; separate admin accounts; Conditional Access for admins; monitored break-glass accounts; Azure SQL auditing to immutable storage; Azure Policy and change management |
| *Detection* | PIM activation alerts; Entra ID audit log changes to Conditional Access; Azure Activity Log entries for APIM policy edits; Sentinel analytics rules |
| *Residual risk* | Likelihood 1 × Impact 5 = *5 (Low)* |

### T7: Sensitive data exposed in logs and diagnostics
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Information Disclosure |
| *Boundary / Asset* | TB2, TB3 / AST-01, AST-02, AST-06 |
| *Scenario* | JWTs, payment tokens, or certificate details are written into APIM, App Service, or edge logs and are visible to support staff or to an attacker with log access. |
| *Inherent risk* | Likelihood 3 × Impact 3 = *9 (Medium)* |
| *Controls* | APIM policies that mask or drop Authorization headers and token fields; secrets in Azure Key Vault with managed identities; least-privilege RBAC on Log Analytics; log retention limits; encrypted diagnostic storage |
| *Detection* | Scheduled log scans for token patterns; Defender for Cloud secret exposure alerts; Key Vault access logs |
| *Residual risk* | Likelihood 1 × Impact 3 = *3 (Low)* |

### T8: Branch sync flood overwhelming the API
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Denial of Service |
| *Boundary / Asset* | TB2 / AST-06 |
| *Scenario* | A faulty or compromised edge service, or many branches reconnecting at once after an outage, floods APIM and App Service with sync requests, delaying pricing and inventory updates for every branch. |
| *Inherent risk* | Likelihood 4 × Impact 3 = *12 (Medium)* |
| *Controls* | APIM rate limiting and per-branch quotas; exponential backoff with jitter on the edge sync service; queue back-pressure; App Service autoscaling; WAF in front of APIM |
| *Detection* | APIM request rate and HTTP 429 metrics; App Service CPU and latency alerts; per-branch anomaly alerts |
| *Residual risk* | Likelihood 2 × Impact 3 = *6 (Low)* |

### T9: Malware or ransomware halting branch POS
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Denial of Service |
| *Boundary / Asset* | TB1 / AST-03, AST-05 |
| *Scenario* | Malware introduced from a USB device or a malicious download encrypts or disables a terminal and its offline queue, stopping trading and risking loss of unsynced sales. |
| *Inherent risk* | Likelihood 3 × Impact 4 = *12 (Medium)* |
| *Controls* | Application allow-listing; USB mass-storage blocked; kiosk mode; EDR (Defender for Endpoint); patching; standard gold image for fast reimaging; frequent sync to limit unsynced data; least privilege |
| *Detection* | EDR alerts; device heartbeat loss; spikes in terminals going offline; file change anomalies |
| *Residual risk* | Likelihood 2 × Impact 3 = *6 (Low)* |

### T10: Cross-branch data access (BOLA)
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Elevation of Privilege |
| *Boundary / Asset* | TB3 / AST-04, AST-06 |
| *Scenario* | A valid branch identity changes the branch_id or object IDs in a request to read or write another branch's sales, pricing, or stock data. |
| *Inherent risk* | Likelihood 3 × Impact 4 = *12 (Medium)* |
| *Controls* | Server-side enforcement of the branch_id JWT claim on every request; object-level authorization checks; Azure SQL row-level security; parameterized queries; APIM schema validation |
| *Detection* | HTTP 403 spikes where the claim does not match the requested branch; Azure SQL audit logs showing cross-branch queries; per-identity anomaly alerts |
| *Residual risk* | Likelihood 1 × Impact 4 = *4 (Low)* |

### T11: Compromised terminal attempts to capture card data
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Information Disclosure |
| *Boundary / Asset* | TB1, TB4 / AST-01, AST-05 |
| *Scenario* | Malware on a POS terminal tries to scrape card data from memory or from the reader's USB link, which would break Assumption A1. |
| *Inherent risk* | Likelihood 3 × Impact 5 = *15 (High)* |
| *Controls* | P2PE (the terminal holds no decryption keys); application allow-listing; kiosk mode; USB mass-storage blocked; EDR on terminals; only tokens stored in POS and cloud databases |
| *Detection* | EDR alerts; unsigned binary execution events; unexpected USB device events |
| *Residual risk* | Likelihood 1 × Impact 5 = *5 (Low)* |

### T12: Tampered or rogue card reader
| Field | Detail |
| :--- | :--- |
| *STRIDE* | Tampering / Spoofing |
| *Boundary / Asset* | TB4 / AST-01 |
| *Scenario* | A reader is swapped or fitted with a skimmer, or a rogue reader is plugged into a register, so card data bypasses P2PE protection. |
| *Inherent risk* | Likelihood 3 × Impact 5 = *15 (High)* |
| *Controls* | Tamper-evident seals; regular physical inspections; reader serial number inventory; gateway rejects unregistered reader IDs; keys injected only by the validated P2PE provider |
| *Detection* | Unknown reader ID rejected by the gateway; failed inspection checks; unexpected peripheral changes on a terminal |
| *Residual risk* | Likelihood 2 × Impact 5 = *10 (Medium)* |

---

## 4. Residual Risk Summary

| Rating | Inherent | Residual |
| :--- | :--- | :--- |
| Critical (19-25) | 0 | 0 |
| High (13-18) | 6 (T1, T2, T3, T4, T11, T12) | 0 |
| Medium (7-12) | 6 (T5, T6, T7, T8, T9, T10) | 2 (T1, T12) |
| Low (1-6) | 0 | 10 |

*Remaining medium risks:* T1 (stolen terminal) and T12 (tampered reader) both depend on physical security in branches, so they cannot be fully removed with technical controls. Treatment: accept with monitoring, regular store inspections, and the incident response steps in 03_Incident_Response_and_ITIL_Playbook.md.
