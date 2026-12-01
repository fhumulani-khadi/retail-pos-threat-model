## 1. Purpose and Scope
This playbook turns the threat model into day-to-day operations. It maps each preventative control to the threats in 02_STRIDE_Threat_Matrix.md, defines how 2nd-line support detects, triages, contains, and escalates incidents, and sets out runbooks for the highest-risk scenarios.

It follows *ITIL v4 Incident Management* (log, categorize, prioritize, investigate, resolve, close) and is mapped to *NIST CSF 2.0*. It is a modeled playbook for the architecture in this repository. Response times are illustrative and would be set by the organization's service agreements.

---

## 2. Preventative Controls Mapped to Threats

| Control | Threats Addressed | Owner | Detection Source |
| :--- | :--- | :--- | :--- |
| TPM-bound device certificates, mTLS over TLS 1.3 | T1, T4 | Cloud / Security Admin | APIM gateway logs, certificate inventory |
| Entra ID Conditional Access (compliant device, MFA) | T1, T2, T6 | Cloud / Security Admin | Entra ID sign-in logs |
| PIM just-in-time admin roles, FIDO2 MFA | T6 | Cloud / Security Admin | Entra ID audit logs, Azure Activity Log |
| Encrypted offline queue with per-record HMAC | T3 | Platform / App Team | App Service logs (HMAC verification events) |
| Idempotency keys, sequence numbers, timestamp window | T4, T5 | Platform / App Team | App Service logs (duplicate and gap events) |
| APIM rate limiting, per-branch quotas, WAF | T8 | Cloud / Security Admin | APIM metrics (HTTP 429), App Service metrics |
| branch_id claim enforcement, SQL row-level security | T10 | Platform / App Team | APIM 403 logs, Azure SQL audit logs |
| Token masking in APIM policies, Key Vault with managed identities | T7 | Cloud / Security Admin | Defender for Cloud, Key Vault logs |
| Application allow-listing, kiosk mode, USB blocked, EDR | T9, T11 | Endpoint / Desktop Team | EDR alerts |
| P2PE, reader inventory, tamper-evident seals, gateway reader allow-list | T11, T12 | Store Operations + Payment Provider | Gateway rejection reports, inspection checklists |
| Refund and override limits, dual approval | T2 | Store Operations | Void and refund reports |
| Azure SQL auditing to immutable storage | T5, T6 | Cloud / Security Admin | Log Analytics, Microsoft Sentinel |

---

## 3. Roles and Responsibilities

| Role | In an Incident |
| :--- | :--- |
| *2nd-Line Support Analyst* | Owns the ticket. Triage, read-only log review, inspect failed batch queues, restart the Store Edge Sync Service, trigger branch resyncs, coordinate with the store, escalate. Cannot alter sales records. |
| *Cloud / Security Admin (3rd line)* | Revoke certificates, block devices, MDM lock/wipe, change APIM policy and quotas, Conditional Access changes. Uses PIM for elevated access. |
| *Platform / App Team (3rd line)* | Application and data fixes, reconciliation scripts, root cause analysis of sync logic. |
| *Store Manager* | Confirms physical status of devices, secures equipment, approves business decisions at the branch (for example, switching to a backup terminal). |
| *Incident Manager* | Runs P1 and P2 incidents: communications, escalation, and the post-incident review. |

---

## 4. Incident Categorization and Priority

*Categories:* Identity and Access, Data Integrity, Availability, Payment Security, Endpoint Security.

*Priority = Impact × Urgency (ITIL matrix)*

| Impact \ Urgency | High (spreading or ongoing) | Medium | Low |
| :--- | :--- | :--- | :--- |
| *High* (multi-branch, financial or card data risk) | *P1* | *P1* | *P2* |
| *Medium* (single branch affected) | *P2* | *P3* | *P3* |
| *Low* (no business impact yet) | *P3* | *P4* | *P4* |

| Priority | First Response (illustrative) | Update Frequency |
| :--- | :--- | :--- |
| *P1* | 15 minutes | Every 30 minutes |
| *P2* | 30 minutes | Every 2 hours |
| *P3* | 4 business hours | Daily |
| *P4* | Next business day | On resolution |

Any suspected capture of card data, or confirmed tampering with transaction integrity, is treated as *P1* until ruled out.

---

## 5. Detection: Alert Catalogue

| ID | Alert Condition | Source | Threat | Default Priority | Runbook |
| :--- | :--- | :--- | :--- | :--- | :--- |
| A-01 | Burst of failed sign-ins or a risky sign-in for a manager or admin account | Entra ID sign-in logs | T2, T6 | P2 | RB-05 |
| A-02 | Device certificate used from a new IP or an unexpected location | APIM gateway logs | T1 | P2 | RB-01 |
| A-03 | Any HMAC verification failure on sync | App Service logs | T3 | P2 | RB-02 |
| A-04 | Duplicate-key rejections above threshold, or a sequence gap or overlap | App Service logs | T4 | P3 | RB-02 |
| A-05 | HTTP 429 spike or request rate far above baseline for a branch | APIM metrics | T8 | P3 (P2 if multi-branch) | RB-03 |
| A-06 | HTTP 403 where the branch_id claim does not match the requested branch | APIM gateway logs | T10 | P2 | RB-01 |
| A-07 | PIM activation outside a change window, or a Conditional Access policy change | Entra ID audit logs | T6 | P2 | RB-05 |
| A-08 | EDR malware alert, unsigned binary execution, or unexpected USB device on a terminal | EDR | T9, T11 | P2 (P1 if card data suspected) | RB-04 |
| A-09 | Payment gateway rejects an unregistered reader ID | Gateway reports | T12 | P1 | RB-04 |
| A-10 | Void or refund volume far above a user's or branch's baseline | POS and SQL reports | T2 | P3 | RB-05 |
| A-11 | Terminal clock skew above the allowed drift at sync | App Service logs | T5 | P4 | RB-02 |

*Sample detection logic (Microsoft Sentinel, KQL).* Adjust table and field names to your workspace:

kql
// A-01: burst of failed sign-ins per user in 15 minutes
SigninLogs
| where TimeGenerated > ago(15m)
| where ResultType != 0
| summarize Failures = count(), IPs = dcount(IPAddress) by UserPrincipalName
| where Failures >= 5


kql
// A-05: HTTP 429 spike on APIM in 10 minutes
ApiManagementGatewayLogs
| where TimeGenerated > ago(10m)
| where ResponseCode == 429
| summarize Throttled = count() by CallerIpAddress, bin(TimeGenerated, 1m)
| where Throttled > 100


---

## 6. 2nd-Line Incident Workflow (ITIL)

1. *Detect and log:* Alert or store call creates a ticket. Record time, branch, terminal ID, reporter, and the alert ID.
2. *Categorize and prioritize:* Choose the category and set priority from the matrix in Section 4.
3. *Initial triage:* Confirm the alert is real. Check related logs, whether other branches are affected, and whether it matches a known problem.
4. *Contain:* Take the safe actions your role allows (for example, stop a terminal from trading, pause a resync). Escalate for actions that need 3rd-line rights.
5. *Escalate:* Functional escalation to the Cloud / Security Admin or Platform / App Team. Hierarchical escalation to the Incident Manager for P1 and P2.
6. *Investigate and resolve:* Fix the cause or apply a workaround, then confirm with the store that trading and sync are normal.
7. *Close:* Record the resolution, evidence location, and category. Get confirmation from the affected store.
8. *Review:* Run a post-incident review for every P1 and P2 (Section 8).

*Golden rules for 2nd line:*
* Preserve evidence. Do not delete queued batches, wipe devices, or clear logs without approval.
* Never alter sales records. Quarantine and escalate.
* Record every action in the ticket with a timestamp.

---

## 7. Runbooks

### RB-01: Stolen or Cloned Terminal / Cross-Branch Access (T1, T10)
*Trigger:* A-02, A-06, a store reporting a missing terminal, or a terminal active outside trading hours.
*Priority:* P2, or P1 if fraudulent batches are accepted or several branches are involved.

| Stage | Actions |
| :--- | :--- |
| *Triage* | Identify the device ID and branch. Ask the Store Manager to confirm the terminal is physically present. Check Entra ID sign-in logs and APIM logs for source IPs, request volume, and the branch_id values requested. Check whether any batches were accepted since the first suspicious event. |
| *Contain* | Escalate to the Cloud / Security Admin to revoke the device certificate, block the device in Conditional Access, and lock or wipe it through MDM if it is missing. 2nd line stops the Store Edge Sync Service on a terminal that is still in the store. |
| *Escalate* | Security Admin (revocation), Platform / App Team (identify and flag suspect transactions), Incident Manager. |
| *Recover* | Re-enroll the terminal with a new certificate. Resync. Platform team reviews and reconciles flagged transactions with the branch. |
| *Evidence* | APIM and sign-in log exports, device ID, certificate serial, timeline of accepted batches. |

### RB-02: Offline Queue Integrity, Replay, and Clock Issues (T3, T4, T5)
*Trigger:* A-03, A-04, A-11, or end-of-day reconciliation variance.
*Priority:* P2 for any HMAC failure, P3 for duplicates or sequence gaps, P4 for minor clock skew.

| Stage | Actions |
| :--- | :--- |
| *Triage* | Identify the branch, terminal, and batch IDs. Count failures and compare to the normal baseline. Check whether the pattern is a technical fault (for example, a crash during write, a reconnect storm) or suspicious (for example, edited amounts). Review sequence numbers for gaps and overlaps. |
| *Contain* | Do not delete or edit the affected batches. Inspect them through the failed batch queue and mark them quarantined. Ask the Security Admin to block sync from the terminal if tampering is suspected. 2nd line may restart the Store Edge Sync Service for pure fault cases. |
| *Escalate* | Platform / App Team for HMAC and idempotency analysis. Security Admin and Incident Manager if tampering is suspected (treat as P1 if multiple terminals are affected). |
| *Recover* | Reconcile with the branch end-of-day figures. Replay only validated records, relying on idempotency keys to prevent duplicates. Fix clock sync where drift was the cause. |
| *Evidence* | Batch IDs, HMAC failure logs, sequence report, end-of-day reconciliation report. |

### RB-03: Sync Flood / API Degradation (T8)
*Trigger:* A-05, slow price or stock updates across branches.
*Priority:* P3, or P2 when several branches are affected.

| Stage | Actions |
| :--- | :--- |
| *Triage* | Identify the top callers by branch in APIM. Check for a recent regional outage (a reconnect storm after an outage is expected) compared with one abnormal caller. Check App Service CPU, latency, and instance count. |
| *Contain* | For a reconnect storm, confirm client backoff is working and ask the Admin to scale up App Service if needed. For a single abusive or faulty caller, ask the Admin to apply a stricter per-branch quota or a temporary block. |
| *Escalate* | Cloud / Security Admin, and Platform / App Team if the edge sync service is misbehaving. |
| *Recover* | Confirm queues drain and 429 rates return to baseline. Remove temporary blocks and quotas after the store confirms normal sync. |
| *Evidence* | APIM metrics export, caller list, scaling actions taken. |

### RB-04: Suspected Card Data Capture or Tampered Reader (T9, T11, T12)
*Trigger:* A-08 on a payment-handling terminal, A-09, a broken tamper seal, or an unknown device attached to a register.
*Priority:* P1 until ruled out.

| Stage | Actions |
| :--- | :--- |
| *Triage* | Confirm the terminal, reader serial number, and branch. Ask the Store Manager to inspect the reader and seals, and to photograph any unknown device. Check EDR for related alerts and the gateway for rejected or unusual reader IDs. |
| *Contain* | Take the terminal and reader out of service immediately and move trading to another terminal. Do not power off, reimage, or wipe before the Security Admin confirms evidence has been captured. Keep the suspect reader sealed and safe. |
| *Escalate* | Security Admin and Incident Manager immediately. Management and compliance decide on formal notification to the payment gateway, the acquirer, and any other parties, according to the agreements and regulations that apply. |
| *Recover* | Replace the reader through the validated P2PE provider with proper key injection. Reimage the terminal from the gold image. Inspect other readers in the same branch and region. |
| *Evidence* | Reader serial numbers, photos, EDR and gateway logs, chain-of-custody record for removed hardware. |

### RB-05: Privileged or Staff Account Compromise (T2, T6)
*Trigger:* A-01, A-07, A-10.
*Priority:* P2, or P1 if an admin account is involved or changes were made.

| Stage | Actions |
| :--- | :--- |
| *Triage* | Identify the account, sign-in locations and devices, and what actions followed the sign-in. For admin accounts, check PIM activation history and Azure Activity Log changes. For store accounts, review voids, refunds, and overrides. |
| *Contain* | Escalate for the Security Admin to disable the account, revoke sessions and tokens, and require a credential reset with MFA re-registration. Review recent Conditional Access, APIM policy, and role assignment changes and reverse any that were not approved. |
| *Escalate* | Security Admin, Incident Manager, and Store Operations for fraudulent refunds. |
| *Recover* | Reinstate the account after verification. Reverse or flag fraudulent transactions with the branch and finance. Strengthen controls where the attacker succeeded (for example, enforce phishing-resistant MFA). |
| *Evidence* | Sign-in logs, audit logs, list of actions performed, ticket timeline. |

---

## 8. Post-Incident Review (PIR)

Held within 5 business days of closing every P1 and P2. Blameless and focused on learning.

| Section | Content |
| :--- | :--- |
| *Summary* | What happened, impact, duration, priority, and affected branches. |
| *Timeline* | Detection, triage, containment, escalation, and resolution times, with the actions taken. |
| *Root cause* | Five whys, plus contributing factors (technical, process, people). |
| *What worked / what didn't* | Alerts that fired, alerts that missed, delays in escalation, gaps in the runbook. |
| *Actions* | Each action has an owner and a due date. Examples: new alert rule, control change, training, runbook update. |
| *Threat model update* | Add or re-score threats in 02_STRIDE_Threat_Matrix.md, and update residual risk. |
| *ITIL records* | Link to a *Problem record* for recurring or unresolved causes and to a *Change request* for control changes. |

*Metrics tracked:* mean time to detect (MTTD), mean time to respond (MTTR), percentage of incidents escalated correctly the first time, number of repeat incidents per category.

---

## 9. NIST CSF 2.0 Mapping

| Function | How This Playbook Supports It |
| :--- | :--- |
| *Govern* | Defined roles, priority matrix, escalation paths, and PIR process; threat scoring method in the README. |
| *Identify* | Asset inventory and trust boundaries (file 01); STRIDE matrix (file 02). |
| *Protect* | Preventative controls table (Section 2): mTLS, Conditional Access, PIM, P2PE, EDR, allow-listing. |
| *Detect* | Alert catalogue and sample KQL (Section 5). |
| *Respond* | Workflow (Section 6) and runbooks RB-01 to RB-05. |
| *Recover* | Recovery steps in each runbook, reconciliation, reimaging, re-enrollment, and the PIR (Section 8). |
