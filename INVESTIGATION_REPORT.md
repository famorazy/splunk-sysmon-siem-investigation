# Encoded PowerShell Investigation Report

## Case Information

| Field | Value |
| --- | --- |
| Case reference | SOC-LAB-001 |
| Analyst | Oluwafemi Ajiboye |
| Investigation date | 12 August 2026 |
| Validation retest date | 13 August 2026 |
| Data source | Microsoft Sysmon Operational log |
| SIEM platform | Splunk Cloud |
| Time basis | UTC for Splunk events; WAT after endpoint correction |
| Initial severity | Medium |
| Investigation status | Closed |
| Final disposition | Expected controlled lab activity |

## 1. Executive Summary

A Splunk detection identified a Windows PowerShell process using `-NoProfile`, `-ExecutionPolicy Bypass` and `-EncodedCommand`. These parameters can be used to conceal command content or alter normal execution controls, so the event required analyst review.

Investigation confirmed that the execution was generated as part of an authorised security lab. The event ran under the expected local user and corresponded with the controlled creation of harmless marker files.

The monitoring pipeline successfully collected the event, detected the indicators and delivered email notifications. Repeated notifications also exposed an alert-tuning issue caused by an over-broad search window.

No claim of a real compromise was made. A second controlled test on 13 August validated the reusable detection and exposed a Windows time-zone configuration issue that was subsequently corrected.

## 2. Investigation Objective

The investigation was performed to validate that the security monitoring environment could:

- Collect Windows process telemetry.
- Forward Sysmon events into Splunk Cloud.
- Detect encoded PowerShell execution.
- Present sufficient process context for analyst review.
- Generate a scheduled security alert.
- Deliver an email notification.
- Support an evidence-based disposition.

## 3. Scope

The investigation covered:

- Sysmon process-creation events.
- PowerShell command-line indicators.
- Executing user and endpoint.
- Process and parent-process paths.
- Controlled marker-file creation.
- Splunk scheduled-alert behaviour.
- Email notification delivery.
- False-positive and alert-fatigue considerations.

## 4. Data Collection

The endpoint forwarded the following Windows event channel:

`Microsoft-Windows-Sysmon/Operational`

The configured Splunk sourcetype was:

`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

During the baseline search, 49,855 events were available.

| Sysmon Event ID | Description | Count |
| --- | --- | ---: |
| 1 | Process creation | 25,014 |
| 5 | Process termination | 24,837 |
| 4 | Sysmon service state change | 2 |
| 255 | Sysmon internal error | 2 |

The dominance of Event IDs 1 and 5 was consistent with process monitoring on the lab endpoint. Event ID 255 should still be reviewed when troubleshooting telemetry health.

## 5. Detection Details

The controlled event was recorded at:

`2026-08-12 16:01:50.071 UTC`

| Field | Observed value |
| --- | --- |
| Host | DESKTOP-BP75RA6 |
| User | DESKTOP-BP75RA6\User |
| Process | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| Parent process | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| Indicators | `-NoProfile`, `-ExecutionPolicy Bypass`, `-EncodedCommand` |
| Assigned severity | Medium |

The complete encoded payload was deliberately excluded from the public investigation evidence.

### 5.1 Validation retest and timestamp reconciliation

A second controlled test was executed on 13 August 2026. Sysmon recorded the corresponding PowerShell process at `2026-08-13 07:38:14.324 UTC`, and the expected marker files were created one second later.

Evidence file 04 displays a marker-file time of `00:38:15` because the Windows endpoint was then configured for Pacific Daylight Time (`UTC-07:00`). That local time corresponds to `07:38:15 UTC` and therefore matches the Splunk event. After validation, the endpoint was changed to `W. Central Africa Standard Time (UTC+01:00)` and Windows Time was successfully synchronized.

An all-time validation of the reusable rule returned 12 candidate events. This confirmed that encoded PowerShell is not sufficiently specific for automatic malicious classification and requires contextual triage.

## 6. Investigation Timeline

| Stage | Activity |
| --- | --- |
| Collection validation | Sysmon service and Splunk forwarding were verified |
| Baseline analysis | Sysmon event types and volumes were reviewed |
| Controlled simulation | Encoded PowerShell activity was executed |
| Detection | SPL identified the encoded-command indicators |
| Triage | User, process, parent process and lab context were examined |
| Validation retest | The reusable detection was retested and timestamps were reconciled |
| Alert validation | Scheduled email notifications were received |
| Disposition | Activity was classified as expected and controlled |

## 7. Analyst Findings

### 7.1 Suspicious indicators

The combination of execution-policy bypass and encoded PowerShell warranted investigation. Similar command-line patterns can be used to hide malicious script content or avoid simple command-line inspection.

### 7.2 Process context

The process executed from the standard Windows PowerShell path. The parent process was also PowerShell, and the event ran under the expected user account on the controlled endpoint.

### 7.3 Correlation with the simulation

The timestamp, user, process path and command indicators matched the authorised test. The expected harmless marker files were created in the Windows temporary directory.

### 7.4 False-positive assessment

Encoded PowerShell is a suspicious indicator, not automatic proof of malicious activity. System administrators, deployment software and security tools may also use encoded commands.

The event was therefore classified using execution context and test evidence rather than the encoded-command parameter alone.

## 8. MITRE ATT&CK Mapping

| Technique | ID | Observed behaviour |
| --- | --- | --- |
| Command and Scripting Interpreter: PowerShell | T1059.001 | PowerShell executed an encoded command |
| System Owner/User Discovery | T1033 | `whoami.exe` identified the current user |

These mappings describe observable behaviour. They do not imply that a real adversary was present.

## 9. Alert Validation

The Splunk scheduled alert successfully delivered email notifications when the search returned matching activity.

The original alert configuration used an over-broad time range. As a result, the same historical event continued to satisfy the alert condition and generated repeated email notifications.

This demonstrated why a functioning detection must also be tuned for operational use.

On 13 August 2026, the alert was corrected to use reusable encoded-PowerShell logic instead of a payload-specific Base64 fragment. The duplicate alert was removed, leaving one enabled alert with email notification.

## 10. Final Alert Settings

| Setting | Final value or status |
| --- | --- |
| Alert type | Scheduled |
| Schedule | Every five minutes |
| Earliest search time | `-10m@m` |
| Latest search time | `-5m@m` |
| Trigger condition | Number of results greater than zero |
| Trigger mode | Once |
| Severity | Medium |
| Duplicate suppression | 30 minutes |
| Detection scope | PowerShell with `-EncodedCommand` or `-enc` |
| Alert action | Send email |
| Future suppression refinement | Group by `host` or `User` if per-entity throttling is required |

These settings were applied on 13 August 2026. They reduce repeated notifications while retaining coverage for new events.

## 11. Final Disposition

**Expected controlled lab activity.**

The event was generated deliberately to validate event collection, detection, investigation and alert delivery. The available evidence connected the event to the authorised simulation rather than an unauthorised intrusion.

## 12. Recommendations

1. Retain encoded PowerShell monitoring but require analyst validation.
2. Review the user, parent process, child processes and surrounding events.
3. Decode suspicious payloads only in an isolated analysis environment.
4. Apply bounded time windows and duplicate suppression.
5. Consider collecting PowerShell Script Block Logging Event ID 4104.
6. Monitor Sysmon Event ID 255 for collection or instrumentation problems.
7. Test approved administrative tools to establish legitimate patterns.
8. Store raw evidence in restricted storage rather than a public repository.
9. Escalate when encoded execution is combined with unusual users, persistence, external connections or credential access.
10. Maintain the correct endpoint time zone and NTP synchronization, and record both UTC and the local offset in future evidence.

## 13. Limitations

This investigation used one controlled Windows endpoint. It did not include enterprise identity logs, network telemetry, endpoint detection and response data, threat-intelligence enrichment or multiple-host correlation.

The project demonstrates a working investigation method and alert pipeline. The detection would require additional testing and tuning before production deployment.

## 14. Evidence Register

| Evidence file | Purpose |
| --- | --- |
| [01-sysmon-ingestion.png](evidence/01-sysmon-ingestion.png) | Confirms initial Sysmon event ingestion |
| [02-sysmon-event-distribution.png](evidence/02-sysmon-event-distribution.png) | Documents the baseline |
| [03-whoami-process-investigation.png](evidence/03-whoami-process-investigation.png) | Shows process investigation |
| [04-controlled-powershell-simulation.png](evidence/04-controlled-powershell-simulation.png) | Documents the 13 August authorised retest |
| [05-encoded-powershell-investigation.csv](evidence/05-encoded-powershell-investigation.csv) | Contains the sanitized 12 August result |
| [05-encoded-powershell-detection.png](evidence/05-encoded-powershell-detection.png) | Shows the matching 13 August detection and disposition |
| [06-splunk-alert-configuration.png](evidence/06-splunk-alert-configuration.png) | Documents the corrected alert settings |
| [07-encoded-powershell-email-alert.jpg](evidence/07-encoded-powershell-email-alert.jpg) | Confirms email delivery and repeated-alert behaviour |

