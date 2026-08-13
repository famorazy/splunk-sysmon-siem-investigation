# Splunk and Sysmon SIEM Investigation

A hands-on SOC investigation demonstrating Windows event collection, SIEM searching, encoded PowerShell detection, analyst triage and email alerting using Sysmon, Splunk Universal Forwarder and Splunk Cloud.

**Analyst:** Oluwafemi Ajiboye  
**Environment:** Controlled Windows security lab  
**Investigation date:** 12 August 2026  
**Validation retest date:** 13 August 2026  
**Final disposition:** Expected controlled lab activity

## Project Objective

This project demonstrates how to:

- Collect Windows Sysmon telemetry.
- Forward security events to Splunk Cloud.
- Establish a baseline of endpoint activity.
- Detect encoded PowerShell execution.
- Investigate the user, process and parent-process context.
- Configure scheduled detection and email alerting.
- Distinguish suspicious indicators from confirmed malicious activity.

## Architecture

Windows 11 endpoint → Sysmon → Splunk Universal Forwarder → Splunk Cloud → SPL detection → Email alert

## Tools Used

| Tool | Purpose |
| --- | --- |
| Windows 11 | Monitored endpoint |
| Sysmon | Process and system telemetry |
| Splunk Universal Forwarder 10.4.2 | Event forwarding |
| Splunk Cloud | Searching, investigation and alerting |
| PowerShell | Controlled activity simulation |
| SPL | Detection and analysis |

## Verified Results

| Validation | Result |
| --- | --- |
| Splunk Cloud forwarding | Active SSL connection |
| Initial ingestion validation | 48,145 Sysmon events |
| Sysmon events available during baseline | 49,855 |
| Event ID 1: Process creation | 25,014 |
| Event ID 5: Process termination | 24,837 |
| Event ID 4: Service state change | 2 |
| Event ID 255: Internal error | 2 |
| Encoded PowerShell detected | Yes |
| Reusable detection validation | 12 candidate events requiring triage |
| Scheduled alert created | Yes |
| Email notification received | Yes |
| Final assessment | Controlled and expected activity |

## Detection Scenario

The primary investigated event was recorded on 12 August 2026. A second controlled validation test was performed on 13 August 2026 using:

- `-NoProfile`
- `-ExecutionPolicy Bypass`
- `-EncodedCommand`

The validation test created harmless marker files in the Windows temporary directory. Sysmon recorded the process, and Splunk detected the encoded-command indicators. The reusable detection returned 12 historical candidate events, confirming that encoded PowerShell requires contextual triage rather than automatic classification as malicious.

The sanitized investigation result is stored in:

`evidence/05-encoded-powershell-investigation.csv`

The complete Base64 payload and unrelated historical events were excluded from this public repository.

## Detection Logic

The reusable SPL detection is stored in:

`detections/encoded-powershell.spl`

It extracts the event ID, process image, command line, parent process and user before identifying PowerShell processes containing encoded-command parameters.

## Investigation Finding

The primary event occurred at `2026-08-12 16:01:50.071 UTC`. The validation retest was recorded at `2026-08-13 07:38:14.324 UTC`.

Although encoded PowerShell can be associated with malicious execution, it is not proof of compromise by itself. Investigation showed that both selected events matched authorised lab activity and the expected local user context.

**Final disposition: Expected controlled lab activity.**

## Timestamp Handling

Splunk Cloud displayed event timestamps in UTC. During the 13 August validation retest, the Windows endpoint was incorrectly configured for Pacific Daylight Time (`UTC-07:00`). Therefore, the marker-file time of `00:38:15` in evidence file 04 corresponds to `07:38:15 UTC`, matching the Splunk process event recorded one second earlier.

After validation, the endpoint was corrected to `W. Central Africa Standard Time (UTC+01:00)` and successfully synchronized with Windows Time. Future evidence collection should record both UTC and the local offset.

## MITRE ATT&CK Mapping

| Technique | ID | Relevance |
| --- | --- | --- |
| Command and Scripting Interpreter: PowerShell | T1059.001 | PowerShell executed an encoded command |
| System Owner/User Discovery | T1033 | `whoami.exe` identified the current user |

The mapping describes observed behaviour and does not imply that a real attacker was present.

## Alert Tuning Lesson

The scheduled alert successfully generated email notifications. Its initial broad time range caused repeated notifications for the same historical event, demonstrating alert fatigue. The final alert uses reusable detection logic rather than a payload-specific Base64 fragment.

Recommended tuning:

- Trigger when the number of results is greater than zero.
- Trigger once per scheduled search.
- Use a bounded time window such as `-10m@m` to `-5m@m`.
- Suppress duplicate alerts for 30 minutes.
- Group suppression by host or user when appropriate.
- Require analyst validation before declaring malicious activity.

The final alert was configured to run every five minutes, search from `-10m@m` to `-5m@m`, trigger once when the number of results is greater than zero, suppress repeats for 30 minutes and send an email notification.

## Evidence

### Key Evidence Preview

![Sysmon event distribution](evidence/02-sysmon-event-distribution.png)

![Encoded PowerShell detection](evidence/05-encoded-powershell-detection.png)

![Final Splunk alert configuration](evidence/06-splunk-alert-configuration.png)

| File | Purpose |
| --- | --- |
| [01-sysmon-ingestion.png](evidence/01-sysmon-ingestion.png) | Confirms initial Sysmon ingestion |
| [02-sysmon-event-distribution.png](evidence/02-sysmon-event-distribution.png) | Shows the event baseline |
| [03-whoami-process-investigation.png](evidence/03-whoami-process-investigation.png) | Shows process-level investigation |
| [04-controlled-powershell-simulation.png](evidence/04-controlled-powershell-simulation.png) | Documents the 13 August controlled retest |
| [05-encoded-powershell-investigation.csv](evidence/05-encoded-powershell-investigation.csv) | Contains the sanitized 12 August investigation result |
| [05-encoded-powershell-detection.png](evidence/05-encoded-powershell-detection.png) | Shows the matching 13 August detection and disposition |
| [06-splunk-alert-configuration.png](evidence/06-splunk-alert-configuration.png) | Documents the corrected alert configuration |
| [07-encoded-powershell-email-alert.jpg](evidence/07-encoded-powershell-email-alert.jpg) | Confirms email delivery and the original alert-fatigue issue |

## Skills Demonstrated

- SIEM deployment and validation
- Windows telemetry collection
- Sysmon event analysis
- SPL detection development
- PowerShell investigation
- Alert creation and tuning
- False-positive analysis
- MITRE ATT&CK mapping
- Security evidence sanitization
- Technical investigation reporting

## Security and Privacy

This repository excludes credential packages, passwords, authentication tokens, personal email addresses, complete encoded payloads and unrelated raw security events. Host and local account names are retained only as controlled lab identifiers.

## Limitations

This was a controlled single-endpoint lab. It did not include enterprise identity data, network telemetry, threat-intelligence enrichment or multiple endpoint correlation. The detection would require additional testing and tuning before production deployment.

## References

- [MITRE ATT&CK T1059.001: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1033: System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/)
- [Splunk: Throttle alerts](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.4/manage-alert-trigger-conditions-and-throttling/throttle-alerts)

