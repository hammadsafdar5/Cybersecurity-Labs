# Lab Write-up: Investigating With Splunk (TryHackMe)

**Date:** 18 December 2026
**Platform:** TryHackMe
**Skills:** SIEM, Splunk, SPL, Windows Event IDs, Sysmon, incident investigation, base64 decoding, C2 analysis

## Scenario
SOC Analyst Johny observed anomalous behaviour on some Windows machines. An adversary gained access and created a backdoor. The logs were pulled from the suspected hosts and ingested into Splunk (index "main"). Task: examine the logs and identify the anomalies.

## Investigation (Q&A)

### Q1 — How many events were ingested in the index main?
- Search: `index=main`
- Answer: **12256**

### Q2 — Backdoor username created on the infected host
- Search: `index=main EventID=4720`  (4720 = a user account was created)
- Found under: New Account -> Account Name
- Answer: **A1berto**  (note: "1" instead of "l", disguised to look like a real user)

### Q3 — Registry key path updated for the backdoor user
- Search: `index=main TargetObject="*A1berto*"`  (Sysmon registry event, field: TargetObject)
- Answer: **HKLM\SAM\SAM\Domains\Account\Users\Names\A1berto**

### Q4 — User the adversary was trying to impersonate
- Search: `index=main Alberto`  (returned 347 normal events for the real user)
- Reasoning: fake "A1berto" (1 event) mimics real "Alberto" (347 events)
- Answer: **Alberto**

### Q5 — Command used to add the backdoor user from a remote computer
- Search: `index=main EventID=1 CommandLine="*node*"`  (field: CommandLine)
- Answer: **"C:\windows\System32\Wbem\WMIC.exe" /node:WORKSTATION6 process call create "net user /add A1berto paw0rd1"**

### Q6 — Login attempts from the backdoor user
- Search: `index=main A1berto EventID=4624`  (also checked 4625)
- Answer: **0**  (account created but never logged in)

### Q7 — Infected host running suspicious PowerShell
- Search: `index=main powershell`  (field: Hostname)
- Answer: **James.browne**

### Q8 — Events logged for the malicious PowerShell execution
- Search: `index=main powershell | stats count by EventID`  -> EventID 4103 = 79
- Answer: **79**  (4103 = PowerShell module logging)

### Q9 — URL the encoded PowerShell script requested
- Search: `index=main EventID=4103`  -> read the -enc base64 PowerShell
- Decoded the outer -enc command, then the nested base64 server string
  `aAB0AHQAcAA6AC8ALwAxADAALgAxADAALgAxADAALgA1AA==` -> http://10.10.10.5
- Path from the script: `$t='/news.php'`
- Answer (defanged): **hxxp[://]10[.]10[.]10[.]5/news[.]php**

## What I learned
- Matching the action to the right Windows Event ID is the core SOC skill:
  - 4720 = account created
  - 4624 / 4625 = logon success / failure
  - Sysmon 1 = process creation (holds CommandLine)
  - Sysmon 13 = registry value set
  - 4103 = PowerShell module logging
- Always check the actual field names in the data (EventID vs EventCode, TargetObject, AccountName).
- How attackers move laterally with WMIC /node: and create disguised backdoor users.
- How to decode obfuscated (base64 / layered base64) PowerShell to find a C2 URL.

## The attack story
An attacker used WMIC to remotely create a disguised backdoor user "A1berto" (mimicking real user "Alberto") on WORKSTATION6, modified the SAM registry, and executed an obfuscated PowerShell Empire stager on James.browne that beaconed to C2 at http://10.10.10.5/news.php.

## Tools
Splunk (SIEM), SPL, Sysmon logs, base64 decoding, TryHackMe
