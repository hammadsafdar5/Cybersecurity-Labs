# Lab Write-up: Incident Handling with Splunk (TryHackMe)

**Date:** 20 December 2026
**Platform:** TryHackMe (Boss of the SOC v1 dataset)
**Skills:** SIEM, Splunk, SPL, rex regex extraction, stats dc(), Windows/Sysmon Event IDs, timeline analysis, Cyber Kill Chain, threat intelligence / OSINT (VirusTotal, ThreatMiner, Hybrid Analysis)

## Scenario
Wayne Enterprises' website imreallynotbatman.com was defaced by the adversary group P01s0n1vy. As the Security Analyst, investigate the full attack across the Cyber Kill Chain using Splunk. All logs are in index=botsv1.

## Key log sources
- stream:http - web traffic
- suricata - IDS alerts
- iis - web server logs
- fortigate_utm - firewall logs
- XmlWinEventLog / winEventLog - Windows + Sysmon logs
- stream:dns - DNS queries
- nessus:scan - vulnerability scans

---

## Task 4 - Reconnaissance Phase

### Q1 - CVE value from the Suricata alert

Checked the alert signature field.
**Answer: CVE-2014-6271** (Shellshock)

### Q2 - CMS the web server uses

Inspected the uri / uri_path field -> paths all contain /joomla/.
**Answer: Joomla**

### Q3 - Web scanner used by the attacker

Checked http_user_agent -> payloads contained acunetix_wvs_security_test.
**Answer: Acunetix**

### Q4 - IP address of the server imreallynotbatman.com

Checked dest_ip -> 99.99% of traffic.
**Answer: 192.168.250.70**

---

## Task 5 - Exploitation Phase

### Q1 - URI that got multiple brute force attempts

Checked uri -> the admin login page received the login POSTs.
**Answer: /joomla/administrator/index.php**

### Q2 - Username targeted by the brute force

Every row showed username=admin.
**Answer: admin**

### Q3 - Correct password for admin access

Found the one login from a real Mozilla browser (not the Python script).
**Answer: batman**

### Q4 - Number of unique passwords attempted

**Answer: 412**

### Q5 - IP attempting the brute force

23.22.63.114 made ~420 attempts (the script); 40.80.148.42 made 1.
**Answer: 23.22.63.114**

### Q6 - IP that logged in after finding the correct password

The later login (21:48, browser) came from a different IP than the brute force (21:46, script).
**Answer: 40.80.148.42**

---

## Task 6 - Installation Phase

### Q1 - MD5 hash of 3791.exe

Matched the hash to the row where Image = C:\inetpub\wwwroot\joomla\3791.exe.
**Answer: AAE3F5A29935E6ABCC2C2754D12A9AF0**

### Q2 - User that executed 3791.exe

The web server service account ran it.
**Answer: NT AUTHORITY\IUSR**

### Q3 - Other name associated with 3791.exe (VirusTotal)
Searched the MD5 hash on virustotal.com -> Names tab.
**Answer: ab.exe**

---

## Task 7 - Action on Objectives

### Q1 - File that defaced the website

Server initiated OUTBOUND traffic to download this file.
**Answer: poisonivy-is-coming-for-you-batman.jpeg**

### Q2 - Fortigate rule triggered during the SQL Injection

Checked the attack field -> selected the SQL injection signature (not the scanner).
**Answer: HTTP.URI.SQL.Injection**

---

## Task 8 - Command and Control Phase

### Q1 - FQDN associated with the attack (dynamic DNS)

**Answer: prankglassinebracket.jumpingcrab.com**

---

## Task 9 - Weaponization Phase (OSINT)

### Q1 - IP tied to P01s0n1vy pre-staged domains
Confirmed via the C2 domain resolution (same IP as the brute force).
**Answer: 23.22.63.114**

### Q2 - Email associated with the P01s0n1vy APT group
OSINT: looked up the IP on ThreatMiner / WHOIS registrant data.
**Answer: lillian.rose@po1s0n1vy.com**

---

## Task 10 - Delivery Phase (OSINT)

### Q1 - HASH of the malware associated with the APT group
Looked up IP 23.22.63.114 on ThreatMiner, opened the malicious sample's MD5.
**Answer: c99131e0169171935c5ac32615ed6261**

### Q2 - Name of the malware associated with Poison Ivy
From the file report (ThreatMiner / Hybrid Analysis).
**Answer: MirandaTateScreensaver.scr.exe**

---

## What I learned
- Matching the question to the right sourcetype (suricata for IDS/CVE, stream:http for web traffic, fortigate_utm for firewall rules, XmlWinEventLog for Sysmon).
- Field names differ per sourcetype (src vs src_ip) - always verify in the left panel.
- Extracting buried values with rex, and counting unique values with stats dc().
- Reading timestamps as a SEQUENCE to reconstruct attacker behavior (script finds password -> human logs in).
- Don't just pick the top value - match it to exactly what the question asks.
- Hashes don't lie: attackers rename files, but the hash reveals the real identity via VirusTotal/ThreatMiner.
- SOC work bridges internal logs (SIEM) and external threat intelligence (OSINT).

## The attack story (Cyber Kill Chain)
P01s0n1vy scanned imreallynotbatman.com with Acunetix, identified Joomla + CVE-2014-6271. They brute-forced the admin login (412 passwords) from 23.22.63.114, cracked "batman", and logged in from 40.80.148.42. They uploaded and executed 3791.exe (aka ab.exe) as NT AUTHORITY\IUSR, then defaced the site with poisonivy-is-coming-for-you-batman.jpeg, beaconing to C2 at prankglassinebracket.jumpingcrab.com. Threat intel tied the group to email lillian.rose@po1s0n1vy.com and secondary malware MirandaTateScreensaver.scr.exe.

## Tools
Splunk (SIEM), SPL, rex, VirusTotal, ThreatMiner, Hybrid Analysis
