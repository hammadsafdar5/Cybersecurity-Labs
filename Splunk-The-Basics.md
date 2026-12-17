# Lab Write-up: Splunk — The Basics (TryHackMe)

**Date:** December 17th, 2026
**Platform:** TryHackMe
**Skills:** SIEM, Splunk, log analysis, SOC fundamentals, SPL

## Scenario
Learning how a SOC analyst uses Splunk (a SIEM) to collect, ingest and
investigate network and machine logs.

## Task 1 — Introduction
Splunk is one of the leading SIEM solutions. It collects, analyses and
correlates network and machine logs in real time, giving better visibility
into network activity and helping speed up detection.

## Task 3 — Splunk Components
- **Forwarder** — installed on endpoints; collects and forwards logs.
- **Indexer** — receives, processes and stores the logs.
- **Search Head** — the web interface used to search and visualise data.

## Task 4 — Navigating Splunk
In the Add Data tab, the **Monitor** option is used to collect data from
files and ports continuously.

## Task 5 — Adding Data (hands-on)
Onboarded a VPN_logs.json (newline-delimited JSON) file and investigated it:
1. Add Data > Upload > selected VPN_logs.json
2. Set Source Type: kept auto-detected `_json`
3. Input Settings: set Host = VPN_Connections, created a new index `vpn_logs`
4. Review > Submit > upload successful
5. Start Searching: ran SPL queries in Search & Reporting

**Findings (via SPL):**
- Total events in the log file: **2862** — `index=vpn_logs | stats count`
- Events for user Maleena: **60** — `index=vpn_logs | spath | search UserName="Maleena" | stats count`
- Username for IP 107.14.182.38: **Smith**
- Events from all countries except France: **2814** — `index=vpn_logs | spath | search Source_Country!="France" | stats count`
- VPN events for IP 107.3.206.58: **14**

## What I learned
- Full data onboarding in Splunk (source, source type, host, index).
- Core SPL: `index=`, `| spath`, `| search field=value`, `| stats count`.
- How a SOC analyst pivots on fields (user, IP, country) to investigate activity.
- Splunk architecture: Forwarder, Indexer, Search Head.

## Tools
Splunk (SIEM), SPL, TryHackMe
