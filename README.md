# Splunk SOC Guide 📊

Complete Splunk guide for SOC Analyst roles
including SPL queries, architecture, and
threat detection techniques.

## What is Splunk?
Splunk is a SIEM tool used to:
- Collect and index logs
- Search and analyze security data
- Detect threats in real time
- Create dashboards and alerts

## 🏗️ Splunk Architecture

| Component | Role |
|-----------|------|
| Forwarder | Collects and sends logs |
| Indexer | Stores and processes logs |
| Search Head | Used by analysts to search |
| Deployment Server | Manages forwarder agents |

## 📝 Essential SPL Queries

### Basic Search
index=windows sourcetype=WinEventLog
| table _time, EventCode, ComputerName, User

### Count Events by Type
index=windows
| stats count by EventCode
| sort -count

### Detect Brute Force
index=windows EventCode=4625
| stats count by src_ip, user
| where count > 10

### Detect Data Exfiltration
index=network
| stats sum(bytes_out) as TotalBytes by src_ip
| where TotalBytes > 1000000
| sort -TotalBytes

### After Hours Login
index=windows EventCode=4624
| eval hour=strftime(_time, "%H")
| where hour < 6 OR hour > 22

### Ransomware Detection
index=windows EventCode=4663
| where Object_Name like "%.encrypted%"
   OR Object_Name like "%.locked%"

## 🚨 Common SOC Scenarios

### Scenario 1 — Login Anomaly
index=windows EventCode=4624
| stats count by user, src_ip
| where count > 20

### Scenario 2 — Malware Communication
index=network
| lookup threat_intel_ip ip as dest_ip
| where isnotnull(threat_category)

## 📚 References
- [Splunk Docs](https://docs.splunk.com)
- [SPL Reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference)
- [Splunk Security Essentials](https://splunkbase.splunk.com)
