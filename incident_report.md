# Incident Report

## Executive Summary
A total of **11** security alerts were generated from simulated authentication and web traffic logs.
The activity indicates possible brute-force attempts, suspicious access to sensitive paths, and anomalous behavior from repeat source IPs.

## Severity Breakdown
- High: 4
- Medium: 7
- Low: 0

## Most Active Suspicious IPs
- 192.168.1.50: 6 alert(s)
- 203.0.113.5: 5 alert(s)

## Alert Details
### Alert 1
- Type: brute_force_suspected
- Severity: high
- IP: 192.168.1.50
- Details: Detected 5 failed login attempts from a single IP.

### Alert 2
- Type: brute_force_suspected
- Severity: high
- IP: 203.0.113.5
- Details: Detected 3 failed login attempts from a single IP.

### Alert 3
- Type: sensitive_path_access
- Severity: medium
- IP: 192.168.1.50
- Details: Suspicious request to /admin returned status 403.

### Alert 4
- Type: sensitive_path_access
- Severity: medium
- IP: 192.168.1.50
- Details: Suspicious request to /.env returned status 404.

### Alert 5
- Type: sensitive_path_access
- Severity: medium
- IP: 192.168.1.50
- Details: Suspicious request to /wp-login.php returned status 404.

### Alert 6
- Type: sensitive_path_access
- Severity: medium
- IP: 203.0.113.5
- Details: Suspicious request to /admin returned status 403.

### Alert 7
- Type: sensitive_path_access
- Severity: medium
- IP: 203.0.113.5
- Details: Suspicious request to /backup.zip returned status 404.

### Alert 8
- Type: request_spike
- Severity: medium
- IP: 192.168.1.50
- Details: Detected an unusual spike of 7 web requests from one IP.

### Alert 9
- Type: request_spike
- Severity: medium
- IP: 203.0.113.5
- Details: Detected an unusual spike of 6 web requests from one IP.

### Alert 10
- Type: anomalous_activity
- Severity: high
- IP: 192.168.1.50
- Details: Anomaly score 31 exceeded threshold based on repeated failures and sensitive path access.

### Alert 11
- Type: anomalous_activity
- Severity: high
- IP: 203.0.113.5
- Details: Anomaly score 24 exceeded threshold based on repeated failures and sensitive path access.

## Recommendations
- Block or rate-limit repeated failed login sources
- Review authentication controls and MFA enforcement
- Monitor and restrict access to sensitive paths such as /admin and /.env
- Enrich alerts with threat intelligence feeds such as VirusTotal or AbuseIPDB
- Forward logs to a SIEM such as ELK or Splunk for continuous monitoring