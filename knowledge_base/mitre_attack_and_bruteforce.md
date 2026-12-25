Source-Title: MITRE ATT&CK - Brute Force and Valid Accounts Guidance
Source-URL: https://attack.mitre.org/techniques/T1110/
Category: Threat Intelligence & Attack Patterns

# MITRE ATT&CK: Brute Force (T1110) and Valid Accounts (T1078)

## What is a Brute-Force Attack (T1110)?
A brute-force attack occurs when an adversary systematically tries many passwords, passphrases, or keys to gain unauthorized access to accounts or services. Common sub-techniques include Password Guessing (T1110.001), Password Cracking (T1110.002), Password Spraying (T1110.003), and Credential Stuffing (T1110.004).

## Indicators in Authentication Logs
Repeated failed authentication attempts from a single IP address or across multiple usernames in a short time window are strong indicators of password guessing or spraying. However, repeated failures alone do not prove compromise—they may also come from automated Internet scanners, misconfigured scripts, or expired service credentials.

## High-Priority Escalation Pattern: Failure Followed by Success (T1110 -> T1078)
When a source IP generates multiple failed authentication events followed by a successful login (`Accepted password` or `session opened`) for a valid account (MITRE ATT&CK T1078 Valid Accounts), analysts must prioritize investigation immediately. Verify whether the login matches authorized user behavior, VPN/corporate IP ranges, expected login hours, and subsequent command/resource access.

## Defensive Analyst Investigation Steps
1. Correlate source IP addresses across authentication, web server, and firewall logs.
2. Check whether the targeted username exists (`Invalid user` vs valid account).
3. Review post-authentication events (privilege escalation, sudo usage, unexpected sessions).
4. Escalate confirmed unauthorized access to human incident responders before disabling accounts or blocking IPs.
