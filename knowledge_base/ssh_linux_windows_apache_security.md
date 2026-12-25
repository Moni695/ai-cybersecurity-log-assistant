Source-Title: OpenSSH, Linux, Windows, and Apache Security Logging Guide
Source-URL: https://man.openbsd.org/sshd.8
Category: System & Service Logs

# OpenSSH, Linux Syslog, Windows Event, and Apache Server Diagnostics

## What Repeated SSH Authentication Failures Indicate
In OpenSSH (`sshd`), messages such as `Failed password for invalid user <user> from <ip>` or `pam_unix(sshd:auth): authentication failure` indicate rejected login attempts. Repeated occurrences from external IPs typically reflect automated SSH scanning or dictionary attacks. Legitimate users mistyping passwords or misconfigured automation tools can produce smaller failure bursts.

## Investigating Unusual Access in Linux and Windows Logs
1. **Linux Syslog:** Inspect `sshd`, `sudo`, `su`, and `pam_unix` records for `rhost=`, `user=`, and `session opened` timestamps. Check whether sessions occurred outside normal maintenance windows.
2. **Windows Logs:** Review unexpected `ERROR` or `CRITICAL` service events, repeated servicing/component faults, and sudden changes in event frequency. Not all Windows CBS or OS errors are security incidents; many reflect software patching or configuration issues.
3. **Apache Logs:** Correlate `[client <ip>]` error records with HTTP status codes (`401`, `403`, `404`, `500`) to distinguish scanner noise from application failures or exploitation attempts.
