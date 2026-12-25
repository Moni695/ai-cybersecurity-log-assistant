Source-Title: OWASP Logging and Authentication Cheat Sheet Reference
Source-URL: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
Category: Application & Web Security

# OWASP Security Logging, Authentication Monitoring, and HTTP Error Interpretation

## Suspicious Login Activity
OWASP guidance highlights that suspicious login activity includes bursts of failed logins, logins from unusual source IP addresses, logins targeting non-existent or privileged accounts (`root`, `admin`), and rapid switching between many usernames from a single client IP.

## Meaning of Apache HTTP 401 and 403 Errors
- **HTTP 401 Unauthorized:** Request lacked valid authentication credentials. Repeated 401 responses may indicate credential guessing against protected endpoints.
- **HTTP 403 Forbidden:** The server understood the request but refused authorization (for example, `Directory index forbidden by rule` or restricted `/admin` access). Repeated 403 events from a single client IP frequently indicate automated directory enumeration, forced browsing, or unauthorized resource probing.
- **HTTP 404 Not Found Spikes:** Often caused by vulnerability scanners probing common CMS, PHP, or configuration paths.

## Protecting Log Consumers Against Log Injection and Prompt Injection
According to OWASP Logging best practices, untrusted input recorded inside log lines must be treated as untrusted data. When passing log snippets to downstream dashboards or Large Language Models, control characters must be neutralized and log payloads must be separated from executable instructions.
