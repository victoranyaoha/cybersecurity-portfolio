# OWASP Juice Shop — Web Application Security Assessment

## Overview
A controlled web application security assessment of OWASP Juice Shop hosted locally at `127.0.0.1:3000` using Kali Linux, Docker, Burp Suite Community, Nmap, WhatWeb and Nikto.

## Assessment Scope
- Target: Local OWASP Juice Shop instance only.
- Testing: Reconnaissance, enumeration, manual request testing, read-only authorization checks and scanner validation.
- No public or third-party systems were tested.

## Key Results
Six findings were documented across four OWASP categories:

1. SQL error and query disclosure through search input.
2. Public access to a directory containing a document labelled confidential.
3. Public access to quarantine files.
4. Verbose error and stack-trace disclosure.
5. Insufficient password-length enforcement.
6. Insecure direct object references affecting basket and user-profile records.

## Important Evidence Limitations
- SQL error disclosure was demonstrated; successful database extraction was not.
- The exposed baskets were empty; basket metadata was disclosed.
- The profile endpoint returned another user's profile information.
- Password-policy evidence has a documented discrepancy between the reported five-character test and the captured registration request showing `12345Test`.
- Nikto hidden-file alerts were manually checked and recorded as false positives.
- Wildcard CORS and missing HSTS were not treated as confirmed exploitable findings.

## Tools
- Kali Linux
- Docker
- OWASP Juice Shop
- Burp Suite Community Edition
- Nmap
- WhatWeb
- Nikto

## Deliverables
- [Security Assessment Report (PDF)](deliverables/public/OWASP-Juice-Shop-Security-Assessment.pdf)
- [Assessment Presentation](deliverables/public/OWASP-Juice-Shop-Assessment-Presentation.pptx)

## Recommendations
- Enforce object-level authorization on all user and basket APIs.
- Remove sensitive documents and quarantine files from public directories.
- Use parameterized SQL queries.
- Enforce robust password controls and login rate limiting.
- Return generic client-facing errors and securely log exceptions.
- Add regression tests and monitor suspicious object enumeration.

## Ethical Statement
All testing was performed against a deliberately vulnerable application hosted in an isolated local lab. No third-party systems were tested.

## Author
Cybersecurity Portfolio Project
