\# NEON — Automated Small Business Security Scanner



\## Project Overview



NEON is a Python-based web application designed to perform basic external security assessments of small business websites and domains.



The application automates selected security checks, consolidates the results into categorised findings, assigns severity levels, and generates downloadable PDF assessment reports.



The project demonstrates practical application of Python programming, web application development, network security fundamentals, and security assessment reporting.



\## Key Features



\- \*\*Domain Validation:\*\* Validates and normalises submitted domain names and URLs.

\- \*\*HTTP Security Assessment:\*\* Retrieves website responses and checks selected HTTP security headers.

\- \*\*SSL/TLS Assessment:\*\* Performs basic SSL/TLS certificate checks.

\- \*\*TCP Port Assessment:\*\* Checks a predefined selection of TCP ports.

\- \*\*DNS Assessment:\*\* Examines A, AAAA, MX, NS and TXT records.

\- \*\*Email Security Assessment:\*\* Checks selected email security configurations, including SPF, DMARC, MTA-STS and TLS reporting records.

\- \*\*Finding Consolidation:\*\* Combines results from different assessment modules and removes duplicate findings.

\- \*\*Security Summary:\*\* Categorises findings by status and severity.

\- \*\*PDF Reporting:\*\* Generates downloadable PDF reports containing assessment summaries, technical findings and remediation recommendations.

\- \*\*Web Dashboard:\*\* Provides a browser-based interface for submitting domains and reviewing assessment results.



\## Technologies Used



\- Python

\- Flask

\- HTML

\- CSS

\- Requests

\- dnspython

\- Cryptography

\- ReportLab



\## Project Structure



```text

Project-2-NEON-Security-Scanner/

│

├── app.py

├── requirements.txt

│

├── modules/

│   ├── \_\_init\_\_.py

│   ├── common.py

│   ├── dns\_checker.py

│   ├── email\_checker.py

│   ├── header\_checker.py

│   ├── http\_client.py

│   ├── port\_checker.py

│   ├── report\_generator.py

│   └── ssl\_checker.py

│

├── templates/

│   └── index.html

│

├── static/

│   └── style.css

│

├── screenshots/

│

└── report/

```



\## Installation



\### 1. Clone the repository



```bash

git clone <YOUR-REPOSITORY-URL>

cd cybersecurity-portfolio/Project-2-NEON-Security-Scanner

```



\### 2. Create a virtual environment



```bash

python -m venv venv

```



\### 3. Activate the virtual environment



\*\*Windows PowerShell:\*\*



```powershell

.\\venv\\Scripts\\Activate.ps1

```



\### 4. Install dependencies



```bash

python -m pip install -r requirements.txt

```



\## Running the Application



Start NEON with:



```bash

python app.py

```



Open your browser and visit:



```text

http://127.0.0.1:5000

```



Enter an authorised domain to perform an assessment and generate a PDF report.



\## Assessment Scope



NEON performs selected external security checks covering:



1\. HTTP response and security headers.

2\. SSL/TLS certificate configuration.

3\. Selected TCP port availability.

4\. DNS records and configuration.

5\. Selected email security DNS records.



The application aggregates the results and produces a structured report with findings and remediation guidance.



\## Testing and Verification



The portfolio version was tested locally using the Flask development server.



Verification included:



\- Successful application startup.

\- Successful loading of the web dashboard.

\- Successful execution of a domain assessment.

\- Successful generation and download of a PDF assessment report.

\- Dependency validation using `pip check`.



\## Limitations



NEON is an introductory automated security assessment tool. It is not a replacement for a professional penetration test or a comprehensive vulnerability scanner.



The current implementation does not provide:



\- Exploitation of identified vulnerabilities.

\- Authenticated penetration testing.

\- Comprehensive CVE or vulnerability database scanning.

\- Full website crawling or source-code analysis.

\- Complete service fingerprinting of all open ports.

\- Continuous security monitoring.



Its findings should be manually validated before making security decisions.



\## Ethical Use



NEON should only be used to assess domains and systems for which the operator has explicit authorisation.



The tool is intended for educational purposes and authorised defensive security assessments.



\## Author



\*\*Victor Kennedy C. A.\*\*



Cybersecurity | Network Security | Security Assessment





