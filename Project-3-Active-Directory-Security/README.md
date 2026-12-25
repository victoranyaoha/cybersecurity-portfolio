# Active Directory Domain Deployment and Password Reuse Security Assessment

## Project Overview
This project documents the deployment and security assessment of a Windows Server Active Directory environment for the fictional organisation Solace Logistics.

The lab used Windows Server 2025 Standard Evaluation in VMware Workstation Pro with an isolated host-only network.

## Objectives
- Deploy and configure an Active Directory domain.
- Create domain users, organisational units and security groups.
- Configure and validate DNS.
- Examine account permissions and group membership.
- Demonstrate password reuse risks using controlled lab accounts.
- Review account lockout and password policy settings.
- Document findings and recommend security improvements.

## Lab Environment
| Component | Configuration |
|---|---|
| Virtualisation | VMware Workstation Pro |
| Server OS | Windows Server 2025 Standard Evaluation |
| Domain | lab.local |
| Domain Controller | DC01 |
| Network | Isolated host-only network |

## Activities Performed
1. Installed and configured Windows Server.
2. Promoted the server to an Active Directory Domain Controller.
3. Created the domain and organisational units.
4. Created test accounts and a security group.
5. Configured group membership and tested access.
6. Performed DNS and domain-controller diagnostics.
7. Examined password reuse risks in the lab.
8. Reviewed password and account lockout policies.
9. Documented findings and recommendations.

## Key Security Observations
The assessment identified weaknesses involving password reuse, account lockout configuration and password policy settings.

Diagnostic warnings were documented separately rather than treated as confirmed vulnerabilities.

## Findings
Four observations were documented:
- Password reuse across test accounts.
- Account lockout policy not enforced.
- Weak password policy settings.
- Domain controller diagnostic warnings requiring investigation.

See the [Findings Register](findings/findings-register.md).

## Recommendations
- Enforce unique passwords.
- Implement an appropriate password policy.
- Configure account lockout controls.
- Enable multifactor authentication where supported.
- Apply least-privilege access.
- Review domain-controller diagnostic warnings.
- Maintain regular backups.
- Monitor authentication events.

## Project Deliverables

- [Public Assessment Report (PDF)](report/public/Solace-Logistics-AD-Report-PUBLIC.pdf)
- [Public Assessment Report (Word)](report/public/Solace-Logistics-AD-Report-PUBLIC.docx)
- [Findings Register](findings/findings-register.md)
- [Evidence Screenshots](screenshots/public/)

## Limitations
- This was an isolated virtual lab, not a production environment.
- Testing was limited to the accounts and configurations created in the lab.
- No production organisation was tested.
- Some domain-controller diagnostic warnings remained unresolved.

## Ethical Statement
All activities were performed in a controlled, isolated virtual environment for educational and defensive cybersecurity purposes.

## Author
Cybersecurity Portfolio Project
