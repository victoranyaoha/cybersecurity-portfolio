# Active Directory Security Findings Register

**Assessment:** Solace Logistics Active Directory Lab  
**Environment:** Windows Server 2025 Standard Evaluation  
**Assessment type:** Controlled, isolated virtual lab

## Finding 1: Password Reuse

**Observation:** The same password was assigned to three test domain accounts.

**Security impact:** Password reuse increases the risk of unauthorised access if one account's credentials are disclosed.

**Recommendation:** Enforce unique passwords for every account and consider multifactor authentication.

## Finding 2: Account Lockout Policy Not Enforced

**Observation:** The account lockout threshold was configured as Never.

**Security impact:** Accounts may remain exposed to repeated password-guessing attempts without an account lockout control.

**Recommendation:** Configure an appropriate lockout threshold and duration, balancing security with the risk of denial of service.

## Finding 3: Weak Password Policy

**Observation:** The configured minimum password length was found to be short.

**Security impact:** Short passwords can be easier to guess or crack.

**Recommendation:** Apply a stronger password policy, use password screening where available, and encourage long, unique passphrases.

## Finding 4: Domain Controller Diagnostic Warnings

**Observation:** The dcdiag /q assessment reported DFSREvent and SystemLog warnings.

**Security impact:** These warnings indicate configuration or system events that require investigation. They do not, by themselves, establish a confirmed compromise.

**Recommendation:** Review the relevant event logs, investigate the reported warnings, and validate domain-controller health.

## Positive Validation

- DNS diagnostics for the lab domain passed.
- Domain users and security group membership were configured.
- Controlled access tests were performed.
- The temporary SMB share and test folder were removed after evidence collection.

## Assessment Limitations

- Testing was conducted in an isolated virtual environment.
- The findings describe the lab configuration, not a production organisation.
- Diagnostic warnings were recorded transparently and were not presented as confirmed vulnerabilities.
