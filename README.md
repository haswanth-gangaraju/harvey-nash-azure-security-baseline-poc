# Azure Security Baseline Automation — Defender, EntraID & NCSC CAF

POC demonstrating Terraform-automated Azure security baseline provisioning aligned to Cyber Essentials, NIST CSF, and NCSC CAF standards. Covers Microsoft Defender for Cloud, EntraID Conditional Access, Intune compliance baselines, and Key Vault automation. Built for the Harvey Nash Senior Infrastructure & Cloud Engineer contract.

## Components

| Component | Purpose |
|-----------|---------|
| Terraform (Defender module) | Defender for Cloud connectors, policy assignments, secure score reporting |
| Terraform (EntraID module) | Conditional Access policies, PIM, Identity Protection |
| PowerShell scripts | Qualys finding export, secure score dashboard, GPO deployment |
| GitHub Actions | CI: Terraform validate + security policy checks |
| Tests | Python unit tests for security logic and compliance rules |

## Security Standards Addressed

- **Cyber Essentials**: Patching, MFA, firewall rules, access control, secure config
- **NIST CSF**: Identify, Protect, Detect, Respond, Recover controls
- **NCSC CAF**: Cloud security principles for public sector workloads
- **Zero Trust**: EntraID Conditional Access, MFA, device compliance, least-privilege IAM

## Author

Haswanth Varma Gangaraju — [github.com/haswanth-gangaraju](https://github.com/haswanth-gangaraju)
