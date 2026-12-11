# VAMSEE Security Readiness Pack

**Status:** Working document — 11 December 2026  
**Certification:** VAMSEE is not ISO/IEC 27001 certified. This document is not a certification, audit report, penetration-test report, or guarantee of security.

## 1. Current operating boundary

- Application hosting and database platform currently identified: Cloudflare Workers and Cloudflare D1.
- Current access model reported by the operator: solo access.
- No KServe or other client production/customer data is authorised for use in demonstrations or testing.
- Demonstrations must use synthetic sample data only.
- No live customer data may be collected, imported, accessed, or processed until the client has approved the scope in writing and the required controls have been evidenced.
- AI-assisted customer responses must receive human review unless the client expressly approves a documented alternative.
- Prefer client-approved systems and least-privilege access; avoid unnecessary exports and duplicate storage.

## 2. Control status register

The status below is deliberately conservative. “Not evidenced” means the control has not yet been independently verified and must not be represented as implemented.

| Control area | Current evidence / known position | Status | Evidence required before live data |
|---|---|---|---|
| Hosting and data location | Cloudflare Workers and D1 identified; exact data locations/configuration not yet evidenced | Partially documented | Cloudflare account configuration, applicable region/data-location settings and vendor terms |
| Identity and authentication | Solo operator access reported; MFA enforcement not evidenced | Not evidenced | MFA enabled and tested for all privileged accounts |
| Authorisation / least privilege | Solo access reported; role matrix and service-token scope not evidenced | Not evidenced | Access matrix, scoped tokens, removal procedure |
| Tenant isolation | Application has organisation/workspace concepts; isolation tests not evidenced | Not evidenced | Automated cross-tenant access tests and review |
| Encryption in transit | HTTPS endpoint is used; full TLS configuration review not evidenced | Partially evidenced | TLS configuration and endpoint checks |
| Encryption at rest | D1/platform encryption configuration and key-management details not independently evidenced | Not evidenced | Provider documentation and configuration evidence |
| Secrets management | Secret inventory, rotation and repository scan not evidenced | Not evidenced | Confirm secrets are not committed; rotate exposed credentials; document rotation |
| Audit logging | Audit-log table exists in the database; coverage, immutability, access and retention not tested | Partially evidenced | Event coverage tests, access restrictions, retention and review process |
| Backups and recovery | Backup schedule and restore test not evidenced | Not evidenced | Backup policy and successful restore-test record |
| Vulnerability management | Dependency scanning and patch cadence not evidenced | Not evidenced | Dependency/security scan, remediation log and patch policy |
| Incident response | Written response plan and contact/escalation process not evidenced | Not evidenced | Approved incident plan and tabletop exercise |
| Data retention/deletion | Written retention schedule and verified deletion workflow not evidenced | Not evidenced | Data inventory, retention schedule, deletion test and evidence |
| Supplier/subprocessor review | Cloudflare identified; full subprocessor and contractual review not completed | In progress | Supplier register, DPA/terms review and subprocessor review |
| Privacy and contracts | DPA, confidentiality and breach-notification terms being prepared | In progress | Signed agreement defining purpose, roles, instructions, breach notice and deletion |
| Secure development | Code review and release controls not independently assessed | Not evidenced | Review checklist, protected branch/review process and deployment log |
| Business continuity | Continuity and recovery arrangements not evidenced | Not evidenced | Documented continuity plan and test |

## 3. Minimum gate before any live client data

Do not enable production-data processing until all applicable items below are complete and approved:

1. Written scope, purpose, data categories, systems, roles and client instructions.
2. Signed confidentiality and data-processing terms, including retention, deletion, subprocessors and incident notification.
3. Named user access, MFA, least privilege and credential/secret review.
4. Tenant-isolation tests and access-control tests passed.
5. Encryption and data-location arrangements documented and accepted by the client.
6. Audit logging, backup/restore, incident response and deletion procedures tested.
7. Vulnerability/dependency review completed with critical/high findings addressed or formally accepted by the client.
8. Client security/vendor checklist reviewed and every requirement mapped to evidence or an agreed gap/exception.
9. Written client approval to start the specific pilot.

If any mandatory control is missing, use the client's own approved support platform with restricted access or continue with synthetic data only. Do not upload live data as a workaround.

## 4. Demonstration and pilot safeguards

- Use fictional names, email addresses, order references and shipment IDs.
- Do not use screenshots, exports or copied tickets containing real customer details.
- Limit demo accounts to the minimum necessary.
- Do not expose credentials, API keys or access tokens in screenshots, logs or shared documents.
- Keep human approval for AI-generated replies.
- Define pilot volume, operating hours, escalation ownership, retention and exit/deletion steps in writing.

## 5. Evidence folder checklist

Collect and date-stamp the following before vendor review:

- [ ] System/data-flow diagram
- [ ] Data inventory and classification
- [ ] Cloudflare account security and data-location evidence
- [ ] MFA and privileged-access screenshots (secrets redacted)
- [ ] Role/access matrix and token inventory (values redacted)
- [ ] Tenant-isolation and access-control test results
- [ ] TLS/encryption evidence
- [ ] Secret scan and dependency/vulnerability scan results
- [ ] Audit-log sample and retention settings
- [ ] Backup policy and restore-test result
- [ ] Incident response plan and exercise record
- [ ] Retention/deletion procedure and test result
- [ ] Supplier/subprocessor register and DPA review
- [ ] Confidentiality and data-processing agreement templates
- [ ] Security issue/remediation register
- [ ] Client-specific checklist and written approval

## 6. ISO/IEC 27001 readiness path

1. Define the organisation, service scope, interested parties and information-security boundaries.
2. Perform and document an information-security risk assessment.
3. Approve risk treatment, policies, roles and a Statement of Applicability.
4. Implement and retain evidence for applicable Annex A controls.
5. Train relevant personnel and establish operational monitoring.
6. Conduct internal audit and management review.
7. Close nonconformities and evaluate readiness with a competent independent certification body.

Certification is a separate formal audit process. Do not use “ISO certified”, “ISO compliant” or equivalent claims unless certification has actually been awarded and is in scope.

## 7. Vendor response position

VAMSEE can currently confirm that its application uses Cloudflare Workers/D1 and that demonstrations use synthetic data only. VAMSEE cannot yet claim that every control in this register is implemented or independently tested. We will map the prospective client's mandatory requirements to evidence, close agreed gaps, and obtain written approval before handling any live client data.

**Document owner:** VAMSEE operations  
**Review trigger:** Any material change to hosting, data types, access model, subprocessors or client scope.
