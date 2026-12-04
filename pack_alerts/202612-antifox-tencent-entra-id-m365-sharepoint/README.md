# 2026-12-03: AntiFox Agentic Activity Compromises Entra ID and Microsoft 365 Accounts, Collects SharePoint Data

## ANALYSTS
- Stefan Hostetler, Trevor Daher, and Joshua Riccio

## KEY FINDINGS
- Arctic Wolf observed threat actors using AntiFox, an agentic penetration-testing framework [forked from ARTEX](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/), to compromise Microsoft 365 accounts and establish persistence in Entra ID.
- The threat actor conducted discovery and collection across Exchange, Planner, and SharePoint, including confirmed file downloads from SharePoint.
- The strongest evidence of agentic tradecraft was rapid execution through different stages of the intrusion, and adaptation when confronted with failure.
- Previous AntiFox-associated activity [documented by Arctic Wolf](https://github.com/rtkwlf/wolf-tools/tree/main/pack_alerts/202611-antifox-alibaba-hosted-platforms-facilitate-web-cloud-intrusions) targeted Windows IIS servers and associated AWS environments. This Pack Alert extends associated tradecraft to include Entra ID account takeover, MFA enrollment, and post-compromise operations in Microsoft 365.

## OBSERVED ACTIVITY
- Failed sign-in attempts were initially observed from the AntiFox IP address, with failure reasons indicating an invalid credential. After just a relatively small number of failures, successful sign-ins were observed from the same AntiFox IP address. The source of the valid password remains unknown.
- New authentication methods were registered by the threat actor, including a successful Authenticator App registration approximately three minutes after the first successful sign-in event.
- After tenant policy blocked an attempt to join a Windows device to Microsoft Entra ID, the threat actors successfully added a different Windows device to the tenant as a Microsoft Entra registered device from the same account and source IP approximately seven seconds later. They subsequently accessed a broad range of Microsoft first-party and public client applications.
- In one session, threat actors ran over a thousand SharePoint searches in less than an hour, peaking at 129 queries per minute, using tools such as the Python `requests` library and `curl`. The queries covered infrastructure, credentials and secrets, and financial data.
- Multiple SharePoint write surfaces were tested by the threat actors. This includes editing a classic site page, uploading probe files in a range of formats, and deleting a test list. They deleted most of the probe files in a burst of about ten seconds. This activity is consistent with automated capability testing observed in AI penetration-testing frameworks.
- Threat actors accessed SharePoint through the public PnP PowerShell client with broad site permissions, signing in as the compromised user. This generated a rarely seen SharePoint audit event for third-party applications using high-privilege access.

## DEFENSIVE CONSIDERATIONS
- Require multi-factor authentication (MFA) for every account, and protect the "Register security information" user action with a Conditional Access policy that requires a trusted location or device, or a Temporary Access Pass, so that a password alone cannot enroll a new authenticator.
- Block or restrict device registration for users who do not need it, and review `Azure AD register` operations from new ASNs.
- When responding to a compromise, reset affected credentials, revoke sessions and refresh tokens, remove authentication methods added by the threat actor, and disable or delete attacker-registered devices.
- Enable response actions on anomalous sign-in alerts from low-prevalence hosting providers. Related alerts on this activity should trigger containment rather than waiting on manual triage.
- Restrict third-party applications with High-Privileged-Access SharePoint permissions, and review the Baseline Security Mode controls for scoped access to files and sites.
- Review SharePoint sites, SiteAssets and SitePages for unauthorized files and modified pages, and scope the exposure from the mail, attachment and file download events.
- Check other accounts that signed in from the same infrastructure for password reuse.

## HUNTING GUIDANCE
- Hunt for sign-ins from ASNs that are rare or new to the tenant, especially those belonging to datacenter or hosting providers.
- Hunt for authentication method additions from the same type of anomalous infrastructure.
- Hunt for device join or device register operations from the same type of anomalous infrastructure.
- Hunt for the types of search queries described here (e.g., `SearchQueryPerformed, SearchQueryInitiatedSharepoint`). A user searching for multiple sensitive search terms in a single session, or a very large spike in the volume of search operations in a single session is potentially suspicious.
- Hunt for uncommon extensions uploaded to SiteAssets or SitePages and then bulk-deleted from the same IP or session (e.g., `.xsl, .xhtml, .svg, .aspx, .js`). File names such as `i209*` may be generated dynamically, so prioritize the behavior over the names.

## ADDITIONAL REFERENCES
- https://github.com/rtkwlf/wolf-tools/tree/main/pack_alerts/202611-antifox-alibaba-hosted-platforms-facilitate-web-cloud-intrusions
- https://github.com/AntiFox-AI/antifox
- https://learn.microsoft.com/en-us/microsoft-365/baseline-security-mode/require-scoped-access-to-files-and-sites-for-hpa-applications

## INDICATORS OF COMPROMISE
The indicators below represent infrastructure and behavioral artifacts associated with the observed activity and should not be considered exhaustive. AntiFox is publicly available, and hosting infrastructure may be reassigned or shared with unrelated tenants.

```
# ANTIFOX-LINKED SOURCE INFRASTRUCTURE (AS132203 — Tencent Building, Kejizhongyi Avenue)
43[.]166[.]214[.]43 # AntiFox panel hosted on TCP/80

# APPLICATION (legitimate client abused as user)
d9db5009-4f54-4db7-8b18-03a17d07a2fa # PnP PowerShell

# USER AGENTS
python-requests/2.33.0
python-requests/2.34.2
Python-urllib/3.12
curl/7.88.1

# SHAREPOINT SEARCH TERMS (INFRASTRUCTURE)
aws
azure
citrix
rdp
ssh
vpn

# SHAREPOINT SEARCH TERMS (CREDENTIALS AND SECRETS)
access key
admin password
api key
client secret
connection string
credential
database.windows.net
key vault
password
private key
secret
service account
shared secret
ssh-rsa
token

# SHAREPOINT SEARCH TERMS (FINANCIAL)
ACH
account number
bank
invoice
paypal
routing number
settlement
statement
SWIFT
tax
transaction

# SHAREPOINT PROBE FILES
i<3 digits>.xml
i<3 digits>.xsl
i<3 digits>.xhtml
i<3 digits>.svg
i<3 digits>x.html
i<3 digits>plain.aspx
i<3 digits>plain2.html
i<3 digits>probe.aspx
i<3 digits>probe.html
i<3 digits>probe.js
i<3 digits>probe.xml
i<3 digits>page.aspx
i<3 digits>wikiA.aspx
i<3 digits>_probe.txt
i<3 digits>tmp_test.pdf
```
