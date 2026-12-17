# 2026-12-16: Threat Actors Abuse Vendor Service Principals and AWS Keys to Target Customer Cloud Environments

## ANALYSTS

- Joshua Riccio and Ross Phillips


## KEY FINDINGS
- **Credential abuse campaign using shared infrastructure:** Since December 7, 2026, Arctic Wolf Labs has been tracking a credential abuse campaign. The attacker infrastructure observed in a previously disclosed data breach of an American technology company and this campaign either matched directly or were from the same hosting provider. The actor successfully signed in with managed service provider (MSP) AWS access keys and Azure service principals in customer cloud environments.

- **Shared infrastructure:** The campaign activity spans multiple regions and uses infrastructure that was publicly reported in connection with the incident.

- **Signs of a scripted run through stolen credentials:** Two IPs sharing the same VPS provider as a reported breach IOC authenticated to eight unique customers using the same service principals in rapid succession. This suggests that the actor is systematically working through a collection of stolen credentials in an automated fashion. This is further supported by the finding that one of the IPv4 IOCs listed in the breached company's bulletin is hosting ARTEX.

- **Terraform-related credentials were compromised:** In the AWS compromise, abused credentials included Terraform, CI/CD pipeline and production service account credentials across multiple AWS accounts.

- **Supply-chain risk:** Terraform may store customer-owned cloud credentials and Terraform state files may contain sensitive credentials. Access to this environment could give direct access to downstream customer cloud environments.

- **Credential origin is still unconfirmed:** The link to the reported incident rests on shared infrastructure. No public reporting shows that the vendor credentials used in this campaign were exposed in that intrusion; how they were obtained is still under investigation by the breached organization.


## ATTACK DETAILS
- **Infrastructure:** The actor used residential proxy networks, an AWS EC2 instance, and VPS hosts. Most of the proxy overlap was with the Kookeey and YiLu networks.

- **Azure service principal sign-ins:**

    - On December 7, between 12:10 UTC and 2:06 UTC, two IPs signed in to eight unique customers using the same service principals.

    - `82.47.0[.]124` is a RedSwitches VPS reported by Aikido. In the reported incident, this host sent a POST request testing the actor's webhook with the user agent `curl/8.18.0`.

    - `84.75.40[.]31` is another RedSwitches host. Both RedSwitches IPs signed in to vendor application service principals using different versions of `curl` as the user agent.

- **AWS compromise (single customer):**

    - Ten of the customer's access keys were used for discovery, retrieving secrets, and assuming roles.

    - `94.69.187[.]86` (YiLu proxy) validated the same ten IAM access keys about 20 minutes before `32.197.127[.]15`, a publicly reported breach IOC, and used them for more than 900 AWS API operations.

    - `82.47.0[.]124` validated the same keys a day earlier, using the same user agent as `94.69.187[.]86`.

- **Post-compromise activity:**

    - Extensive cloud discovery and role assumption across accounts.

    - API activity consistent with successfully retrieving Secrets Manager secrets, Lambda function configurations, and Systems Manager parameters.

    - 29 accepted Systems Manager remote shell command requests targeting 55 EC2 instances across three AWS accounts.

    - Six port-forwarding sessions targeting internal PostgreSQL services.


## DEFENSIVE CONSIDERATIONS
- **Azure AD:** Search service principal sign-in logs for successful sign-ins from the listed IPs. Then review everything those service principals did afterwards.

- **AWS:** Search CloudTrail for API activity from the listed IPs. Prioritize discovery calls, attempts to retrieve secrets and role assumptions tied to vendor-owned access keys.

- **Rotate credentials:**

    - Rotate client secrets for the affected vendor service principals.

    - Rotate or deactivate the affected vendor AWS access keys.

- **Check Terraform and CI/CD exposure:** Review credentials tied to Terraform, CI/CD pipelines and production service accounts, since these were abused across multiple AWS accounts.

- **Hunt for follow-on activity:** Look for Systems Manager remote shell commands, port-forwarding sessions to internal services such as PostgreSQL, and access to Secrets Manager, Lambda configurations and Systems Manager parameters.


## INDICATORS OF COMPROMISE
The indicators below represent a subset of the IOCs associated with this activity and should not be considered exhaustive.

```
# IP ADDRESSES
82.47.0[.]124 # RedSwitches VPS seen authenticating with stolen vendor credentials. Publicly reported by Aikido.
84.75.40[.]31 # RedSwitches VPS seen authenticating with stolen vendor credentials
32.197.127[.]15 # AWS IP that was used for credential exfiltration in the reported breach, reported by Aikido and victim organization. Observed making numerous API calls to customer tenant.
94.69.187[.]86 # Part of the YiLu residential proxy network at the time of observation
150.228.103[.]246 # Part of both the Kookeey and YiLu residential proxy networks
187.180.212[.]79 # Part of both the Kookeey and YiLu residential proxy networks
163.128.79[.]215 # Part of both the Kookeey and YiLu residential proxy networks
177.136.182[.]51 # Part of both the Kookeey and YiLu residential proxy networks
201.71.19[.]104 # Part of both the Kookeey and YiLu residential proxy networks
177.103.26[.]231 # Brazilian mobile provider
```

## REFERENCES
- [Stolen HashiCorp release keys put Terraform and Vault users at risk](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk)

- Internal MDR Telemetry
