# Investigation draft

Mode: ollama. Analyst review required; citation validity does not prove a claim.

```text
Potential lateral movement and privilege escalation detected across Windows and AWS environments.

OBSERVATIONS
Office application spawned a shell and contained encoded PowerShell command on subject-1 [E0001, E0001]
Office-spawned shell made a network connection and Rundll32 script protocol was used on subject-1 [E0001, E0002, E0003]
Scheduled task creation observed twice on subject-1 [E0004, E0005]
Access key created and repeated failed console authentication detected on subject-2 [E0006, E0007, E0008, E0009]
Identity permissions and CloudTrail logging configuration changes observed on subject-2 [E0010, E0011]
Credential creation, permission, and logging changes detected on subject-2 [E0006, E0010, E0011]

HYPOTHESES
Possible post-exploitation activity
Unauthorized access or account compromise

NEXT STEPS
Investigate Office application and PowerShell activity on subject-1
Analyze network connections and scheduled tasks on subject-1
Examine Rundll32 script protocol usage on subject-1
Investigate AWS access key creation, failed console authentication, and identity permissions changes on subject-2
Review CloudTrail logging configuration changes on subject-2
```
