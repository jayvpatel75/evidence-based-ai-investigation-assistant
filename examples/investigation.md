# Investigation draft

Mode: template. Analyst review required; citation validity does not prove a claim.

```text
Review 11 hunt leads. Available metadata does not establish compromise.

OBSERVATIONS
WIN-001: Office application spawned a shell (subject-1). [E0001]
WIN-002: PowerShell encoded command (subject-1). [E0001]
WIN-005: Office-spawned shell made a network connection (subject-1). [E0001, E0002]
WIN-003: Rundll32 script protocol (subject-1). [E0003]
WIN-004: Scheduled task creation (subject-1). [E0004]
WIN-004: Scheduled task creation (subject-1). [E0005]
AWS-001: Access key created (subject-2). [E0006]
AWS-004: Repeated failed console authentication (subject-3). [E0007, E0008, E0009]
AWS-002: Identity permissions changed (subject-2). [E0010]
AWS-003: CloudTrail logging configuration changed (subject-2). [E0011]
AWS-005: Credential creation followed by permission and logging changes (subject-2). [E0006, E0010, E0011]

HYPOTHESES
Activity may reflect authorized administration or adversary behavior; verify source evidence.

NEXT STEPS
Review the original events using the local evidence map.
Confirm authorization and inspect surrounding telemetry.
```
