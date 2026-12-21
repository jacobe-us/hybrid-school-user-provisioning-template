# Recover an interrupted provisioning run

**Do not start a second creation attempt for the same person.** Coordinate with other operators. The lock and journal belong to the original Windows profile.

1. Open the latest relevant log under the configured log directory (default `%LOCALAPPDATA%\HybridProvisioning`). Record the last stage and first failure privately.
2. Match the journal's account identifiers to both directories. Check enabled or suspended status, OU and groups. Stop if ownership is uncertain or the wrong tenant is selected.
3. Correct the dependency that failed. If AD is already enabled, follow your access review process before continuing.
4. From the original Windows profile, run the resume command below for the verified username. Review the log and audit the result separately.

```powershell
# Fictional account. Resume can change both directories.
.\New-HybridSchoolUser.ps1 -ResumeUser zzdemo01
.\New-HybridSchoolUser.ps1 -VerifyUser zzdemo01
```

For verification, exit 0 means pass, 1 means failure and 2 means pass with differences. Review each difference against the intended role. Use `-AbandonJournal` only after resolving the accounts manually. It releases the journal without reversing directory changes.

## Isolated recovery drill

**This exercise makes live changes.** Use an isolated lab, a disposable staff identity, the configured simulation role and Google OU, the required username prefix and no optional groups. Run `-CheckMappings` and review a Test preview first. Use a fresh test identity for each case.

```powershell
.\New-HybridSchoolUser.ps1 -Create -SimulateFailureAfter ADGroupsVerified
```

| Failure point | Expected state at the simulated stop | Check before resuming |
|---|---|---|
| ADCreated | Disabled AD account created | GUID and OU match |
| ADPasswordSet | Password step recorded | Account remains disabled |
| ADGroupsVerified | Required groups checked | Membership matches the role |
| GoogleCreated | Suspended Google account staged | Google ID, email and OU match |
| Activating | Activation recorded before enablement | Both accounts still staged |
| ADEnabled | AD enabled before Google activation | Journal still says Activating, Google suspended |

### Illustrative log excerpt

These fictional message bodies omit timestamps and severity. They show why the journal stage alone cannot establish account status.

```text
Stage: zzdemo01 -> Activating
AD account enabled.
Unfinished run for 'zzdemo01' at stage 'Activating'. Do not create another account for this person. Fix the cause, then run: -ResumeUser zzdemo01
Resuming zzdemo01 from stage Activating.
Google account unsuspended.
Stage: zzdemo01 -> Complete
```

Record the observed stop, pre-resume state, verification exit code, unexpected differences and cleanup ticket. Confirm one account per directory and remove disposable identities through the approved lab cleanup process. Keep real journals and logs private.

[Return to setup](../README.md)

## What to keep after a run

A journal contains the user's name, account IDs and group assignments. Error messages in the run log can include names as well. Restrict the state folder to the operator and approved recovery staff. Keep active journals in place until both directories have been reconciled.

There is no automatic cleanup. Assign an owner to review Completed, Abandoned and Logs against the school's retention schedule. Once the ticket is closed and the approved retention period has passed, remove expired records unless a hold applies. Keep names and raw logs out of public reports.
