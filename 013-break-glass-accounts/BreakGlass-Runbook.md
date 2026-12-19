# Break-glass accounts: setup and 90-day test runbook

Demo tenant: harborlane.example (Harbor Lane Group, a fictional 80-seat company used on the channel).
Menu names change often. Check each step against Microsoft's emergency access guidance before you rely on it:
https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access

## One-time setup

1. Audit what you have (read-only):
   `.\Get-BreakGlassReadiness.ps1 -GroupName 'SG-BreakGlass'`
2. Create the accounts, preview first:
   `.\New-BreakGlassAccount.ps1 -GroupName 'SG-BreakGlass' -Apply -WhatIf`, then without `-WhatIf`.
   Result: bg-admin-01 and bg-admin-02 on the tenant's initial onmicrosoft domain, cloud-only, in the
   break-glass group, with Global Administrator as an active, permanent assignment.
3. Authentication methods policy: make sure Passkey (FIDO2) is enabled and targets the break-glass group,
   and that Temporary Access Pass is enabled for that group.
4. For each account: a Privileged Authentication Administrator or Global Administrator issues a one-time
   Temporary Access Pass. Sign in with it at https://aka.ms/mysecurityinfo and register two FIDO2 security
   keys. Label each key with the account name only.
5. Store one key per account in each of two fireproof safes, in separate locations. Write down who can open
   each safe.
6. Conditional Access: exclude the break-glass group from every policy that blocks or restricts sign-in.
   Report-only policies don't block, so they don't need the exclusion. Keep the group's owner list empty.
7. Monitoring: send SignInLogs and NonInteractiveUserSignInLogs to a Log Analytics workspace, then create
   the alert rule in `BreakGlass-SignIn-Alert.kql` (severity 0, any result fires, email and text to IT).
   `.\Get-BreakGlassReadiness.ps1 -GroupName 'SG-BreakGlass' -AlertQueryPath .\BreakGlass-Alert.kql`
   writes the query with your object IDs filled in.
8. Retire any old emergency account: remove it from the group, delete it, and destroy any written password.
9. Re-run the readiness check. Every line should say PASS except the sign-in line until the first test.

## The 90-day test

Run it at least every 90 days, and also when someone in IT leaves or joins, and when your Microsoft
subscriptions change.

1. Two people go to the safe: one takes out one key for bg-admin-01.
2. Open a private browser window and sign in to the Microsoft Entra admin center with the key.
3. Do one harmless admin task, such as opening the Conditional Access policy list. Change nothing.
4. Confirm the alert reached every inbox and phone in IT. Note how long it took.
5. Sign out, close the window, return the key, and log the test.
6. Re-run `.\Get-BreakGlassReadiness.ps1 -GroupName 'SG-BreakGlass'`. Save the output with the date.
7. Check that no phone number, email address or authenticator app has been registered on the account.
8. If anyone with access to a safe has left, change that safe's combination.
9. Next quarter, test bg-admin-02 the same way.

## Test log

| Date | Account | Tested by | Alert received after | Readiness check | Notes |
| --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |
