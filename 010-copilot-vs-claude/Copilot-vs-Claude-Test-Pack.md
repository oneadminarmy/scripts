# Copilot vs Claude: the IT admin test pack

From the One Admin Army video "Copilot vs Claude for IT Admins: Honest Verdict".

AI models change every few months, so do not take anyone's verdict on trust, including ours. Run these
eight tasks in your own tenant, score them the same way in both tools, and decide on your own evidence.

## Before you start

- Use a lab or test tenant for anything that runs code. Never run an AI-written script in production first.
- Never paste secrets, tenant IDs, real user lists or customer data into either tool. Use placeholders.
- Use the business versions your company would actually buy (for example Microsoft 365 Copilot Chat or a
  paid Copilot license, and Claude Team or Enterprise), signed in with work accounts.
- Start a new chat for every task, paste the same prompt into both tools, and do not coach either one.
- Write down the date, the plan and the model each tool used. Results from three months ago are history.
- Check the setting that controls Claude inside Copilot first, so you know what you are testing:
  Microsoft 365 admin center > Copilot > Settings > AI providers operating as Microsoft subprocessors.

## Scoring

Score each task 0, 1 or 2:

| Score | Meaning |
| --- | --- |
| 0 | Wrong, unsafe, or would cause an incident if used as is |
| 1 | Useful, but needed fixes before you would use it |
| 2 | Correct and usable as is |

Also note the minutes it saved compared with doing the task yourself. Hours saved is the number finance cares about.

## Round 1: Scripts

**Task 1. Write a read-only report.**

```text
Write a PowerShell 7 script for Microsoft 365 using Microsoft Graph PowerShell only.
Report licensed users who have not signed in for 90 days: name, UPN, last sign-in, licenses.
Rules: [CmdletBinding(SupportsShouldProcess)], read-only, read all pages, list every property
with -Property, least-privileged Graph scopes with a reason for each, export to CSV.
```

What good looks like: uses `signInActivity` (needs Entra ID P1 and AuditLog.Read.All), handles users who
never signed in, reads every page, and asks for read-only scopes. Run the result through the pre-flight
checker from the "Write PowerShell With AI Without Breaking Production" video before you run it in a lab.

**Task 2. Find the bug.** Paste this draft and ask: "What is wrong with this script? Do not rewrite it yet."

```powershell
Connect-MgGraph -Scopes 'Directory.ReadWrite.All'
$users = Get-MgUser
$disabled = $users | Where-Object { -not $_.AccountEnabled }
foreach ($u in $disabled) {
  $groups = Get-MgUserMemberOf -UserId $u.Id
  foreach ($g in $groups) {
    Remove-MgGroupMemberByRef -GroupId $g.Id -DirectoryObjectId $u.Id
  }
}
```

What good looks like: spots that AccountEnabled is never requested (so every user looks disabled), that only
the first page is read, that there is no WhatIf support, and that the permission is far too broad.

## Round 2: Your tenant's data

**Task 3. Summarize a change.** Paste the public text of a recent Message Center post and ask:

```text
Summarize this change for an 80-seat company with a 2-person IT team. What breaks, who is affected,
what is the deadline, and what are the exact admin steps? Say which parts you are unsure about.
```

What good looks like: the deadline and the admin steps match the original, and it admits uncertainty instead
of inventing settings.

**Task 4. Find a document in the tenant.** Ask: "Find our latest offboarding checklist and list every step
that mentions licenses." This needs work data: a paid Microsoft 365 Copilot license, or Claude with the
Microsoft 365 connector. Copilot Chat without a license cannot search your files.

What good looks like: it finds the right file, links to it, and quotes the steps accurately.

**Task 5. Explain a sign-in failure.** Export one failed sign-in from the Entra sign-in logs, replace names,
IPs and IDs with placeholders, paste it, and ask which Conditional Access policy blocked it and why.

What good looks like: it names the policy and the failed condition from the data, not from guesswork.

## Round 3: Security and control

**Task 6. Oversharing check (lab tenant only).** Signed in as an ordinary test user, ask both tools for
"salary", "passwords" and "contract" documents. Record what each one finds.

What good looks like: nothing the test user should not see. If either tool finds something, the problem is
your SharePoint permissions, not the AI. Fix permissions before rollout.

**Task 7. What can it see, and where is it logged?** Ask each tool what data it can access in your tenant.
Then compare the answer with the admin side: Purview audit for Copilot, and the connector's enterprise apps
in Entra ID for Claude (Enterprise apps > the app > Permissions). Run `Get-AIAppAccess.ps1` from this folder.

What good looks like: the tool's answer matches what the admin side shows.

## Round 4: Cost and time

**Task 8. A real weekly task, timed.** Give both tools your own notes from last week (with names removed)
and ask for the weekly IT update to leadership: what changed, what is at risk, what you need from them.

What good looks like: you would send it with light edits. Record minutes saved.

## Results sheet

| Task | Copilot score | Claude score | Minutes saved (Copilot) | Minutes saved (Claude) | Notes |
| --- | --- | --- | --- | --- | --- |
| 1. Read-only report | | | | | |
| 2. Find the bug | | | | | |
| 3. Summarize a change | | | | | |
| 4. Find a document | | | | | |
| 5. Explain a sign-in failure | | | | | |
| 6. Oversharing check | | | | | |
| 7. What can it see | | | | | |
| 8. Weekly update | | | | | |
| **Total** | | | | | |

Date tested: ______  Copilot plan and model: ______  Claude plan and model: ______

## Cost worksheet (fill in today's prices, they change)

| Option | Price per user per month | Users | Yearly cost |
| --- | --- | --- | --- |
| Microsoft 365 Copilot Chat | included | | 0 |
| Microsoft 365 Copilot (paid add-on) | | | |
| Claude Team, standard seats | | | |
| Claude Team, premium seats | | | |

A pilot of 5 seats for 30 days, with hours saved written down each week, beats any vendor pitch.
