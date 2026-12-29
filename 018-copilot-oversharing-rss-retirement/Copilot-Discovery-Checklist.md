# Before Restricted SharePoint Search retires (January 31, 2027)

From the One Admin Army video "Restricted SharePoint Search Ends Jan 31: Fix Copilot Now".
Demo company: Harbor Lane Group (fictional). Check every menu name against Microsoft's docs before you start.

Key dates (Microsoft message MC1395311):
- July 31, 2026: Restricted SharePoint Search can no longer be turned on.
- January 31, 2027: Restricted SharePoint Search stops working. Nothing moves to Restricted Content Discovery automatically.
- February 28, 2027: the Restricted SharePoint Search PowerShell cmdlets are retired.

## 1. Find out where you stand
- [ ] Run `.\Get-CopilotDiscoveryStatus.ps1 -TenantName <yourtenant>` (read-only)
- [ ] Note whether Restricted SharePoint Search is ON and how many sites show **Review**
- [ ] SharePoint admin center > Reports > Data access governance: run the "Everyone except external users" site permissions report and export it

## 2. Decide what stays hidden
- [ ] Open `sites-review.csv` and put **Yes** in the Hide column for finance, payroll, HR, legal, executive and old open-sharing project sites
- [ ] Get the data owner (for us, the finance director) to sign off on the list

## 3. Hide those sites
- [ ] Preview: `.\Set-RestrictedContentDiscovery.ps1 -TenantName <yourtenant> -CsvPath .\sites-review.csv`
- [ ] Check: add `-Apply -WhatIf`
- [ ] Apply: `-Apply` (safe to run twice)
- [ ] Start well before January 31: large sites can take days to drop out of Copilot

## 4. Prove it
- [ ] Sign in as a test user with a Copilot license and ask about a file on a hidden site: no answer from that site
- [ ] Open the hidden site directly: it still opens, and search inside the site still works
- [ ] Run Get-CopilotDiscoveryStatus.ps1 again: no sites left at **Review**

## 5. Clean up
- [ ] Turn off Restricted SharePoint Search (`Disable-SPORestrictedSearch`) once step 4 passes
- [ ] Fix the sharing on every hidden site (remove "Everyone except external users", use groups)
- [ ] Put a review date in the calendar: Restricted Content Discovery is meant to be temporary
