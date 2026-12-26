# Intune setup checklist for a small org

From the One Admin Army video "Intune Setup From Zero for a Small Org". Harbor Lane Group is fictional.
Menu names come from Microsoft's documentation in December 2026 and can change.

## Before you start

- [ ] Every pilot user has a license that includes Intune (Business Premium does)
- [ ] Laptops run Windows 11 Pro, Business or Enterprise, not Home
- [ ] Laptops are on a supported version (Windows 11 Pro 24H2 stopped getting updates in October 2026)
- [ ] OneDrive is backing up Desktop, Documents and Pictures for each pilot user
- [ ] Two working break-glass accounts
- [ ] `Get-IntuneReadiness.ps1` run once, output saved

## 1. Policies and pilot group

- [ ] `New-IntuneStarterPolicies.ps1 -PilotUsers ... -Apply -WhatIf` reviewed, then run with `-Apply`
- [ ] Both policies are assigned to the pilot group only
- [ ] Older laptops: a disk encryption policy too (Endpoint security > Disk encryption), because the
      compliance policy only checks BitLocker and does not turn it on

## 2. Automatic enrollment

- [ ] Intune admin center > Devices > Enrollment > Windows > Automatic Enrollment
- [ ] MDM user scope: Some, with the pilot group. WIP user scope: None
- [ ] Signed out of the Global Administrator account afterwards

## 3. First laptop

- [ ] New laptop: sign in with the work account at the Windows setup screen
- [ ] Laptop in use: Settings > Accounts > Access work or school > Connect > Join this device to Microsoft Entra ID
- [ ] Not the email address box: that only registers the laptop as a personal device
- [ ] The person knows they get a new Windows profile, and their files are in OneDrive
- [ ] Domain-joined laptops: leave them joined. Hybrid join them and enroll with Group Policy, or switch at replacement

## 4. Phones

- [ ] App protection policy for iOS and one for Android, targeting the core Microsoft apps
- [ ] Backup of work data to personal cloud storage: blocked
- [ ] Work data can only be sent to policy managed apps

## 5. Prove it

- [ ] Laptop restarted once after encryption finished (BitLocker is only checked at startup)
- [ ] Intune > Devices > Windows shows the laptop as Compliant
- [ ] Wipe tested on a spare laptop
- [ ] `Get-IntuneReadiness.ps1` run again, output saved

## 6. Widen, then enforce

- [ ] Block personally owned Windows devices: Devices > Enrollment > Device platform restriction
- [ ] Widen in groups: head office, sales, then warehouse and shared PCs
- [ ] When every device has a policy: Endpoint security > Device compliance > Compliance policy settings >
      Mark devices with no compliance policy assigned as: Not compliant
- [ ] Conditional Access policy that requires a compliant device: report-only first, break-glass excluded
- [ ] Report-only results reviewed, then switched to On
