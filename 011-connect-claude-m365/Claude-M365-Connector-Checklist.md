# Claude connector for Microsoft 365: admin rollout checklist

From the One Admin Army video "Connect Claude to Microsoft 365: Admin Consent Done Right".
Demo company: Harbor Lane Group (fictional, harborlane.example).

Claude's connector settings change often. Before you roll out, read the current "Set up the Microsoft 365
connector" and "Microsoft 365 connector security guide" articles in the Claude Help Center, and check
every step below against them.

## Before you consent

- [ ] Fix oversharing first. Claude only reaches what the signed-in user can already open, so anything
      shared with everyone is one question away.
- [ ] Restrict user consent (Entra admin center > Enterprise apps > Consent and permissions > User consent
      settings). Run Get-AIAppAccess.ps1 from the Copilot vs Claude video to see what is already connected.
- [ ] Create a security group for the people who may use the connector (we used SG-Claude-M365).
      Assigning a group to an enterprise app needs Microsoft Entra ID P1 (included in Business Premium).
- [ ] Decide which write tools you will allow. Ours: Outlook and Calendar on Always ask, Teams blocked.

## Step 1: Consent once and lock the door

- [ ] Team or Enterprise plan: a Claude organization owner adds Microsoft 365 under Organization settings >
      Connectors.
- [ ] A Microsoft Entra Global Administrator connects with a work account and consents on behalf of the
      organization. Read the permission list before you accept.
- [ ] Find both enterprise apps in Entra: "M365 MCP Client for Claude" and "M365 MCP Server for Claude".
- [ ] On both apps: Users and groups > add your group. Then Properties > Assignment required? > Yes.
      Or run: `.\Set-ClaudeConnectorAccess.ps1 -GroupName 'SG-Claude-M365'` (preview), then add `-Apply`.

Remember: once a tenant has consented, people on any Claude plan, including personal ones, can try to connect
their work account. Assignment required on both apps is what stops that.

## Step 2: Trim what Claude can write

- [ ] Remove permissions for write tools you will never allow, so Entra says no even if a Claude setting
      changes. Example (Teams write tools):

      .\Set-ClaudeConnectorAccess.ps1 -GroupName 'SG-Claude-M365' -RemoveScopes ChatMessage.Send, ChannelMessage.Send, Chat.Create -Apply -WhatIf

- [ ] Blocking SharePoint? Revoking Sites.Read.All alone is not enough: Files.Read.All also covers files
      stored in SharePoint.
- [ ] Per-user grants stay after a tenant-wide revoke. Add `-IncludeUserGrants` to trim them too.
- [ ] Any new admin consent adds every permission back. Re-run the trim after every re-consent.
- [ ] In Claude: Organization settings > Connectors > Microsoft 365. Set every tool on purpose:
      Always allow, Always ask or Blocked. Start with nothing on Always allow, because Always allow can let
      Claude act without asking, including in scheduled tasks and Claude Code routines.
- [ ] Added the connector before November 9, 2026? Some write tools were blocked by default until at least
      December 9, 2026. On or after that date, tools you never set change to Always ask. Check them now.

## Step 3: Conditional Access (Entra ID P1)

- [ ] Create a policy that targets both Claude apps and requires MFA. Start in report-only mode.
- [ ] Keep your device compliance policy assigned to both apps. Do not weaken it as a workaround.
- [ ] Location and network policies block the connector, because requests come from Anthropic's servers.
      For location or sign-in frequency policies, Anthropic recommends a named location with its published
      outbound IP ranges, excluded from that policy. Never use that exclusion on device compliance policies.

## Prove it

- [ ] Run `.\Get-ClaudeConnectorAccess.ps1` (read-only). Both apps should say Assignment required: Yes,
      only your group should be assigned, and the write permissions should be the ones you chose.
- [ ] As a pilot user: connect under Customize > Connectors > Microsoft 365, ask for a summary of last
      week's email, then ask for a reply draft. A tool on Always ask should wait for approval.
- [ ] As a test user outside the group: connecting should fail, because assignment is required.

## Every quarter

- [ ] Re-run the audit script.
- [ ] Review who is in the group and remove leavers.
- [ ] Re-trim the grant if anyone ran admin consent again.
- [ ] Review the write tool settings in Claude.
