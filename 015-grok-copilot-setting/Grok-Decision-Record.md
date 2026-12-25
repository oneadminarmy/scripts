# Decision record: Grok (SpaceXSI) in Microsoft 365 Copilot

One page to fill in, so nobody has to guess later who decided what. Example company: Harbor Lane Group (fictional).
Dates and behaviour come from Microsoft's documentation in December 2026. Check message MC1595002 in your own
message center before you rely on them.

## 1. Facts for our tenant

| Question | Answer |
| --- | --- |
| Is the SpaceXSI setting visible, and what does it show today? | |
| Are we provisioned in the EU or EFTA (stays off by default)? | |
| Users with a Copilot licence (Get-GrokExposure.ps1) | |
| Is usage-based billing already on? (Copilot > Cost Management) | |
| Who does each spending policy cover, and is "Auto-apply new services" on? | |
| Is the older SpaceXSI setting under "AI providers operating as independent processors" in use? | |
| Do contracts or regulations limit which subprocessors may handle our data? | |

## 2. Decision (pick one)

- [ ] **No users.** Nobody has asked, or the data questions above aren't answered.
- [ ] **Specific users and groups (pilot).** Group: ____________ Reason: ____________ End date: ____________
- [ ] **All users.** Chosen on purpose, with a spending limit in place.

Approved by: ____________ Date: ____________ Review date: ____________

## 3. What was saved

| Setting | Value saved | Saved by, date |
| --- | --- | --- |
| Copilot > Settings > View all > AI providers operating as Microsoft subprocessors > SpaceXSI | | |
| Copilot > Cost Management > Configuration: policy name, group, limits | | |

## 4. Proof

| Test account | In the group? | Covered by billing? | Expected | What happened |
| --- | --- | --- | --- | --- |
| Pilot user | Yes | Yes | Can select Grok | |
| Second user | No | Yes, if possible | Can't select Grok | |

Both blocked: check billing, then group membership. Second user gets in: check the older independent processor setting.

## 5. To undo

Set SpaceXSI to **No users** and save, then remove the pilot group from its spending policy.
