# Is it really IT? One-page card for staff

From the One Admin Army video "Fake IT Support on Teams: Lock Down External Chat".
Demo company: Harbor Lane Group (fictional). Replace the parts in brackets and print it.

## Our IT team will never

- Message you first and ask for remote control of your computer
- Ask for your password, or a code from your phone
- Ask you to paste a command or install a "fix" from a link
- Mind if you hang up and call us back

## If somebody says they are from IT

1. Don't share your screen, a code or your keyboard.
2. Look for the word **External** next to their name. If you see it, it isn't us.
3. Ask for this month's helpdesk phrase. No phrase, no help.
4. Hang up. Call IT on [the number on your badge], not a number they gave you.

## If you already let them in

1. Turn off Wi-Fi or unplug the network cable. Leave the computer on.
2. Call IT now: [number]. You won't be in trouble. Minutes matter.

---

# For IT: how to run the phrase

- Pick two ordinary words a month. Share them in person, on paper, or in a channel with no guests.
- IT says the phrase first. Staff never have to prove themselves to a caller before that.
- Never send the phrase in reply to a request for it.
- Change it the same day if anyone says it to a stranger.
- Password or MFA resets need more than the phrase: call the person back on the number in your HR system.

# For IT: if a remote session already happened

1. Isolate the device in the Microsoft Defender portal.
2. Revoke the person's sign-in sessions in Entra, then reset the password from a clean device.
3. Look for new MFA methods and new inbox rules on the account.
4. Look for new programs that start at sign-in, and for remote tools you did not install.
5. Wipe the device and set it up again. Don't try to clean it.
6. Block the sender's domain in the Teams admin center and report the chat.

# If you don't use Quick Assist, remove it

Run as administrator on the device, or deploy it as an Intune platform script:

    Get-AppxPackage -AllUsers -Name MicrosoftCorporationII.QuickAssist | Remove-AppxPackage -AllUsers

Test it on one computer first. If you use Intune Remote Help, don't block the Quick Assist web address
instead, because Remote Help depends on it.
