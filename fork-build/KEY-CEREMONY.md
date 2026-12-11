# Signing key: storage, use, loss and leaks

The fork's CRX files are signed with one RSA key. Its public half fixes the extension ID published in `FORK.md`, and
a browser that has this extension installed accepts an update only if that key signed it. Anyone who has the key and
can get a file served from the update feed (this repository's GitHub Releases), or installed by some other route, can
push code to every managed browser. So both the key and the feed are protected.

## How the key is kept

- **Encrypted at rest, always.** The key file is PKCS#8 `ENCRYPTED PRIVATE KEY` (PBES2: PBKDF2-HMAC-SHA256 with
  600,000 iterations, the OWASP Password Storage Cheat Sheet figure, and AES-256-CBC). The build refuses an
  unencrypted key (`PRIVATE KEY` or `RSA PRIVATE KEY`) and a key encrypted with fewer iterations.
- **Passphrase from the password vault.** Generate it there: 32 or more random characters (the build refuses fewer
  than 20 for a new key). The build asks for it each time and writes it straight to Node's standard input. It is never
  put on a command line, in an environment variable, in a file, a ticket or a chat.
- **Two vault entries.** The encrypted key file in one entry, the passphrase in another, both limited to the people
  who publish builds. At least two people know where they are, so the key isn't lost when one person is away.
- **Working copy** on the build machine only: `%USERPROFILE%\.browser-protection\signing.pem`, readable only by the
  build user, SYSTEM and Administrators (the script sets this). Never in the repository: the script refuses a key path
  inside it.
- **Build machine:** full-disk encryption, current updates, endpoint protection, no shared sign-ins.
- **Update feed:** the GitHub account that publishes releases uses two-factor sign-in. A token used for publishing is
  fine-grained, limited to this repository, and short-lived.
- **Once a year:** download the vault copy and run `-CheckKey` on it (step 4 below), so a broken backup is found
  before it is needed.

## Creating the key (once)

```powershell
.\fork-build\Build-Extension.ps1 -NewKey
```

It asks for the passphrase twice and prints the extension ID. Store the key file and the passphrase in the vault, and
put the ID in `FORK.md`.

## Building

```powershell
.\fork-build\Build-Extension.ps1 -Build 2 -UpdateBaseUrl 'https://github.com/IAPW-NoZeroDay/guardian-browser-protection/releases/download/v1.3.0.2'
```

It asks for the passphrase and checks the key before staging anything. `-Passphrase` takes a `SecureString` for a
scripted build. Don't build that from plain text in a script (`ConvertTo-SecureString -AsPlainText` puts the
passphrase in the script).

## Encrypting an existing unencrypted key (once)

These commands assume the key is at the default path. If it is somewhere else, change `-PlainKeyPath` and the paths
in steps 5 and 6. Run them from the repository folder in PowerShell 7.

1. In the vault, create a new entry with a generated passphrase of 32 or more random characters.
2. Write an encrypted copy. The unencrypted key is only read, never changed:

   ```powershell
   .\fork-build\Build-Extension.ps1 -EncryptKey -PlainKeyPath "$env:USERPROFILE\.browser-protection\signing.pem" -KeyPath "$env:USERPROFILE\.browser-protection\signing.enc.pem"
   ```

   Paste the passphrase at both prompts. The printed extension ID must be the one in `FORK.md`. If it isn't, stop:
   that is the wrong key.
3. Upload `signing.enc.pem` to the vault, in a separate entry from the passphrase.
4. Check the vault copy: download it outside the repository, for example to `$env:TEMP\signing-check.pem`, then:

   ```powershell
   .\fork-build\Build-Extension.ps1 -CheckKey -KeyPath "$env:TEMP\signing-check.pem"
   ```

   It must say "This is the published extension ID". Then delete the download:

   ```powershell
   Remove-Item "$env:TEMP\signing-check.pem"
   ```

5. Delete the unencrypted key and put the encrypted one in its place:

   ```powershell
   Remove-Item "$env:USERPROFILE\.browser-protection\signing.pem"
   ```

   ```powershell
   Rename-Item "$env:USERPROFILE\.browser-protection\signing.enc.pem" signing.pem
   ```

6. Confirm the build now uses the encrypted key:

   ```powershell
   .\fork-build\Build-Extension.ps1 -CheckKey
   ```

7. Find and delete every other unencrypted copy: vault attachments, USB drives, email, other PCs, cloud folders.
   Deleting a file does not remove it from backups, file history, synced folders or the disk itself. If an
   unencrypted copy has been anywhere you can't account for, treat the key as leaked (below).

## If the key is lost

Lost means there is no usable copy of the key, or the passphrase is gone. It can't be recovered, and nothing else can
sign updates for the current extension ID. Installed browsers keep the version they have and get no more updates.

1. Create a new key with `-NewKey`. It gives a new extension ID.
2. Put the new ID in `FORK.md`, then build and publish a release with the new key. The feed then names only the new ID.
3. In every place that deploys the browser policy (agent, Group Policy, Intune or another management tool), for Chrome
   and Edge:
   - add the new ID under `ExtensionSettings` with the same `installation_mode` and `update_url` as the old one;
   - copy the extension's managed settings from `3rdparty\extensions\<old ID>\policy` to
     `3rdparty\extensions\<new ID>\policy`;
   - remove the old ID from both.
4. Update anything else that names the old ID, and record the change and why it happened.

## If the key leaks, or may have leaked

Assume someone else can sign updates that browsers accept for the current ID. Browsers have no way to revoke a signing
key: the old ID stays trusted wherever it is not blocked.

1. **Secure the feed first.** Check this repository's releases and `updates.xml` for anything you didn't publish and
   remove it. Revoke every publishing token, check the account's sign-in and two-factor settings, and review
   collaborators and the audit log.
2. **Move to a new key:** follow steps 1 to 3 of "If the key is lost".
3. **Block the old ID** in the same policy: set `ExtensionSettings\<old ID>` `installation_mode` to `blocked`, so the
   old extension is removed and can't be installed again.
4. **Destroy every copy** of the old key, including the vault entries, once nothing needs it.
5. **Treat it as a security incident:** record how it leaked, what was exposed, and which releases could have been
   affected, and follow the incident response process.
