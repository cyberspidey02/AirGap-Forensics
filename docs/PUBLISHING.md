# Publishing safely to GitHub

This is a separate source-only reconstruction. Do not merge it into your original working project or copy your original `.git` directory, state directory, local configuration, reports, logs, APKs or evidence into it. Do not run git init inside the original project. Keep your working app and phone installation untouched.

1. Extract the ZIP to a new directory. Open that directory only in VS Code.
2. Create a new empty **private** GitHub repository named `AirGap-Forensics` initially. Do not initialize it with a README, license or gitignore.
3. Run these commands in the extracted repository root, not `desktop/`:

```powershell
git init -b main
git add .
py -3 scripts/check_publish.py
git diff --cached --stat
git diff --cached --name-only
```

Read the staged files. If the check flags anything, stop and remove the sensitive material from staging and from this copy. The check is only a guard against common mistakes, not proof of absence of secrets. Never force-add ignored files. Run `git diff --cached` to review text changes before committing.

```powershell
git commit -m "Initial public-ready AirGap Forensics source"
$remote = Read-Host "Paste the HTTPS URL of your new GitHub repository"
git remote add origin $remote
git push -u origin main
```

Use Git Credential Manager/browser sign-in if prompted; never paste credentials into the remote URL or README. Review the private repository in your browser. Only make it public after the Android build, personal-data review and any university/ownership or branding clearance. A license has not been selected on your behalf. Review GitHub's [source import guidance](https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github).

Do not publish the original report or unredacted screenshots. If you add screenshots later, use a fresh synthetic case and redact identifiers, paths, fingerprints and QR codes where appropriate. A `.gitignore` does not remove files already tracked, and it cannot identify a secret embedded in source code. If you accidentally publish sensitive material, revoke/rotate compromised credentials, remove them from history using GitHub's guidance, and evaluate the exposure.
