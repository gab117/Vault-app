# Vault
A minimalist, password-protected credential vault. Data is encrypted (AES-256-GCM) and stays in your phone's browser.

## Deploy on GitHub Pages
1. Create a new repository on github.com (for example `vault`).
2. Add file > Upload files: upload everything inside this folder, then commit.
3. Settings > Pages > Source: "Deploy from a branch", branch `main`, folder `/ (root)`, Save.
4. After a minute or two, open https://YOUR-USERNAME.github.io/vault/

## Updating
Upload the new files to the same repository, then close and reopen the app. Your saved credentials stay. Back up first. If you already had a vault, tap "Recovery key" after unlocking.

## Install on your phone
Do this BEFORE creating your vault.
- iPhone (Safari): Share > Add to Home Screen
- Android (Chrome): menu > Install app / Add to Home screen

## Keep in mind
- Save the recovery key shown when you create the vault. Without it, a forgotten master password cannot be recovered.
- Older backup files still open with the password and recovery key in use when they were made.
- Clearing browser data or removing the app can erase the vault. Use "Back up" after changes.
