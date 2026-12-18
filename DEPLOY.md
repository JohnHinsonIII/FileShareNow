# Deploying FileShareNow to Hostinger

Pushing to the `main` branch on GitHub automatically uploads the app to Hostinger
(GitHub Actions → `.github/workflows/deploy.yml`). Only changed files are sent.

## What gets deployed

| Deployed | Never deployed |
|---|---|
| `index.php` | `data/` (database, encryption key, encrypted files, logs) |
| | `archive/` (previous builds, for rollback only) |
| | `README.md`, `DEPLOY.md`, `.github/`, `.gitignore` |

`data/` is also in `.gitignore`, so it never reaches GitHub. On the server the app
creates its own `data/` folder on first visit, and deploys never touch it.

## One-time setup

### 1. Hostinger (hPanel)
1. **Websites → Manage → Advanced → PHP Configuration**: PHP 8.1 or newer, with
   `pdo_sqlite`, `openssl`, `zip`, `fileinfo` enabled.
2. **Files → FTP Accounts**: note the FTP host, username and password
   (or create a dedicated FTP account limited to the app folder).
3. Decide the target folder, e.g. `public_html/filesharenow/`
   (→ `https://yourdomain.com/filesharenow/`), or `public_html/` for a subdomain root.

### 2. GitHub repository
**Settings → Secrets and variables → Actions**
- *Secrets*: `FTP_SERVER`, `FTP_USERNAME`, `FTP_PASSWORD`
- *Variables* (optional): `FTP_SERVER_DIR` — e.g. `public_html/filesharenow/` (keep the trailing `/`)

### 3. First deploy
Push to `main`, or run it manually: **Actions → Deploy to Hostinger → Run workflow**.
Then open the site and create the first Administrator.

## Moving existing data to Hostinger (optional)
To carry over your current users and files, upload the local `data/` folder once
with hPanel **File Manager** (zip → upload → extract) or an FTP client, into the
same folder as `index.php`. Keep `data/.app-key.php` with `data/fileshare.db` —
the files can't be decrypted without it.

## Hardening (recommended)
Move data outside the web root: create `/home/<user>/fileshare-data/`, then in
`index.php` set `define('FSN_DATA_DIR', '/home/<user>/fileshare-data');`

## Alternative: Hostinger's built-in Git deploy
hPanel → **Advanced → Git** can pull straight from this repo (public repo, or private
with the SSH deploy key it gives you). The target directory must be empty for the
first pull. It also deploys `README.md`/`archive/`, so the GitHub Action above is preferred.

## Rollback
`git revert <commit>` and push, or re-run an earlier successful workflow run.
