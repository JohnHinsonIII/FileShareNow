# FileShareNow v1.5 — Prod build

Secure file sharing, collaboration, and content management in **one PHP file**.
Feature model: OpenText Core Content Management / Core Share. Security core, demo mode, and e-mail & notifications: ProposalGatewayHub-FED v2.0.
Developed by John H. Hinson III, PhD. (Not affiliated with OpenText.)

## Deploy (Hostinger, via GitHub)

This repo deploys automatically to Hostinger: every push to `main` uploads `index.php`
over FTP with GitHub Actions. See **[DEPLOY.md](DEPLOY.md)** for one-time setup
(FTP secrets, target folder, PHP version).

After the first deploy:

1. Open `https://yourdomain/filesharenow/` and create the first Administrator.
2. New installations start in **demo mode**: the password is optional and everyone signs in by picking their name. For real use, set your password (Administration → My account), then turn demo mode off in Administration → Settings; MFA enrollment then applies at next sign-in.
3. To turn on e-mail: Administration → Email & notifications → enter the From address (and SMTP server, or leave blank for the host's mail), send a test, and add the cron job shown there (hPanel → Advanced → Cron Jobs).

**Upgrading from v1.0–v1.4:** replace index.php only (pushing to `main` does this automatically). The database upgrades itself on first visit; existing data is kept. Existing installations keep their current demo-mode setting. Do not upload the `archive/` folder — it holds the previous build for rollback only.

On first visit the app creates **one data folder** (locked with a deny-all `.htaccess`):

| Path | What it holds |
|---|---|
| `data/fileshare.db` | The only database: users, content, sharing, links, workflows, sessions, settings, audit trail |
| `data/security.log` | The only log (JSON lines, rotates at 5 MB) |
| `data/files/` | Documents and versions, AES-256-GCM encrypted, random names |
| `data/tmp/` | In-progress uploads and ZIP downloads (auto-cleaned) |
| `data/.app-key.php` | Encryption key — **back up together with the database** |

**Backup:** copy the `data` folder. **Restore:** put it back. For extra protection, set `FSN_DATA_DIR` at the top of index.php to a folder outside `public_html`.

## Features (OpenText Core–style)

- **Document management** — My Files, folders, grid/list views, drag-and-drop chunked uploads of files **or entire folders** (no host upload-size limit), version history with restore, ZIP download, in-browser preview (PDF, images, text) and editing (.md/.txt/.csv).
- **Business workspaces from business scenarios** — Project, Sales Opportunity, Contract, Employee File (HR), Customer Service Case, Proposal, **Course / School Assignments**, **Ebook / Paper Book Project**, **Certifications & Licenses**, General; each seeds a folder structure, reference field, status, and members.
- **Secure sharing** — share with people as Viewer / Commenter / Editor / Manager (inherited down folders, capped by account role); **public links** with password, expiration, view-only, and download limits; every view/download logged; admin view of all links.
- **Workflows** — sequential Approval, Review, and **Digital signature** (typed name + password re-authentication, bound to the document's SHA-256 and version). Tasks inbox, notifications.
- **Information governance** — classification (Public / Internal / Confidential / Restricted), **automatic PII classification** (SSN, Luhn-checked card numbers → Restricted), retention dates, legal holds, recycle bin with retention purge.
- **Content assistant** — summarize, key terms, dates/amounts/e-mails, ask questions across documents, compare two documents. Runs on the server; no content is sent to any outside service. Reads Word, Excel, PowerPoint, text-based PDF, and text.
- **Search** — names, tags, descriptions, and text inside documents; filters by type and classification.
- Comments with @mentions, favorites, recent, dashboard with activity feed, in-app notifications, per-user storage quotas.

## New in v1.5

- **Certifications & Licenses workspace** (🪪) for tracking a person's or team's credentials. It seeds Certificates & Licenses (Current, Expired & Superseded), Renewal Applications, Continuing Education (Certificates of Completion, Transcripts), Exam Prep & Study Materials, Verification Letters, and Receipts & Fees folders.
- **Credentials tracker** — open it from **🪪 Credentials** on the workspace banner:
  - Each credential has a name, type (certification, license, registration, security clearance, training, membership), issuing body, holder, credential/license number, issue and expiration dates, reminder lead time (default 60 days), status, continuing-education credits required and earned (hours, CEUs, CPEs, PDUs, CMEs…), renewal fee, verification link, linked certificate document, and notes.
  - **Credential numbers are encrypted at rest** (AES-256-GCM). Viewers see only the last 4 characters; CSV export is always masked.
  - Summary cards for total, current, renewal due, expired, next expiration, and continuing-education progress with renewal fees due within a year. Expired rows are red, renewals due amber; filter by holder, type, or text.
  - **Record renewal** sets the new expiration date (suggesting the next cycle), restarts the credit cycle, sets the status to Active, and re-arms reminders.
  - **Automatic reminders**: the workspace owner and members get a notice when a credential enters its reminder window and again if it expires — in the app, and by e-mail when e-mail is set up. Reminders are checked by the cron job and at most hourly when someone opens the Dashboard; each stage is sent once per expiration date.
  - Renewals due and expired credentials appear in the Dashboard's **Upcoming deadlines**; workspace cards show expiring and expired counts. Every change and reminder is audited.

## New in v1.4

- **Folder uploads** — drag one or more folders from your computer onto any folder or workspace (or click **Upload folder** in the toolbar) to upload everything inside, keeping the full subfolder structure (up to 32 levels, 20,000 files per drop).
  - A confirmation shows the number of files, total size, and folders first; folders that already exist with the same name are **merged** rather than duplicated, and the usual “Skip / Keep both / New version” choice applies once to all duplicate files.
  - Empty folders are recreated (drag-and-drop); system files such as `.DS_Store`, `Thumbs.db`, and `desktop.ini` are skipped; files over the size limit are reported and skipped.
  - Every file goes through the normal chunked, encrypted upload with the same policy checks (blocked types, PII classification, quotas), and each new folder is audited. Folders uploaded into a workspace inherit its members and permissions.

## New in v1.3

- **Ebook / Paper Book Project workspace** (📖) for writing and publishing a book. It seeds Planning & Outline, Manuscript (Drafts, Revisions, Final Manuscript), Editorial, Design (ebook cover, print wrap, interior layout, images), Front & Back Matter, Production Files (EPUB, print PDF), Publishing & Distribution (ISBN & copyright, metadata), Marketing & Launch, and Contracts & Permissions folders.
- **Book plan** — open it from **📖 Book plan** on the workspace banner:
  - **Book details**: author, genre, formats (ebook and print, ebook only, or print only), print trim size, whole-book word target, and target publish date with a countdown.
  - **Manuscript**: chapters plus front and back matter, in order (move up / down), each with status (Outline → Drafting → Revising → Editing → Proofread → Final), words written and target, writer, due date, linked manuscript document, and notes. **Count words from document** reads the linked Word, text, or text-based PDF file. Export the outline as CSV.
  - **Progress**: words toward the target, estimated print pages (≈275 words per page), chapters final, a status pipeline, checklist completion, and overdue items.
  - **Production checklist**: 26 standard steps seeded for every new book across Planning, Writing, Editing, Design & Formatting, Publishing, and Marketing & Launch — e.g., developmental edit, ebook cover, EPUB formatting, print cover wrap, proof copy, ISBNs, copyright, retailer uploads, ARCs, launch. Ebook-only and print-only steps are tagged and hidden when the book is not being published in that format. Add, edit, check off, or delete steps; set owners and due dates.
  - Overdue chapters and tasks are highlighted, and upcoming book deadlines appear with assignments in the Dashboard's **Upcoming deadlines** panel. Workspace cards show words, percent of target, and tasks done.
  - Editors and Managers can change the plan; Viewers see it read-only. Every change is audited. Deleting the workspace permanently also removes its book plan.

## New in v1.2

- **Course / School Assignments workspace** (🎓) for tracking school or college coursework. It seeds Syllabus & Schedule, Assignments (Instructions & Rubrics, Drafts), Submitted Work, Graded & Feedback, Class Notes, Readings & Resources, and Exams & Quizzes (Study Guides) folders.
- **Assignment tracker** — open it from **📚 Assignments** on the workspace banner:
  - Each assignment has a title, type (homework, reading, essay, project, lab, discussion, presentation, quiz, exam), course, due date and time, status (Not started → In progress → Submitted → Graded, or Excused), priority, points earned / possible, weight, a linked document from the workspace, and notes.
  - Summary cards for open, due in 7 days, overdue, submitted, and graded work, plus a **running course grade** with letter grade — weighted when weights are set, otherwise total points.
  - Overdue rows are highlighted; change status inline; filter by status, type, or text; **Export CSV**.
  - The **Dashboard** lists upcoming (next 14 days) and overdue assignments across every course workspace you can see; workspace cards show open / overdue counts and the current grade.
  - Editors and Managers can add and change assignments; Viewers see the tracker read-only. Every change is recorded in the audit log.
- **Delete a workspace** — Managers (and Administrators) can delete a workspace from **🗑 Delete** on its banner or the **⋯** menu on the Workspaces page, after typing its name to confirm. Everything moves to the recycle bin, members are notified, and the action is audited. Items under legal hold or retention block deletion.
  - **Restore** it from the Recycle bin to bring the workspace back with its members and assignments (renamed “(restored)” if the name has been reused). **Delete permanently** — or the automatic recycle-bin purge — removes the workspace, its files, and its assignments.
- Upgrading: replace index.php. The `assignments` table is created automatically on first visit; existing data is untouched.

## New in v1.1

- **Demo users** — demo mode is on for new installs. Administrators can add users with no password (they sign in from the name picker) or click **Add sample demo users** to create one Content Manager, Member, and Viewer. Users without a password are flagged “No password (demo)”.
- **E-mail & notifications** (ported from ProposalGatewayHub-FED):
  - Mail server settings: SMTP with STARTTLS/TLS and certificate verification, or the host's PHP mail(); SMTP password encrypted at rest and never sent to the browser; test e-mail.
  - **Notification groups**: named address lists; create, edit, duplicate, delete, pause; default groups.
  - **Folder / workspace notifications** (🔔 on any folder): choose groups, extra addresses, and which activity triggers e-mail (uploads, edits, deletions, restores, moves, comments, sharing, public-link downloads, workflows, governance changes). Activity is batched into one summary e-mail after a quiet period.
  - **Personal notices** by e-mail: items shared with you, tasks waiting, @mentions, workflow results.
  - **✉ Email**: send links to selected items (never attachments) to people, groups, or any address; “Email this link” sends a public link. Limited to 30 per user per hour.
  - Mail log, “Send queued now”, and a token-protected cron URL for cPanel.

## Security (carried over from ProposalGatewayHub, NIST 800-53 / FedRAMP Moderate aligned)

TOTP MFA (IA-2), password policy and 24-password history (IA-5), lockout after failed attempts (AC-7), system-use banner (AC-8), previous-logon notice (AC-9), inactivity lock and session termination (AC-11/12), role-based access enforced on the server (AC-3/6), encrypted sessions in SQLite, CSRF tokens + same-origin checks, strict nonce-based CSP and security headers, rate limiting (SC-5), HTTPS enforcement + HSTS (SC-8), AES-256-GCM at rest for files, text indexes, MFA secrets, and sessions (SC-28), blocked executable types incl. double extensions (SI-3), append-only SHA-256 hash-chained audit log with integrity check and CSV export (AU-9), generic errors only (SI-11). Optional demo mode for sample-data demonstrations.

## Roles

| Role | Can do |
|---|---|
| Administrator | Everything, including users, sessions, settings |
| Content Manager | Upload, workspaces, public links, workflows, legal holds, audit log, e-mail, notification groups |
| Member | Upload, public links, workflows, e-mail and folder notifications |
| Viewer | View, download, and comment on items shared with them |
