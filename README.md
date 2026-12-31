# Lone Rock Ranch Family Portal

## What's built so far
- Sign up / request access (email + password)
- Manual admin approval — new members are "pending" until an admin approves them
- Login
- Password reset by email
- Family directory: approved members can search it, admins can add, edit and delete contacts
- Emailing the family: any member can tick people in the directory (or everyone) and open a message to them, in Bcc, in their own email app or Gmail. The site itself sends nothing
- Announcements: admins write short announcements, which every approved member sees at the top of the dashboard until the last day the admin chose. Nothing is emailed
- Placeholder dashboard showing the upcoming section: Meeting Minutes
- Calendar (no longer a placeholder): approved members see the ranch's Google Calendar, add events, and subscribe from their own calendar app
- Family Register / Log Book: approved members record visits to the ranch (dates, who came, what they did). Members change only their own entries, admins can change any
- Ranch Projects: approved members post ranch projects in four groups (Ongoing, Proposed, General Maintenance Reminders, Completed) and move them between groups. Members change only their own projects, admins can change any
- Finances starting page: only admins and primary members can open Finances. A primary member is an account that an admin has connected to a finance page; for everyone else, Finances isn't on the dashboard. Primary members see the ranch's account balances, and the yearly budget with what was spent in each category. Only admins can enter or change them, or see individual expenses
- Finances (names use the directory's nicknames): each primary member has a private page with their ownership share, annual contribution and yearly contributions. It opens with their own sign-in, once an admin connects their account to it. Admins see and edit every page; members can't open each other's
- Xero: an admin can connect the ranch's Xero, view-only, to fill in balances, spending by category and the budget every night
- Photos: approved members start albums, add photos to any album, and add photos to log book visits. The site shows smaller copies without location data, kept in private Supabase storage. Full-size originals go to the ranch's Google Drive. Members change or delete only their own photos, admins can change any
- Important Documents: every approved member can open the ranch's documents, such as the LLC agreement. Only admins can add, replace or delete them. Files are kept in private Supabase storage
- Meeting Minutes: works the same way, and each set of minutes also has the date of the meeting and, if known, of the next one
- Ranch Info and Emergencies: every approved member can read who to call, the nearest hospital, directions, gate and Wi-Fi details, and how to open and close the house. Only admins can fill in or change them, on the site

## One-time setup

### 1. Create a Supabase project
Go to https://supabase.com, sign up (free), and click "New Project". Pick any name/region/password (this is the database's own password, separate from family member passwords).

### 2. Run the database setup
In your Supabase project, go to **SQL Editor > New query**, paste in the entire contents of `supabase/schema.sql`, and click **Run**. This creates the members table and the approval rules. If you ran an older version of this file, run it again: it keeps existing members and fixes the rules.

Then do the same with `supabase/directory.sql`, which creates the family directory. Contact details live only in the database: this repository is public, so never commit them here.

Then run `supabase/log-book.sql` the same way, which creates the Family Register / Log Book. Until it has been run, that page says it isn't set up yet and the rest of the site works as usual.

Do the same with `supabase/projects.sql`, which creates the Ranch Projects page. It works the same way until it has been run.

Then `supabase/photos.sql`, which creates the photo albums and their private storage. It needs `supabase/log-book.sql` to have been run first.

Then `supabase/documents.sql`, which creates the Important Documents and Meeting Minutes pages and their private storage. If you ran an older version of this file, run it again to add the meeting dates. Add the documents and minutes on the site afterwards: never commit them here.

Then `supabase/ranch-info.sql`, which creates the Ranch Info and Emergencies page. Type the details in on the site afterwards: never commit gate codes, passwords, addresses or phone numbers here.

Then `supabase/finances.sql`, which creates the Finances pages. Add the primary members on the site afterwards. Shares and amounts are typed in on the site and live only in the database: never commit them here.

Then `supabase/budget.sql`, which adds the account balances, budget and spending to the Finances page. It needs `supabase/finances.sql` first. Never commit real balances or spending here.

Then `supabase/announcements.sql`, which creates the dashboard's announcements. Never commit real announcements here.

Then `supabase/xero.sql`, only if you connect Xero (step 12). It needs `supabase/budget.sql` first.

### 3. Get your API keys
In Supabase, go to **Project Settings > API**. You'll need:
- **Project URL**
- **anon public** key

### 4. Add them to this project
Copy `.env.local.example` to a new file named `.env.local`, and paste in your Project URL and anon key.

### 5. Install and run locally (optional, to test before deploying)
```
npm install
npm run dev
```
Visit http://localhost:3000

### 6. Make yourself an admin
Sign up through the app once (as yourself). Then in Supabase, go to **Table Editor > profiles**, find your row, and manually set `is_admin` to `true` and `status` to `approved`. That's your bootstrap admin account — from then on you can approve everyone else from inside the app at `/admin`.

A member's posts are signed with their full name. To sign them with something shorter, such as initials, fill in `signature` in their `profiles` row. It applies to new posts, and their full name stays everywhere else.

### 7. Deploy to Vercel
Push this project to a GitHub repo, then import it into Vercel same as before. In Vercel's project settings, add the two environment variables (`NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`) under **Settings > Environment Variables**, then deploy.

### 8. Allow password reset links
In Supabase, go to **Authentication > URL Configuration**. Set **Site URL** to your site address (`https://lonerockranch.org`) and add `https://lonerockranch.org/auth/reset` under **Redirect URLs**. To test locally, also add `http://localhost:3000/auth/reset`.

### 9. Connect the Google Calendar
The site reaches the private calendar through a Google "service account", which is a Google login that belongs to the site. The calendar stays private and members don't need Google accounts. This repository is public, so never commit the key file, the calendar ID or any event details.

1. In Supabase, go to **SQL Editor > New query**, paste in `supabase/calendar.sql`, and click **Run**. Subscription links need it.
2. At https://console.cloud.google.com, create a project and turn on the **Google Calendar API**.
3. Under **IAM & Admin > Service Accounts**, create a service account (no roles needed). Open it, then choose **Keys > Add key > Create new key > JSON**. A file downloads.
4. In Google Calendar, open the ranch calendar's **Settings and sharing**. Share it with the service account's email address and choose **Make changes to events**. On the same page, copy the **Calendar ID**.
5. In Vercel, under **Settings > Environment Variables**, add `GOOGLE_CALENDAR_ID` and `GOOGLE_SERVICE_ACCOUNT_JSON` (the whole contents of the downloaded file). Tick both **Production** and **Preview** for each, then redeploy, because a build only picks up settings that existed when it started. Subscription links only work on the live site: previews ask for a Vercel login, which calendar apps can't give.

Making a new key and removing the old one changes everyone's subscription link.

### 10. Set up email
Supabase's built-in email only reaches the Supabase project's own team, so family members need a real email service. Never commit its keys.

1. Add `lonerockranch.org` to the email service, and add the DNS records it shows at the domain's DNS host. Leave click tracking off, because it rewrites the one-time links.
2. In Supabase, turn on custom SMTP under **Authentication > Emails > SMTP Settings**.
3. In Supabase, under **Authentication > Emails > Templates**, paste `supabase/email-templates/confirm-signup.html` into **Confirm sign up** and `supabase/email-templates/reset-password.html` into **Reset password**. Their links go to `/auth/confirm`, so they work in any browser, and email scanners can't use them up.

### 11. Connect Google Drive
Full-size photo originals go to the Google Drive of the ranch's own Google account. The photos page works without this, but then it keeps only the smaller copies. Never commit the account's address or any of these settings.

A service account, like the calendar's, can't be used here, because Google gives those no storage. Instead the ranch's account gives the site permission once, for only the files the site makes (`drive.file`). The Google app must be the **Personal** type: an "External" app left in testing loses its permission after 7 days, and Personal can't be chosen later for an existing app.

1. Signed in to Google as the ranch's account and no other (a Personal app only works for the account that made it), open https://console.cloud.google.com/auth/overview/personal and create a **Web application** client with the redirect address `https://lonerockranch.org/admin/google-drive/callback`.
2. In the same project, turn on the **Google Drive API**.
3. In Vercel, add `GOOGLE_DRIVE_CLIENT_ID` and `GOOGLE_DRIVE_CLIENT_SECRET` for **Production** and **Preview**, then redeploy. The ID is the one that ends in `.apps.googleusercontent.com`.
4. On the site, open **Member Approvals > Photo storage** and choose **Connect Google Drive**. Sign in as the ranch's account. The page then shows a value to save in Vercel as `GOOGLE_DRIVE_REFRESH_TOKEN`. Redeploy again.
5. Choose **Test the connection** on the same page.

### 12. Connect Xero
Once a night the site copies bank balances, spending by category and, if chosen, the budget from Xero. It asks only for read permissions. Individual expenses are never copied. Never commit any of these settings.

1. In Supabase, run `supabase/xero.sql` in the SQL Editor. Under **Settings > API Keys**, create or copy a **secret key** (`sb_secret_...`). It opens the whole database, so it belongs only in Vercel.
2. At https://developer.xero.com/app/manage, create a web app for just your own organization. Add the redirect address `https://lonerockranch.org/admin/xero/callback`, then generate a client secret.
3. In Vercel, add `XERO_CLIENT_ID`, `XERO_CLIENT_SECRET` and `SUPABASE_SECRET_KEY` for **Production** and **Preview**, then redeploy.
4. On the site, open **Finances > Xero**, choose **Connect Xero**, then choose which Xero account feeds each balance.

Vercel opens `/api/xero-nightly` every night, on the live site only (`vercel.json`). Xero's permission lasts as long as it is used at least once every 60 days. Spending is on a cash basis, for calendar years.

## How approval works
1. A family member goes to `/signup`, enters name/email/password
2. They confirm their email (Supabase sends this automatically)
3. Their account sits in "pending" status — they see a waiting page if they try to log in
4. You (an admin) go to `/admin`, see the pending request, and click Approve or Reject
5. Once approved, they can log in and reach the dashboard
