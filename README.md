# Lone Rock Ranch Family Portal

## What's built so far
- Sign up / request access (email + password)
- Manual admin approval — new members are "pending" until an admin approves them
- Login
- Password reset by email
- Family directory: approved members can search it, admins can add, edit and delete contacts
- Placeholder dashboard showing the upcoming sections: Finances, Calendar, Photos, Bulletin Board, Meeting Minutes, Blog

## One-time setup

### 1. Create a Supabase project
Go to https://supabase.com, sign up (free), and click "New Project". Pick any name/region/password (this is the database's own password, separate from family member passwords).

### 2. Run the database setup
In your Supabase project, go to **SQL Editor > New query**, paste in the entire contents of `supabase/schema.sql`, and click **Run**. This creates the members table and the approval rules. If you ran an older version of this file, run it again: it keeps existing members and fixes the rules.

Then do the same with `supabase/directory.sql`, which creates the family directory. Contact details live only in the database: this repository is public, so never commit them here.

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

### 7. Deploy to Vercel
Push this project to a GitHub repo, then import it into Vercel same as before. In Vercel's project settings, add the two environment variables (`NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`) under **Settings > Environment Variables**, then deploy.

### 8. Allow password reset links
In Supabase, go to **Authentication > URL Configuration**. Set **Site URL** to your site address (`https://lonerockranch.org`) and add `https://lonerockranch.org/auth/reset` under **Redirect URLs**. To test locally, also add `http://localhost:3000/auth/reset`.

## How approval works
1. A family member goes to `/signup`, enters name/email/password
2. They confirm their email (Supabase sends this automatically)
3. Their account sits in "pending" status — they see a waiting page if they try to log in
4. You (an admin) go to `/admin`, see the pending request, and click Approve or Reject
5. Once approved, they can log in and reach the dashboard
