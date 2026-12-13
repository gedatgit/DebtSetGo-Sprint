# DebtSetGo-Sprint
DebtSetGo – Personal Financer

Software Engineering Project
 Project Overview

DebtSetGo is an AI-powered personal finance platform built to help college students manage credit, savings, investments, and taxes — all in one place.
The system uses smart analytics and automation to help users build financial literacy and avoid costly mistakes.

Will be deployed soon

## First-time setup
The real settings files (`.env`) hold passwords and keys, so they are not in git.
Each one has a template next to it (`.env.example`) to copy and fill in.
You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) and
[Node.js](https://nodejs.org/) (only to generate random passwords below).
Each step shows the command for **Bash** (macOS, Linux, Git Bash) and for **PowerShell** (Windows).

Start in the folder you downloaded (`DebtSetGo-Sprint`) and go into the app folder:

```bash
cd debtsetgo_full
```

1. **Copy both templates.**

   Bash:
   ```bash
   cp .env.example .env
   cp server/.env.example server/.env
   ```
   PowerShell:
   ```powershell
   Copy-Item .env.example .env
   Copy-Item server/.env.example server/.env
   ```

2. **Set the MySQL passwords** in `.env`. You don't install or set up MySQL:
   Docker runs it and creates the database and its user with these passwords the
   first time it starts. These commands make up two random passwords and put them
   in the file.

   Bash:
   ```bash
   for KEY in MYSQL_ROOT_PASSWORD MYSQL_PASSWORD; do
     P=$(node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))")
     sed -i.bak "s/^$KEY=.*/$KEY=$P/" .env
   done
   rm .env.bak
   ```
   PowerShell:
   ```powershell
   foreach ($key in "MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD") {
     $p = node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))"
     (Get-Content .env) -replace "^$key=.*", "$key=$p" | Set-Content -Encoding ascii .env
   }
   ```
   MySQL only reads these on that first start. To change them later, run
   `docker compose down -v` (this deletes all app data) and start again.

3. **Set `JWT_SECRET`** in `server/.env` (it signs logins). With Docker, this is
   the only value in that file you need to change.

   Bash:
   ```bash
   J=$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))")
   sed -i.bak "s/^JWT_SECRET=.*/JWT_SECRET=$J/" server/.env && rm server/.env.bak
   ```
   PowerShell:
   ```powershell
   $j = node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
   (Get-Content server/.env) -replace "^JWT_SECRET=.*", "JWT_SECRET=$j" | Set-Content -Encoding ascii server/.env
   ```

4. **Add a Gemini key for the AI Credit Coach.** Get a free key at
   https://aistudio.google.com/apikey, open `debtsetgo_full/.env` in a text editor and paste
   it after `GEMINI_API_KEY=` (pasting it in the editor keeps it out of your
   shell history). With Docker, AI settings go in this file, not in `server/.env`.
   Without a key the coach still works and shows rule-based tips marked "Not AI".
   To use local models instead, see the Ollama part of `.env.example`.

   Note: if your computer already has a `GEMINI_API_KEY` environment variable
   (or any other setting with the same name), Docker Compose uses that one
   instead of the value in `.env`.

5. **Start the app** (still in `debtsetgo_full`, same command in Bash and PowerShell):
   ```bash
   docker compose up --build
   ```
   Then open http://localhost. Optional demo accounts with sample data:
   ```bash
   docker compose exec server node scripts/seed-demo.js
   ```

Never commit either `.env` file, and use your own Gemini key, not someone else's.

More details (ports, schema, API endpoints) are in [debtsetgo_full/README.md](debtsetgo_full/README.md).


Features include:

User Management – Handles login, signup, and profile personalization.

DebtSetGo Core Dashboard - Display all the features and functions.

Membership - Unlock premium features by different types of membership.

AI Goal Planner - Generates step-by-step financial roadmaps.

Budget Tracker - Tracks income, expenses, and bills.

AI Credit Coach - Provides credit-building tips and reminders.

State-Wise Tax Advisor - Offers state-specific tax rules and refund estimates.

Investment Recommender - Suggests safe, student-friendly investment options.

What-If Simulator - Compares scenarios like saving vs. investing.

AI Mistake-Learner - Learns user patterns and prevents repeat mistakes.

Educational Library - Provides simple guides on financial topics.

Peer Forum - Community space with moderation.
