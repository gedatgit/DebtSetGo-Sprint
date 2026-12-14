# DebtSetGo – Full-Stack Personal Finance Platform  
React + Node.js (Express) + MySQL + Docker

Deployed on AWS:
http://ec2-18-217-102-123.us-east-2.compute.amazonaws.com/

# 🚀 Quick Start with Docker
Run the full stack (frontend + backend + MySQL) with one command:

## First-time setup
The real settings files (`.env`) hold passwords and keys, so they are not in git.
Each one has a template next to it (`.env.example`) to copy and fill in.
You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) and
[Node.js](https://nodejs.org/) (only to generate random passwords below).
Each step shows the command for **Bash** (macOS, Linux, Git Bash) and for **PowerShell** (Windows).

Run everything in the `debtsetgo_full` folder.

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
   https://aistudio.google.com/apikey, open `.env` in a text editor and paste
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

## Where things are

```text
debtsetgo_full/
├── docker-compose.yml        runs MySQL, the server and the web app together
├── mysql_init.sql            database tables (run once when MySQL starts empty)
├── migrations/               database changes added later
├── server/                   Express API (Node), everything under /api
│   ├── index.js              starts the server
│   ├── app.js                connects every route to its /api path
│   ├── db.js                 MySQL connection
│   ├── routes/               one file per /api area (budget.js = /api/budget, ...)
│   ├── ai/                   everything AI
│   │   ├── llm.js            talks to the AI models (Gemini, Ollama), fallback, retries
│   │   ├── context.js        loads the user's income, spending, budgets and goals for the AI
│   │   ├── prompts/          the instructions each AI tool gets (.md, plain text)
│   │   └── tools/            the AI tools: creditCoach.js, coachRounds.js, appTools.js
│   ├── lib/                  small helpers: input checks, errors, login tokens, card payoff math
│   ├── middleware/           requireAuth (login check)
│   ├── scripts/              run by hand: seed-demo.js, dbtest.js, ai-try.js, ai-show-input.js
│   └── test/                 tests (npm test)
└── web/                      React app (Vite + Tailwind)
    └── src/
        ├── App.jsx           every page's address (route)
        ├── api.js            every call to the server
        ├── styles.css        global styles
        ├── components/       pieces shared by many pages: Button, Card, Field (Label, Input,
        │                     Select), Navbar, Logo, DemoBadge
        ├── shared/           shared helpers: budget categories, income, chart month axes
        ├── features/         one folder per part of the app:
        │   ├── dashboard/    /app        DashboardOverview, QuickAdd
        │   ├── budget/       /budget     BudgetPage and the budget charts
        │   ├── transactions/ /transactions
        │   ├── goals/        /goals
        │   ├── credit-coach/ /credit-coach  AICreditCoach, CoachRounds
        │   ├── what-if/      /what-if    WhatIfSimulator, CardPayoff
        │   ├── ai-tools/     /ai-tools, /library, /forum, /tax-advisor, /investments, /ai-mistakes
        │   ├── profile/      /profile, /profile/edit
        │   ├── auth/         landing, /login, /register
        │   └── membership/   /membership, /membership/checkout
        └── unused/           old components no page uses (kept for reference)
```

Common edits:

| To change...                         | Look in                                             |
| ------------------------------------ | --------------------------------------------------- |
| a page                               | `web/src/features/<page>/`                          |
| what the Credit Coach AI is told     | `server/ai/prompts/`                                |
| how the AI's answer is checked       | `server/ai/tools/creditCoach.js`, `coachRounds.js`  |
| the tool buttons in "top priorities" | `server/ai/tools/appTools.js`                       |
| the look of buttons, cards or fields | `web/src/components/Button.jsx`, `Card.jsx`, `Field.jsx` |
| spending categories                  | `web/src/shared/budget.js`                          |
| an /api endpoint                     | `server/routes/<area>.js` (paths in `server/app.js`) |
| database tables                      | `mysql_init.sql` and `migrations/`                  |
| AI provider, model or keys           | `debtsetgo_full/.env` (see `.env.example`)          |

## Run (Docker – no IDE required)
```bash
docker compose up --build
```
- Frontend: http://localhost:80
- API: http://localhost:8080
- MySQL: localhost:3307 (user and password from `debtsetgo_full/.env`)

Optional demo accounts with sample data (an overspender and a saver):
```bash
docker compose exec server node scripts/seed-demo.js
```

## Schema
See `mysql_init.sql` (users, profiles, achievements, goals, goal_steps, budgets, transactions, smart_suggestions, forum_messages).

## Endpoints
- `POST /api/auth/register` - Register a user
- `POST /api/auth/login` - Authenticate and return user info
- `GET /api/profile/:userId` – Fetch profile for a user
- `POST /api/profile/update` – Update profile (age, address, income, etc.)
- `GET /api/achievements/:userId` - Get all achievements for a user
- `POST /api/achievements/add` - Add a new achievement
- `POST /api/membership/upgrade` - Upgrade to premium membership
- `POST /api/membership/downgrade` - Downgrade from membership
- `POST /api/tax/calc` - Calculate tax estimate using state + income
- `POST /api/investments/plan` - Generate investment suggestions
- `POST /api/whatif/analyze` - Run scenario simulations (income changes, expenses, risk)
- `POST /api/goals` – create a goal
- `GET  /api/goals/:goalid` – Fetch goal details & step
- `POST /api/goal-steps` - Add a new step to a goal
- `POST /api/goal-steps/complete/:stepId` - Mark a step as complete
- `POST /api/budget/create` - Create/get a monthly budget
- `GET /api/budget/:userId/:month/:year` - Fetch a specific budget with summary
- `POST /api/budget/expense` – add expense
- `GET  /api/budget/:budgetId/suggestions` – list smart suggestions
- `POST /api/forum/post` - Post a message
- `GET /api/forum/all` - Get all messages
