# LeadLurex

LeadLurex is a black-and-white, Times New Roman B2B prospect-discovery application. The workspace includes a responsive marketing site, account registration and sign-in, a server-protected workspace, live Google Places business search, private saved prospects, CSV export, and an integration scaffold for Gemini and Shopify.

## Run locally

1. Install Node.js 22.13 or later (the API uses the built-in `node:sqlite` module).
2. Copy `.env.example` to `.env`, set `SESSION_SECRET` to a unique random string at least 32 characters long, and add a restricted Google Places API key.
3. Run `npm install`, then `npm run dev`.
4. Open http://localhost:5173. The Vite development server forwards `/api` requests to the Express server on port 3100. SQLite data is created under `data/`.
5. Run `npm run build` to build the production site and check TypeScript. Run `npm start` after a production build to serve the site and API together.

### Live business searches

In Google Cloud, enable **Places API (New)** and create an API key restricted to that API. Set `GOOGLE_PLACES_API_KEY` on the server. A missing key causes the search route to return a setup error. The application does not insert test businesses or fabricate contact details. Google Places typically returns directory listings and may not include email, owner, employee count, or revenue; these fields remain unavailable unless a compatible, terms-compliant provider is configured. The app attributes business discovery to Google Places and describes its provider status without asserting independent verification.

Set `GEMINI_API_KEY` and, optionally, `GEMINI_MODEL` on the server to enable natural-language query parsing and the backend outreach drafting endpoint. Gemini's query parser only prepares a Places query. It is not the source of business facts. Gemini outreach drafts are grounded in the prospect data passed to the endpoint. The current UI deliberately does not offer fabricated scores, owner details, email, or revenue.

## Before deployment or accepting payments

This is a working foundation, not a fully audited or production-certified commercial SaaS. Configure an HTTPS deployment, a high-entropy `SESSION_SECRET`, an encrypted persistent volume or managed SQL database, backups, monitoring, provider quotas, and privacy/retention policies. The current SQLite schema isolates users' accounts, sessions, saved leads, and search history. At higher availability or scale, migrate it to a managed PostgreSQL database and add a managed authentication or email verification and password recovery service.

The current session implementation uses HttpOnly, SameSite cookies and scrypt password hashes. Add email verification, password reset, account recovery, CSRF protection appropriate to your deployment, a distributed rate limiter, security review, and production error monitoring before onboarding paying users.

The Plus plan is not activated by the user interface or trusted webhook today. The checkout endpoint reports an actionable configuration error if no hosted Shopify URL is supplied. Before accepting money, choose and configure a Shopify-supported subscription billing app/contract, create the hosted subscription checkout, configure a Shopify webhook secret and event subscriptions, verify webhook HMACs, and implement a customer-to-user subscription mapping for verified purchase, renewal, cancellation, and expiry events. Shopify does not provide one universal hosted subscription-checkout URL, so this integration depends on the chosen subscription contract/app. Do not grant Plus based on a browser redirect.

Other explicit follow-ups: password reset and account editing, saved-list CRUD and lead-list organization, auditable search-history UI, provider-specific enrichment and verification, trustworthy relevance scoring, deployment/domain DNS and TLS, and end-to-end security/accessibility review. There is no Stripe integration. No emails are sent automatically.

## Routes

The client routes are hash-based: `#/home`, `#/leads`, `#/pricing`, `#/about`, `#/dashboard`, and `#/settings`. The backend protects lead search, saved-lead management, search history, and outreach endpoints with server-validated sessions. The Leads page requires an account; client-side navigation is not the authorization boundary.

## API

- `GET /api/health` — readiness flags for optional providers.
- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` — account/session routes.
- `POST /api/leads/search`, `GET /api/leads/saved`, `POST /api/leads/save`, `DELETE /api/leads/saved/:id`, `GET /api/searches` — protected discovery and pipeline routes.
- `POST /api/ai/outreach` — protected, server-side Gemini draft endpoint.
- `POST /api/billing/checkout`, `POST /api/webhooks/shopify` — Shopify integration boundary; lifecycle mapping is not enabled.
