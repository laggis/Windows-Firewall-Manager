# Windows Firewall Manager

A local-only web dashboard to search, view, create, enable, disable, and delete Windows Firewall rules via PowerShell (`Get-NetFirewallRule`, `New-NetFirewallRule`, etc.). Access is protected by a login screen and server-side sessions.

## Requirements

- Windows 10/11 with Windows Firewall
- [Node.js](https://nodejs.org/) 18 or newer
- **Administrator privileges** (required for all firewall operations)

## Quick start

1. Open **PowerShell or Command Prompt as Administrator**.
2. Navigate to this folder:

   ```powershell
   cd "C:\Users\LaGgIs\Desktop\Windows Firewall"
   ```

3. Install dependencies:

   ```powershell
   npm install
   ```

4. (Recommended) Configure your login credentials and session secret — see [Configuration](#configuration) below.

5. Start the server:

   ```powershell
   npm start
   ```

6. Open **http://127.0.0.1:20005** in your browser and log in.

The server binds to `127.0.0.1` only and is not exposed to the network.

## Configuration

Settings are read from environment variables (a `.env` file in the project root is supported via `dotenv`):

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `20005` | Port the server listens on |
| `FW_USERNAME` | `admin` | Login username |
| `FW_PASSWORD` | `changeme` | Login password |
| `SESSION_SECRET` | random per run | Secret used to sign session cookies. Set this to a fixed value so sessions survive server restarts |

**⚠ Important:** The default credentials (`admin` / `changeme`) are insecure. Set `FW_USERNAME` and `FW_PASSWORD` before exposing this tool to anything other than your own local session. Example `.env` file:

```
FW_USERNAME=myuser
FW_PASSWORD=my-strong-password
SESSION_SECRET=a-long-random-string
```

If `FW_PASSWORD` is left as `changeme`, the server prints a warning on startup.

## Authentication

- All pages and API routes (except `/login`, `/auth/login`, and `/styles.css`) require an authenticated session.
- Log in at `/login` with the configured username and password.
- Sessions are stored in an `httpOnly`, `sameSite=strict` cookie and expire after 8 hours.
- Failed login attempts are rate-limited per IP address (10 attempts per 15-minute window).
- Use the logout control in the UI (or `POST /auth/logout`) to end your session.

## API

All `/api/*` routes require an authenticated session.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/rules` | List all firewall rules |
| GET | `/api/rules/search?q=` | Filter rules by name, port, protocol, or direction |
| POST | `/api/rules` | Create a new rule (JSON body) |
| DELETE | `/api/rules/:name` | Remove a rule by display name |
| PATCH | `/api/rules/:name/toggle` | Enable or disable a rule |
| GET | `/api/health` | Server status and admin check |

## Auth endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/login` | Login page (no auth required) |
| POST | `/auth/login` | Submit username/password, creates a session |
| POST | `/auth/logout` | Destroys the current session |

## Security

- Login is protected by rate limiting and constant-time credential comparison to mitigate brute-force and timing attacks.
- Session cookies are `httpOnly`, `sameSite=strict`, and expire after 8 hours.
- User input is validated in Node.js before being written to a temporary JSON file consumed by PowerShell scripts (no string concatenation into shell commands).
- PowerShell scripts re-validate enums and parameters.
- The UI shows an administrator warning banner and asks for confirmation before deleting rules.

## Project layout

```
server.js           Express API, authentication, and session handling
lib/                Sanitization and PowerShell runner
scripts/            PowerShell scripts (payload via temp JSON file)
public/             HTML, CSS, and frontend JavaScript (includes login page)
```
