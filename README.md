# Secure Connect and Communication Platform
**Web Dev III | Unit 4 | Lab 4 | 2.5 marks**

## Aim
Develop a secure Node.js server for signup, login, protected resources, role-based access, personal notes CRUD and real-time room chat using the specified libraries and EventEmitter.

## Run on your computer
Install Node.js 22.13 or newer (Node 22/24 LTS recommended). SQLite is built into Node; no separate database server is required. Open this extracted folder in VS Code, open its terminal, then execute:

```sh
npm install
npm run setup
npm start
```
Visit http://localhost:5000. Keep the terminal running. `run-windows.bat` is an optional Windows shortcut. Setup creates a random JWT secret in `.env`; do not share this file. Node 22 may print an experimental SQLite warning; this is normal. Stop with Ctrl+C. Data remains in `secureconnect.db` between restarts. Browser login tokens are kept in memory, so refreshing requires signing in again.

## Demonstration for practical
1. Open the app, create account Aditi (aditi@example.test) using a unique demo password, then sign in.
2. Add a note with title `My First Note` and content `This is my first note of web dev - III`. Edit it, then delete it.
3. Open a second browser window, create Rohan (rohan@example.test), and sign in. Confirm Rohan cannot see Aditi's notes. Both clients join `general`; send messages from both and observe the live updates and server terminal.
4. For RBAC, stop the server, edit `.env` to add `ADMIN_EMAIL=admin@example.test` and a unique `ADMIN_PASSWORD` of at least 12 characters, then restart. Sign in using the administrator account; the user directory will appear. Normal users cannot access it. Existing admin password is not reset on restart.
5. Run `npm test` in the project directory to execute automated integration checks using a temporary in-memory database and a separate server. The tests do not change your real database.

## API reference (Postman / Thunder Client)
Base URL: `http://localhost:5000`. Set `Content-Type: application/json` for JSON bodies. For protected requests set Authorization → Bearer Token to the token returned by login. The lab's sample uses 403 for a missing token; this project follows that example (401 for invalid/expired token).

| Method | Endpoint | Body | Expected status |
|---|---|---|---|
| POST | /api/auth/signup | {"username":"Aditi","email":"aditi@example.test","password":"Demo123456"} | 201 |
| POST | /api/auth/login | {"email":"aditi@example.test","password":"Demo123456"} | 200 |
| GET | /api/profile | none | 200 |
| GET | /api/notes | none | 200; no token: 403 |
| POST | /api/notes | {"title":"My First Note","content":"Web Dev III"} | 201 |
| GET | /api/notes/:id | none | 200 |
| PUT | /api/notes/:id | {"title":"Updated note","content":"Updated content"} | 200 |
| DELETE | /api/notes/:id | none | 200 |
| GET | /api/admin/users | none | 200 admin; 403 user |

Replace `:id` with `_id` from the created note. Missing or other users' notes return 404. Duplicate registration returns 409. Invalid input returns 400. Password hashes are never returned.

## Implementation and viva
- Authentication checks identity; authorization checks permission. bcrypt hashes a password with a salt and work factor 12, and compares at login. Hashes are not decrypted.
- JWT is a signed token, not encrypted storage. It contains the user identifier and expires after one hour; server verifies issuer, audience, algorithm and signature and checks the current user in the database.
- RBAC assigns `user` or `admin`. Signup cannot select admin. The role middleware restricts the user directory.
- SQLite stores users and notes. Foreign keys associate notes with their owner, and prepared statements protect against SQL injection. All note operations filter by authenticated owner.
- Socket.IO authenticates the handshake using JWT. `joinRoom` subscribes the client to a named room, `chatMessage` broadcasts to that room; usernames come from verified accounts. Tokens expiring disconnect their socket. Chat is live-only, not persistent or end-to-end encrypted.
- EventEmitter triggers local audit events for signup, login, note changes and chat. Socket.IO handles communication between clients; EventEmitter handles events inside the process.
- dotenv separates configuration from source code. HTML/CSS/vanilla JS provide the browser interface without extra frameworks.

## Screenshot checklist (capture after running)
Capture your actual signup and login responses, missing-token GET /api/notes (403), successful create (201) and list (200), edit/delete, admin access control, two browser windows chatting, and the server terminal showing Socket.IO and EventEmitter logs. These match the expected-output figures on pages 2–4 of the supplied lab. No fabricated screenshots are included.

## Limitations
This is a localhost classroom project, not a production deployment. Production requires HTTPS, stronger session/revocation policy, distributed rate limiting, secure deployment configuration and appropriate logging/privacy controls. The automated test is included, but npm installation was blocked by registry DNS in the generation environment, so full end-to-end execution is not verified here. JavaScript syntax was checked.
