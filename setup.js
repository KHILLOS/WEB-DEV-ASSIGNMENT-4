const fs = require('node:fs');
const crypto = require('node:crypto');
if (!fs.existsSync('.env')) {
  fs.writeFileSync('.env', `PORT=5000\nJWT_SECRET=${crypto.randomBytes(48).toString('hex')}\nDB_PATH=./secureconnect.db\nADMIN_EMAIL=\nADMIN_PASSWORD=\n`, {mode: 0o600});
  console.log('Created .env with a random JWT secret.');
} else console.log('Existing .env preserved.');
