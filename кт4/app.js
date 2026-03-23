const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const fs = require('fs');
const path = require('path');

const app = express();
const db = new sqlite3.Database(':memory:');
const logFile = path.join(__dirname, 'security.log');

db.serialize(() => {
  db.run("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, is_admin INTEGER)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('admin', 'secret123', 1)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('user1', 'qwerty', 0)");
});

app.get('/search-vuln', (req, res) => {
  const username = req.query.username || '';
  
  db.all(`SELECT * FROM users WHERE username = '${username}'`, (err, rows) => {
    if (err) return res.status(500).send('Database Error');
    res.json(rows);
  });
});

app.get('/search', (req, res) => {
  const username = req.query.username || '';
  
  if (!/^[a-zA-Z0-9]+$/.test(username)) {
    const logEntry = `[${new Date().toISOString()}] SQLi Attempt Blocked | IP: ${req.ip} | Input: ${username}\n`;
    fs.appendFileSync(logFile, logEntry);
    return res.status(400).send('Invalid characters in username');
  }
  
  db.all("SELECT * FROM users WHERE username = ?", [username], (err, rows) => {
    if (err) return res.status(500).send('Database Error');
    res.json(rows);
  });
});

app.listen(3000, () => console.log('Server running on http://localhost:3000'));