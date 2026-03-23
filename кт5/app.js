const express = require('express');
const bcrypt = require('bcrypt');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());

const logFile = path.join(__dirname, 'security.log');

let users = [];

async function init() {
  const hashAdmin = await bcrypt.hash('secret123', 10);
  const hashUser = await bcrypt.hash('qwerty', 10);
  users = [
    { id: 1, username: 'admin', password: hashAdmin, email: 'admin@test.com', role: 'admin' },
    { id: 2, username: 'user1', password: hashUser, email: 'user1@test.com', role: 'user' }
  ];
}

init();

app.get('/vuln/users', (req, res) => {
  res.json(users);
});

app.put('/vuln/users/:id', (req, res) => {
  const userId = parseInt(req.params.id);
  const user = users.find(u => u.id === userId);
  
  if (!user) return res.status(404).send('User not found');
  
  Object.assign(user, req.body);
  res.json(user);
});

function checkAdmin(req, res, next) {
  if (req.query.token !== 'admin_token') {
    const logEntry = `[${new Date().toISOString()}] Unauthorized access | IP: ${req.ip} | Route: ${req.originalUrl}\n`;
    fs.appendFileSync(logFile, logEntry);
    return res.status(403).send('Forbidden');
  }
  next();
}

app.get('/users', (req, res) => {
  const safeUsers = users.map(user => ({
    username: user.username,
    email: user.email,
    role: user.role
  }));
  res.json(safeUsers);
});

app.put('/users/:id', checkAdmin, async (req, res) => {
  const userId = parseInt(req.params.id);
  const user = users.find(u => u.id === userId);
  
  if (!user) return res.status(404).send('User not found');
  
  const allowedUpdates = ['email', 'password'];
  const updates = Object.keys(req.body);
  
  const isValid = updates.every(field => allowedUpdates.includes(field));
  if (!isValid) return res.status(400).send('Invalid updates');
  
  if (req.body.password) {
    req.body.password = await bcrypt.hash(req.body.password, 10);
  }
  
  Object.assign(user, req.body);
  
  res.json({
    username: user.username,
    email: user.email,
    role: user.role
  });
});

app.listen(3000, () => console.log('Server running on http://localhost:3000'));