require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { rateLimit } = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());

const users = [];
const logFile = path.join(__dirname, 'auth.log');

const escapeOutput = (str) => {
  if (typeof str !== 'string') return str;
  return str.replace(/[&<>'"]/g, tag => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    "'": '&#39;',
    '"': '&quot;'
  }[tag]));
};

const logAttempt = (username, success, ip) => {
  const entry = `[${new Date().toISOString()}] User: ${username} | Success: ${success} | IP: ${ip}\n`;
  fs.appendFileSync(logFile, entry);
};

const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  message: { error: 'Too many login attempts' }
});

const authenticate = (req, res, next) => {
  const authHeader = req.header('Authorization');
  if (!authHeader) return res.status(401).json({ error: 'Unauthorized' });

  const token = authHeader.split(' ')[1];
  
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = users.find(u => u.id === decoded.userId);
    
    if (!user || user.activeToken !== token) {
      return res.status(401).json({ error: 'Unauthorized or session expired' });
    }
    
    req.user = user;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Invalid token' });
  }
};

const checkRole = (roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
};

app.post('/register', async (req, res) => {
  const { username, password, role = 'user' } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Missing fields' });
  }

  if (users.find(u => u.username === username)) {
    return res.status(400).json({ error: 'User exists' });
  }

  const passwordHash = await bcrypt.hash(password, 10);
  const newUser = {
    id: users.length + 1,
    username: username,
    passwordHash,
    role,
    lastLogin: null,
    activeToken: null,
    resetToken: null,
    resetTokenExpires: null
  };
  
  users.push(newUser);
  res.status(201).json({ message: 'User registered' });
});

app.post('/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);

  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    logAttempt(username, false, req.ip);
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  logAttempt(username, true, req.ip);
  user.lastLogin = new Date();

  const token = jwt.sign(
    { userId: user.id, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: '15m' }
  );

  user.activeToken = token;
  res.json({ token });
});

app.post('/logout', authenticate, (req, res) => {
  req.user.activeToken = null;
  res.json({ message: 'Logged out' });
});

app.post('/forgot-password', (req, res) => {
  const { username } = req.body;
  const user = users.find(u => u.username === username);
  
  if (!user) return res.status(404).json({ error: 'User not found' });

  const resetToken = crypto.randomBytes(32).toString('hex');
  user.resetToken = resetToken;
  user.resetTokenExpires = Date.now() + 15 * 60 * 1000;

  res.json({ resetToken });
});

app.post('/reset-password', async (req, res) => {
  const { token, newPassword } = req.body;
  
  const user = users.find(u => 
    u.resetToken === token && 
    u.resetTokenExpires > Date.now()
  );

  if (!user) {
    return res.status(400).json({ error: 'Invalid or expired token' });
  }

  user.passwordHash = await bcrypt.hash(newPassword, 10);
  user.resetToken = null;
  user.resetTokenExpires = null;
  user.activeToken = null;

  res.json({ message: 'Password reset successful' });
});

app.get('/profile', authenticate, (req, res) => {
  res.json({ 
    id: req.user.id, 
    username: escapeOutput(req.user.username), 
    role: escapeOutput(req.user.role), 
    lastLogin: req.user.lastLogin 
  });
});

app.get('/moderator', authenticate, checkRole(['admin', 'moderator']), (req, res) => {
  res.json({ message: 'Moderator panel', user: escapeOutput(req.user.username) });
});

app.get('/admin', authenticate, checkRole(['admin']), (req, res) => {
  res.json({ message: 'Admin panel', user: escapeOutput(req.user.username) });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));