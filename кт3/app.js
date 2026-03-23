const express = require('express');
const cookieParser = require('cookie-parser');
const csrf = require('csurf');

const app = express();
const csrfProtection = csrf({ cookie: true });

app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.set('view engine', 'ejs');

let user = {
  id: 1,
  email: 'user@example.com'
};

app.get('/', csrfProtection, (req, res) => {
  res.render('profile', { 
    email: user.email,
    csrfToken: req.csrfToken() 
  });
});

app.post('/vuln/update-email', (req, res) => {
  user.email = req.body.email;
  res.redirect('/');
});

app.post('/update-email', csrfProtection, (req, res) => {
  const referer = req.get('Referer');
  const origin = req.get('Origin');
  
  const isValidSource = (origin && origin.startsWith('http://localhost:3000')) || 
                        (referer && referer.startsWith('http://localhost:3000'));
                        
  if (!isValidSource) {
    return res.status(403).send('Origin/Referer validation failed');
  }

  user.email = req.body.email;
  res.redirect('/');
});

app.listen(3000, () => console.log('http://localhost:3000'));