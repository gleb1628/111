const express = require('express');
const helmet = require('helmet');
const createDOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');

const app = express();
const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

app.use(express.urlencoded({ extended: true }));
app.set('view engine', 'ejs');

const vulnComments = [];
const safeComments = [];

const cspProtection = helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"]
  }
});

app.get('/vuln', (req, res) => {
  res.render('index', { comments: vulnComments, isVuln: true });
});

app.post('/vuln/comment', (req, res) => {
  vulnComments.push(req.body.text);
  res.redirect('/vuln');
});

app.get('/', cspProtection, (req, res) => {
  res.render('index', { comments: safeComments, isVuln: false });
});

app.post('/comment', cspProtection, (req, res) => {
  let text = req.body.text || '';
  if (text.length > 200) {
    return res.status(400).send('Comment length exceeds 200 characters');
  }
  
  const cleanText = DOMPurify.sanitize(text);
  safeComments.push(cleanText);
  res.redirect('/');
});

app.listen(3000);