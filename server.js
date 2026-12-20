// Godown Pro - OTP e-mail server (Node.js + Express + Nodemailer)
// The OTP is created, e-mailed and CHECKED here on the server, so it cannot be read or skipped in the browser.
// It can also serve the website itself: put index.html and sw.js in the "public" folder next to this file.
require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const rateLimit = require('express-rate-limit');

const {
  PORT = 3000, ALLOWED_ORIGIN = '*', OTP_SECRET,
  SMTP_HOST = 'smtp.gmail.com', SMTP_PORT = '465', SMTP_USER, SMTP_PASS, MAIL_FROM
} = process.env;
if (!OTP_SECRET || !SMTP_USER || !SMTP_PASS) { console.error('Set OTP_SECRET, SMTP_USER and SMTP_PASS in .env'); process.exit(1); }

const OTP_TTL_MS = 10 * 60 * 1000, RESEND_MS = 60 * 1000, MAX_TRIES = 5, ALERT_GAP_MS = 60 * 60 * 1000;
const store = new Map();        // email -> { hash, expires, tries, sentAt }   (use Redis if you run several servers)
const alertSent = new Map();    // email -> time of last alert e-mail

const mailer = nodemailer.createTransport({
  host: SMTP_HOST, port: Number(SMTP_PORT), secure: Number(SMTP_PORT) === 465,
  auth: { user: SMTP_USER, pass: SMTP_PASS }        // Gmail: use an "App password", not your normal password
});

// On start-up, check that Gmail accepts the login, so a wrong App password is found immediately
mailer.verify()
  .then(() => console.log('Mail login OK: e-mails will be sent from ' + SMTP_USER))
  .catch((e) => console.error('MAIL LOGIN FAILED: ' + e.message + '\n -> Use a Gmail App password (16 letters, no spaces) and turn on 2-Step Verification.'));

const hmac = (s) => crypto.createHmac('sha256', OTP_SECRET).update(s).digest('hex');
const safeEqual = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const validEmail = (e) => typeof e === 'string' && e.length < 255 && /^\S+@\S+\.\S+$/.test(e);
const clean = (v) => String(v || '').trim().toLowerCase();

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '2kb' }));
app.use(cors({ origin: ALLOWED_ORIGIN }));
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, max: 200, standardHeaders: true, legacyHeaders: false }));          // per IP
app.use('/api/otp/send', rateLimit({ windowMs: 15 * 60 * 1000, max: 15, standardHeaders: true, legacyHeaders: false }));  // stricter: e-mails cost money

// The app calls this to find out whether the OTP server is there
app.get('/api/health', (req, res) => res.json({ ok: true, service: 'godown-otp' }));

// 1) Send OTP
app.post('/api/otp/send', async (req, res) => {
  const email = clean(req.body.email);
  if (!validEmail(email)) return res.status(400).json({ error: 'Valid email required' });
  const old = store.get(email);
  if (old && Date.now() - old.sentAt < RESEND_MS) return res.status(429).json({ error: 'Wait 60 seconds before asking for a new OTP' });

  const otp = String(crypto.randomInt(0, 1000000)).padStart(6, '0');      // cryptographically secure
  store.set(email, { hash: hmac(email + ':' + otp), expires: Date.now() + OTP_TTL_MS, tries: 0, sentAt: Date.now() });
  try {
    await mailer.sendMail({
      from: MAIL_FROM || SMTP_USER, to: email, subject: 'Your Godown Pro OTP',
      text: `Your OTP is ${otp}. It is valid for 10 minutes. If you did not ask for it, ignore this e-mail.`,
      html: `<p>Your Godown Pro OTP is</p><h2 style="letter-spacing:6px">${otp}</h2><p>Valid for 10 minutes. If you did not ask for it, ignore this e-mail.</p>`
    });
    res.json({ ok: true });
  } catch (err) {
    store.delete(email);
    console.error('Mail error:', err.message);
    res.status(502).json({ error: 'Could not send e-mail' });
  }
});

// 2) Verify OTP -> returns a short-lived signed token
app.post('/api/otp/verify', (req, res) => {
  const email = clean(req.body.email);
  const otp = String(req.body.otp || '').trim();
  const rec = store.get(email);
  if (!rec || Date.now() > rec.expires) return res.status(400).json({ error: 'OTP expired. Ask for a new one.' });
  if (rec.tries >= MAX_TRIES) { store.delete(email); return res.status(429).json({ error: 'Too many wrong tries. Ask for a new OTP.' }); }
  rec.tries++;
  if (!/^\d{6}$/.test(otp) || !safeEqual(rec.hash, hmac(email + ':' + otp))) return res.status(401).json({ error: `Wrong OTP. ${MAX_TRIES - rec.tries} tries left.` });

  store.delete(email);                                                     // one-time use
  const exp = Date.now() + 5 * 60 * 1000;
  const token = `${Buffer.from(JSON.stringify({ email, exp })).toString('base64url')}.${hmac(`${email}|${exp}`)}`;
  res.json({ ok: true, token });
});

// 3) Security alert: the app calls this after 20 wrong passwords (at most one alert e-mail per hour per address)
app.post('/api/alert', async (req, res) => {
  const email = clean(req.body.email);
  if (!validEmail(email)) return res.status(400).json({ error: 'Valid email required' });
  if (Date.now() - (alertSent.get(email) || 0) < ALERT_GAP_MS) return res.json({ ok: true, skipped: true });
  alertSent.set(email, Date.now());
  const count = Math.min(Number(req.body.count) || 20, 100000);
  const when = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
  try {
    await mailer.sendMail({
      from: MAIL_FROM || SMTP_USER, to: email, subject: 'Godown Pro security alert',
      text: `Security alert: ${count} wrong password attempts were made on your Godown Pro account (${email}). Latest: ${when} (IST). If this was not you, reset your password now with "Forgot password?". Logging in also needs an OTP e-mailed to you.`
    });
    res.json({ ok: true });
  } catch (err) {
    alertSent.delete(email);
    console.error('Alert mail error:', err.message);
    res.status(502).json({ error: 'Could not send e-mail' });
  }
});

// Serve the website (optional): copy index.html and sw.js into ./public
app.use(express.static(path.join(__dirname, 'public')));

setInterval(() => { const n = Date.now(); for (const [k, v] of store) if (n > v.expires) store.delete(k); }, 60 * 1000);
app.listen(PORT, () => console.log(`Godown server running on port ${PORT}`));
