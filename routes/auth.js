// routes/auth.js
const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { addRefreshTokenToUser, removeRefreshToken, isValidRefreshToken } = require('../utils/tokenStore');
require('dotenv').config();

const ACCESS_EXPIRES = process.env.ACCESS_TOKEN_EXPIRES || '15m';
const REFRESH_EXPIRES = process.env.REFRESH_TOKEN_EXPIRES || '7d';

// helper to sign tokens
function signAccessToken(user) {
  const payload = { email: user.email };
  return jwt.sign(payload, process.env.ACCESS_TOKEN_SECRET, { subject: user._id.toString(), expiresIn: ACCESS_EXPIRES });
}

function signRefreshToken(user) {
  const payload = { email: user.email };
  return jwt.sign(payload, process.env.REFRESH_TOKEN_SECRET, { subject: user._id.toString(), expiresIn: REFRESH_EXPIRES });
}

// Register
router.post('/register', async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email and password required.' });

    const existing = await User.findOne({ email });
    if (existing) return res.status(409).json({ message: 'User already exists.' });

    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash(password, salt);

    const user = new User({ email, password: hash, name });
    await user.save();

    return res.status(201).json({ message: 'User created.' });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: 'Server error.' });
  }
});

// Login (issue access + refresh tokens)
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email and password required.' });

    const user = await User.findOne({ email });
    if (!user) return res.status(401).json({ message: 'Invalid credentials.' });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ message: 'Invalid credentials.' });

    const accessToken = signAccessToken(user);
    const refreshToken = signRefreshToken(user);

    // Persist refresh token (DB)
    await addRefreshTokenToUser(user._id, refreshToken);

    // Send tokens (secure cookie recommended for refresh token; here we return in body)
    return res.json({ accessToken, refreshToken, expiresIn: ACCESS_EXPIRES });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: 'Server error.' });
  }
});

// Refresh token endpoint
router.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) return res.status(400).json({ message: 'Refresh token required.' });

    // verify token signature first
    let payload;
    try {
      payload = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);
    } catch (err) {
      return res.status(401).json({ message: 'Invalid refresh token.' });
    }

    const userId = payload.sub;
    const valid = await isValidRefreshToken(userId, refreshToken);
    if (!valid) return res.status(401).json({ message: 'Refresh token not recognized.' });

    // issue new access token (and optionally new refresh token rotation)
    const user = await User.findById(userId);
    if (!user) return res.status(401).json({ message: 'User not found.' });

    const newAccessToken = signAccessToken(user);
    // Optionally rotate refresh tokens: issue new and remove old
    const newRefreshToken = signRefreshToken(user);
    await removeRefreshToken(refreshToken);
    await addRefreshTokenToUser(user._id, newRefreshToken);

    return res.json({ accessToken: newAccessToken, refreshToken: newRefreshToken, expiresIn: ACCESS_EXPIRES });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: 'Server error.' });
  }
});

// Logout - invalidate refresh token
router.post('/logout', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) return res.status(400).json({ message: 'Refresh token required.' });

    await removeRefreshToken(refreshToken);
    // if refresh token stored in cookie, clear cookie here
    return res.json({ message: 'Logged out.' });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: 'Server error.' });
  }
});

module.exports = router;
