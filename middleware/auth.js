// middleware/auth.js
const jwt = require('jsonwebtoken');
require('dotenv').config();

function verifyAccessToken(req, res, next) {
  const authHeader = req.header('Authorization') || req.header('authorization');
  const token = authHeader?.startsWith('Bearer ') ? authHeader.split(' ')[1] : null;

  if (!token) return res.status(401).json({ message: 'Access denied. No token provided.' });

  try {
    const payload = jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
    // attach user info to request
    req.user = { id: payload.sub, email: payload.email };
    next();
  } catch (err) {
    // token expired or invalid
    return res.status(401).json({ message: 'Invalid or expired access token.' });
  }
}

module.exports = verifyAccessToken;
