// utils/tokenStore.js
// Helper functions to manage refresh tokens in the user's document.

const User = require('../models/User');

async function addRefreshTokenToUser(userId, token) {
  return User.findByIdAndUpdate(userId, { $push: { refreshTokens: { token } } }, { new: true });
}

async function removeRefreshToken(token) {
  return User.findOneAndUpdate(
    { 'refreshTokens.token': token },
    { $pull: { refreshTokens: { token } } },
    { new: true }
  );
}

async function isValidRefreshToken(userId, token) {
  const user = await User.findById(userId);
  if (!user) return false;
  return user.refreshTokens.some(rt => rt.token === token);
}

module.exports = { addRefreshTokenToUser, removeRefreshToken, isValidRefreshToken };
