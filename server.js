// server.js
require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');

const authRoutes = require('./routes/auth');
const verifyAccessToken = require('./middleware/auth');

const app = express();
app.use(cors());
app.use(express.json());

// Connect to MongoDB Atlas
mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true
})
.then(() => console.log('Connected to MongoDB Atlas'))
.catch(err => {
  console.error('Mongo connection error:', err);
  process.exit(1);
});

// Routes
app.use('/api/auth', authRoutes);

// Example protected route
app.get('/api/me', verifyAccessToken, async (req, res) => {
  // req.user populated by middleware
  res.json({ message: 'Protected data', user: req.user });
});

const PORT = process.env.PORT || 4012;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
