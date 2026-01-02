const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
require('dotenv').config();

const { initDatabase, userDb, sessionDb, haDb } = require('./database');

const app = express();
const PORT = process.env.PORT || 3000;

// Ensure data directory exists
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir);
}

// Initialize database
initDatabase().then(() => {
  console.log('✓ Database ready');
}).catch(err => {
  console.error('Database init error:', err);
  process.exit(1);
});

// Middleware
app.use(cors({
  origin: `http://localhost:${PORT}`,
  credentials: true
}));
app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));

// Session helper
async function createSession(userId) {
  const sessionId = crypto.randomBytes(32).toString('hex');
  await sessionDb.create(sessionId, userId);
  return sessionId;
}

async function getSession(sessionId) {
  const session = await sessionDb.get(sessionId);
  if (!session) return null;
  
  await sessionDb.updateLastActive(sessionId);
  return session;
}

// Auth middleware
async function requireAuth(req, res, next) {
  try {
    const sessionId = req.cookies.sessionId;
    const session = await getSession(sessionId);
    
    if (!session) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    
    req.userId = session.user_id;
    req.user = await userDb.findById(session.user_id);
    next();
  } catch (error) {
    console.error('Auth middleware error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

// ============= AUTH ENDPOINTS =============

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }
    
    const user = await userDb.findByEmail(email);
    
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    const validPassword = await bcrypt.compare(password, user.password_hash);
    
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    const sessionId = await createSession(user.id);
    
    res.cookie('sessionId', sessionId, {
      httpOnly: true,
      maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
      sameSite: 'lax'
    });
    
    res.json({
      success: true,
      user: {
        id: user.id,
        email: user.email,
        name: user.name
      }
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, name } = req.body;
    
    if (!email || !password || !name) {
      return res.status(400).json({ error: 'All fields required' });
    }
    
    const existingUser = await userDb.findByEmail(email);
    if (existingUser) {
      return res.status(400).json({ error: 'User already exists' });
    }
    
    const userId = crypto.randomUUID();
    const passwordHash = await bcrypt.hash(password, 10);
    
    const user = await userDb.create({
      id: userId,
      email,
      name,
      passwordHash
    });
    
    const sessionId = await createSession(userId);
    
    res.cookie('sessionId', sessionId, {
      httpOnly: true,
      maxAge: 7 * 24 * 60 * 60 * 1000,
      sameSite: 'lax'
    });
    
    res.json({
      success: true,
      user: {
        id: user.id,
        email: user.email,
        name: user.name
      }
    });
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /api/auth/logout
app.post('/api/auth/logout', async (req, res) => {
  try {
    const sessionId = req.cookies.sessionId;
    if (sessionId) {
      await sessionDb.delete(sessionId);
    }
    res.clearCookie('sessionId');
    res.json({ success: true });
  } catch (error) {
    console.error('Logout error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /api/me - returns user info if logged in, otherwise 401
app.get('/api/me', requireAuth, (req, res) => {
  res.json({
    id: req.user.id,
    email: req.user.email,
    name: req.user.name
  });
});

// ============= HOME ASSISTANT CONNECTION =============

// POST /api/ha/connect - save HA URL + token for user
app.post('/api/ha/connect', requireAuth, async (req, res) => {
  try {
    const { haUrl, haToken } = req.body;
    
    if (!haUrl || !haToken) {
      return res.status(400).json({ error: 'HA URL and token required' });
    }
    
    // Validate connection by calling HA
    try {
      const response = await fetch(`${haUrl}/api/`, {
        headers: { 'Authorization': `Bearer ${haToken}` }
      });
      
      if (!response.ok) {
        return res.status(400).json({ error: 'Invalid HA credentials' });
      }
    } catch (error) {
      return res.status(400).json({ error: 'Cannot connect to Home Assistant' });
    }
    
    await haDb.save(req.userId, haUrl, haToken);
    
    res.json({ success: true, connected: true });
  } catch (error) {
    console.error('HA connect error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /api/ha/status - check connection status
app.get('/api/ha/status', requireAuth, async (req, res) => {
  try {
    const connection = await haDb.get(req.userId);
    
    if (!connection) {
      return res.json({ connected: false });
    }
    
    res.json({
      connected: connection.connected === 1,
      lastSeen: connection.last_seen
    });
  } catch (error) {
    console.error('HA status error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Helper to call user's HA instance
async function callUserHA(userId, endpoint, method = 'GET', body = null) {
  const connection = await haDb.get(userId);
  
  if (!connection) {
    throw new Error('Home Assistant not connected');
  }
  
  const options = {
    method,
    headers: {
      'Authorization': `Bearer ${connection.ha_token}`,
      'Content-Type': 'application/json'
    }
  };
  
  if (body) {
    options.body = JSON.stringify(body);
  }
  
  const response = await fetch(`${connection.ha_url}/api${endpoint}`, options);
  
  if (!response.ok) {
    throw new Error(`HA API error: ${response.statusText}`);
  }
  
  await haDb.updateLastSeen(userId);
  
  return response.json();
}

// ============= DASHBOARD ENDPOINTS =============

// GET /api/dashboard/summary - "Golden Path" endpoint
app.get('/api/dashboard/summary', requireAuth, async (req, res) => {
  try {
    const connection = await haDb.get(req.userId);
    
    // Return mock data if HA not connected yet
    if (!connection) {
      return res.json({
        connectionStatus: 'disconnected',
        currency: 'SEK',
        priceNow: 2.13,
        priceUnit: 'SEK/kWh',
        usageTodayKwh: 8.4,
        estimatedCostToday: 17.9,
        updatedAt: new Date().toISOString()
      });
    }
    
    // Try to get real data from HA
    try {
      const states = await callUserHA(req.userId, '/states');
      
      // Find energy sensors
      const energySensors = states.filter(s => 
        s.entity_id.includes('energy') || s.entity_id.includes('power')
      );
      
      res.json({
        connectionStatus: 'connected',
        currency: 'SEK',
        priceNow: 2.13, // TODO: integrate real price API
        priceUnit: 'SEK/kWh',
        usageTodayKwh: energySensors[0]?.state || 8.4,
        estimatedCostToday: 17.9,
        updatedAt: new Date().toISOString()
      });
    } catch (error) {
      // HA call failed, return partial data
      res.json({
        connectionStatus: 'error',
        currency: 'SEK',
        priceNow: 2.13,
        priceUnit: 'SEK/kWh',
        usageTodayKwh: null,
        estimatedCostToday: null,
        updatedAt: new Date().toISOString(),
        error: error.message
      });
    }
  } catch (error) {
    console.error('Dashboard summary error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /api/devices - normalized device list
app.get('/api/devices', requireAuth, async (req, res) => {
  try {
    const connection = await haDb.get(req.userId);
    
    if (!connection) {
      return res.json([]);
    }
    
    const states = await callUserHA(req.userId, '/states');
    
    // Normalize devices
    const devices = states
      .filter(s => s.entity_id.startsWith('light.') || 
                   s.entity_id.startsWith('switch.') ||
                   s.entity_id.startsWith('climate.'))
      .map(device => ({
        id: device.entity_id,
        name: device.attributes.friendly_name || device.entity_id,
        area: device.attributes.area || 'Unknown',
        status: device.state,
        type: device.entity_id.split('.')[0]
      }));
    
    res.json(devices);
  } catch (error) {
    console.error('Devices error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ============= PAGE ROUTES =============

app.get('/', (req, res) => {
  res.sendFile(__dirname + '/public/home.html');
});

app.get('/download', (req, res) => {
  res.sendFile(__dirname + '/public/download.html');
});

app.get('/info', (req, res) => {
  res.sendFile(__dirname + '/public/info.html');
});

app.get('/dashboard', (req, res) => {
  res.sendFile(__dirname + '/public/dashboard.html');
});

app.get('/login', (req, res) => {
  res.sendFile(__dirname + '/public/login.html');
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'ok',
    database: 'connected'
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`✓ Backend running on http://localhost:${PORT}`);
  console.log(`✓ Database: SQLite (data/smart-energy.db)`);
  console.log(`✓ Endpoints ready:`);
  console.log(`  - POST /api/auth/login`);
  console.log(`  - POST /api/auth/register`);
  console.log(`  - POST /api/auth/logout`);
  console.log(`  - GET  /api/me`);
  console.log(`  - POST /api/ha/connect`);
  console.log(`  - GET  /api/ha/status`);
  console.log(`  - GET  /api/dashboard/summary`);
  console.log(`  - GET  /api/devices`);
});