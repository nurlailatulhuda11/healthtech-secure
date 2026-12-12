const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const app = express();


app.use(express.json());


const JWT_SECRET = 'healthtech-secret-key';


// Middleware untuk semakan JWT
function verifyJWT(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];


  if (!token) {
    return res.status(401).json({ error: 'Unauthorized: Missing JWT Token' });
  }


  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(403).json({ error: 'Forbidden: Invalid or Expired Token' });
    }
    req.user = decoded;
    next();
  });
}


// Endpoint tambahan (jika perlu jana token sah untuk demo)
app.post('/login', (req, res) => {
  const token = jwt.sign({ id: 'pharmacist_01', role: 'pharmacist' }, JWT_SECRET, { expiresIn: '1h' });
  res.json({ token });
});


// ====================================================
// FLAW 6: UNAUTHENTICATED API & BROKEN CORS
// ====================================================


// 5. KOD VULNERABLE (Before) - Tiada auth + CORS *
app.post('/vulnerable/external/pharmacy', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');


  const { patient_id, medication, quantity } = req.body;
  res.status(200).json({
    message: 'Order placed successfully (VULNERABLE - No Auth!)',
    order: {
      patient_id,
      medication,
      quantity,
      status: 'CONFIRMED',
      warning: 'Anyone can place this order without login!'
    }
  });
});


// Handle preflight OPTIONS untuk vulnerable endpoint
app.options('/vulnerable/external/pharmacy', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.sendStatus(200);
});


// 6. KOD SECURE (After) - CORS restricted + JWT required
const corsOptions = {
  origin: 'https://portal.healthtechglobal.com',
  methods: ['POST'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
};


app.post('/api/v1/external/pharmacy',
  cors(corsOptions),
  verifyJWT,
  (req, res) => {
    const { patient_id, medication, quantity } = req.body;
    if (!patient_id || !medication || !quantity) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    res.status(200).json({
      message: 'Authorized order placed successfully',
      order: {
        patient_id,
        medication,
        quantity,
        status: 'CONFIRMED',
        placed_by: req.user.id,
        auth: 'JWT verified ✅'
      }
    });
  }
);


app.listen(3000, () => {
  console.log('Server running on http://localhost:3000');
});
