const express = require('express');
const helmet = require('helmet');
const multer = require('multer');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const cors = require('cors');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = 3000;

app.disable('x-powered-by');
app.use(helmet());
app.use(express.json({ limit: '10kb' }));

// =========================================================================
// FLAW 1: SECURE BOLA / IDOR
// =========================================================================
const patients = {
  1002: {
    id: 1002,
    name: 'Ali Ahmad',
    diagnosis: 'Flu',
    medicalRecord: 'Patient 1002 medical record'
  },
  1003: {
    id: 1003,
    name: 'Siti Aminah',
    diagnosis: 'Diabetes',
    medicalRecord: 'Patient 1003 medical record'
  }
};

app.get('/api/v1/patients/:id/profile', (req, res) => {
  const patientId = req.params.id;
  const userId = req.header('x-user-id');

  if (!userId) {
    return res.status(401).json({ message: 'Unauthorized. Please login first.' });
  }

  const patient = patients[patientId];
  if (!patient) {
    return res.status(404).json({ message: 'Patient not found' });
  }

  if (String(patient.id) !== String(userId)) {
    return res.status(403).json({
      message: "Forbidden. You cannot access another patient's profile."
    });
  }

  res.status(200).json({
    message: 'Patient profile retrieved successfully',
    data: patient
  });
});

// =========================================================================
// FLAW 2: SECURE SQL INJECTION
// =========================================================================
app.get('/api/v1/clinical/search', (req, res) => {
  const q = req.query.q;
  const SEARCH_WHITELIST = /^[a-zA-Z0-9\s\-_.]{1,100}$/;

  if (typeof q !== 'string' || !SEARCH_WHITELIST.test(q)) {
    return res.status(400).json({
      error: 'Invalid search term. SQL characters are blocked.'
    });
  }

  res.json({ message: 'Search successful', query: q });
});

// =========================================================================
// FLAW 3: SECURE XSS (Cross-Site Scripting)
// =========================================================================
app.post('/api/v1/prescriptions/notes', (req, res) => {
  const note = req.body.note;

  if (typeof note !== 'string' || note.length > 2000) {
    return res.status(400).json({ error: 'Invalid note' });
  }

  const sanitized_note = note.replace(/<[^>]*>?/gm, '');
  res.status(201).json({
    message: 'Note saved securely (Sanitized).',
    stored_text: sanitized_note
  });
});

// =========================================================================
// FLAW 4: SECURE FILE UPLOAD & PATH TRAVERSAL
// =========================================================================
const UPLOAD_DIR = path.resolve(__dirname, 'private_uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true, mode: 0o750 });
const MAX_SIZE = 5 * 1024 * 1024; // 5 MB limit

const uploadSecure = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_SIZE, files: 1 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ext !== '.pdf' || file.mimetype !== 'application/pdf') {
      return cb(new Error('Only PDF files are allowed'));
    }
    cb(null, true);
  }
});

app.post(
  '/api/v1/labreports/upload',
  (req, res, next) => {
    uploadSecure.single('report')(req, res, (err) => {
      if (err) {
        return res.status(400).json({ error: err.message });
      }
      next();
    });
  },
  async (req, res) => {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded' });
    }

    if (req.file.buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
      return res.status(400).json({ error: 'File content is not a valid PDF' });
    }

    const fileId = crypto.randomUUID() + '.pdf';
    const fullPath = path.resolve(UPLOAD_DIR, fileId);

    if (!fullPath.startsWith(UPLOAD_DIR + path.sep)) {
      return res.status(400).json({ error: 'Invalid file path' });
    }

    await fs.promises.writeFile(fullPath, req.file.buffer, { flag: 'wx', mode: 0o640 });
    res.status(201).json({ ok: true, message: 'File uploaded securely', fileId });
  }
);

// =========================================================================
// FLAW 5: SECURE ERROR HANDLING ROUTE
// =========================================================================
app.get('/api/v1/patients/:id/records', (req, res, next) => {
  const id = req.params.id;
  if (Number.isNaN(Number(id))) {
    return next(new Error(`invalid input syntax for type integer: "${id}"`));
  }
  res.json({ id, name: 'Patient A', records: 'Confidential' });
});

// =========================================================================
// FLAW 6: SECURE CORS + JWT AUTHENTICATION
// =========================================================================
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

function verifyJWT(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader?.split(' ')[1];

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

app.post('/login', (req, res) => {
  const token = jwt.sign(
    { id: 'pharmacist_01', role: 'pharmacist' },
    JWT_SECRET,
    { expiresIn: '1h' }
  );
  res.json({ token });
});

const corsOptions = {
  origin: 'https://portal.healthtechglobal.com',
  methods: ['POST'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
};

app.post('/api/v1/external/pharmacy', cors(corsOptions), verifyJWT, (req, res) => {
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
      auth: 'JWT verified'
    }
  });
});

// =========================================================================
// CENTRAL ERROR HANDLER (FLAW 5 MITIGATION)
// =========================================================================
app.use((err, req, res, next) => {
  console.error(`[SECURITY LOG] Error details: ${err.stack}`);
  res.status(500).json({
    error: 'Internal Server Error. Contact the admin.',
    errorId: 'ERR-' + crypto.randomInt(1000, 9999)
  });
});

// =========================================================================
// START SERVER
// =========================================================================
app.listen(PORT, () => {
  console.log(`Secure HealthTech Server running on http://localhost:${PORT}`);
});
