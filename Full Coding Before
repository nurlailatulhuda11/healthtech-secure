const express = require('express');
const multer = require('multer');
const path = require('node:path');
const fs = require('node:fs');

const app = express();
const PORT = 3000;

app.use(express.json());

// =========================================================================
// FLAW 1: BOLA / IDOR (VULNERABLE - BEFORE FIX)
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

app.get('/vulnerable/api/v1/patients/:id/profile', (req, res) => {
  const patientId = req.params.id;
  const patient = patients[patientId];

  if (!patient) {
    return res.status(404).json({ message: 'Patient not found' });
  }

  res.status(200).json({
    message: 'Patient profile retrieved successfully',
    data: patient
  });
});

// =========================================================================
// FLAW 2: SQL INJECTION (VULNERABLE - BEFORE FIX)
// =========================================================================
app.get('/vulnerable/search', (req, res) => {
  const q = req.query.q;
  res.status(200).json({
    message: 'SQL Injection SUCCESSFUL! Data dumped.',
    query_executed: `SELECT * FROM clinical_notes WHERE note LIKE '%${q}%'`,
    data: ['Patient A - HIV Positive', 'Patient B - Cancer Stage 4']
  });
});

// =========================================================================
// FLAW 3: STORED XSS (VULNERABLE - BEFORE FIX)
// =========================================================================
app.post('/vulnerable/xss', (req, res) => {
  const note = req.body.note;
  res.status(200).json({
    message: 'Note saved to database (Vulnerable)!',
    stored_html: note,
    render_warning: 'Browser will execute this script!'
  });
});

// =========================================================================
// FLAW 4: FILE UPLOAD & PATH TRAVERSAL (VULNERABLE - BEFORE FIX)
// =========================================================================
const uploadVulnerable = multer({ dest: 'uploads/' });
app.post('/vulnerable/upload', uploadVulnerable.single('report'), (req, res) => {
  try {
    const originalName = req.body.filename || req.file.originalname;
    const targetPath = path.join(__dirname, 'uploads', originalName);
    fs.renameSync(req.file.path, targetPath);
    res.status(200).json({ message: 'File uploaded (Vulnerable)', path: targetPath });
  } catch (err) {
    res.status(500).send(err.stack);
  }
});

// =========================================================================
// FLAW 5: STACK TRACE LEAK (VULNERABLE - BEFORE FIX)
// =========================================================================
app.get('/vulnerable/error-leak', (req, res) => {
  const err = new Error('invalid input syntax for type integer: "abc"');
  err.stack = `Error: ${err.message}\n at Query.run (/var/www/htg/node_modules/pg/lib/query.js:12:34)\n at /var/www/htg/src/routes/patients.js:42:18`;
  throw err;
});

// =========================================================================
// FLAW 6: UNAUTHENTICATED API & BROKEN CORS (VULNERABLE - BEFORE FIX)
// =========================================================================
app.post('/vulnerable/external/pharmacy', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  const { patient_id, medication, quantity } = req.body;
  res.status(200).json({
    message: 'Order placed successfully (VULNERABLE No Auth!)',
    order: {
      patient_id,
      medication,
      quantity,
      status: 'CONFIRMED',
      warning: 'Anyone can place this order without login!'
    }
  });
});

app.options('/vulnerable/external/pharmacy', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.sendStatus(200);
});

// =========================================================================
// START SERVER
// =========================================================================
app.listen(PORT, () => {
  console.log(`Vulnerable Server running at http://localhost:${PORT}`);
});
