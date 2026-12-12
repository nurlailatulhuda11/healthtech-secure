const express = require('express');
const multer = require('multer');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const app = express();

app.use(express.json());

// ==============================================================================
// FLAW 4: FILE UPLOAD & PATH TRAVERSAL
// ==============================================================================

//  VULNERABLE (Before Fix) - Simulasi JSON (Senang nak test)
app.post('/vulnerable/upload', (req, res) => {
    const filename = req.body.filename;
    if (!filename) return res.status(400).json({ error: "No filename provided" });
    
    res.status(200).json({
        message: "File uploaded (Vulnerable)!",
        saved_path: `uploads/${filename}`, 
        warning: "Attacker can escape the folder!"
    });
});

//  SECURE (After Fix) - Guna Multer (Align dengan Report)
const UPLOAD_DIR = path.resolve(__dirname, 'private_uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true, mode: 0o750 });
const MAX_SIZE = 5 * 1024 * 1024;

const upload = multer({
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

app.post('/api/v1/labreports/upload', (req, res, next) => {
    upload.single('report')(req, res, (err) => {
        if (err) {
            return res.status(400).json({ error: err.message });
        }
        next();
    });
}, async (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    // Layer 3: Magic Number Check
    if (req.file.buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
        return res.status(400).json({ error: 'File content is not a valid PDF' });
    }

    // Layer 4: Server-generated filename (UUID)
    const fileId = crypto.randomUUID() + '.pdf';
    const fullPath = path.resolve(UPLOAD_DIR, fileId);

    // Layer 5: Path Canonicalization
    if (!fullPath.startsWith(UPLOAD_DIR + path.sep)) {
        return res.status(400).json({ error: 'Invalid file path' });
    }

    try {
        await fs.promises.writeFile(fullPath, req.file.buffer, { flag: 'wx', mode: 0o640 });
        return res.status(201).json({ ok: true, message: 'File uploaded securely', fileId: fileId });
    } catch (err) {
        return res.status(500).json({ error: 'Upload failed' });
    }
});

app.listen(3000, () => console.log('Flaw 4 Server running on http://localhost:3000'));
