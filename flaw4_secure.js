const express = require('express');
const multer = require('multer');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const app = express();

app.use(express.json());

// LAYER 1: Storage OUTSIDE public web root
const UPLOAD_DIR = path.resolve(__dirname, 'private_uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true, mode: 0o750 });

const MAX_SIZE = 5 * 1024 * 1024; // 5 MB limit

const upload = multer({
    storage: multer.memoryStorage(), 
    limits: { fileSize: MAX_SIZE, files: 1 },
    fileFilter: (req, file, cb) => {
        // LAYER 2: Extension and MIME whitelist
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

    // LAYER 3: Magic number check
    if (req.file.buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
        return res.status(400).json({ error: 'File content is not a valid PDF' });
    }

    // LAYER 4: Server-generated name (UUID)
    const fileId = crypto.randomUUID() + '.pdf';
    const fullPath = path.resolve(UPLOAD_DIR, fileId);

    // LAYER 5: Path canonicalization
    if (!fullPath.startsWith(UPLOAD_DIR + path.sep)) {
        return res.status(400).json({ error: 'Invalid file path' });
    }

    // Save file securely
    await fs.promises.writeFile(fullPath, req.file.buffer, { flag: 'wx', mode: 0o640 });
    res.status(201).json({ ok: true, message: 'File uploaded securely', fileId: fileId });
});

app.listen(3000, () => console.log('Flaw 4 SECURE running on port 3000'));
