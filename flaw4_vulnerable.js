const express = require('express');
const multer = require('multer');
const path = require('node:path');
const fs = require('node:fs');
const app = express();

app.use(express.json());

// FLAW 4 VULNERABLE: Trusts client filename, writes to public folder
const upload = multer({ dest: 'uploads/' }); 

app.post('/api/v1/labreports/upload', upload.single('report'), (req, res) => {
    try {
        // 1. Trusts client filename
        const originalName = req.body.filename || req.file.originalname;
        
        // 2. Path Traversal (joins path without validation)
        const targetPath = path.join(__dirname, 'uploads', originalName);
        
        // 3. Writes to public folder
        fs.renameSync(req.file.path, targetPath); 
        
        res.status(200).json({ message: 'File uploaded (Vulnerable)', path: targetPath });
    } catch (err) {
        // Leaks stack trace
        res.status(500).send(err.stack); 
    }
});

app.listen(3000, () => console.log('Flaw 4 VULNERABLE running on port 3000'));
