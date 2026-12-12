const express = require('express');
const multer = require('multer');
const path = require('node:path');
const fs = require('node:fs');
const app = express();

app.use(express.json());

// ==============================================================================
// FLAW 4: VULNERABLE FILE UPLOAD (Before Fix)
// ==============================================================================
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
        res.status(500).send(err.stack); 
    }
});

// ==============================================================================
// FLAW 5: VULNERABLE STACK LEAK (Before Fix)
// ==============================================================================
app.get('/api/v1/patients/:id/profile', (req, res) => {
    const id = req.params.id;
    
    if (isNaN(id)) {
        // Simulate database error that leaks stack trace
        const err = new Error(`invalid input syntax for type integer: "${id}"`);
        err.stack = `Error: ${err.message}\n    at Query.run (/var/www/htg/node_modules/pg/lib/query.js:12:34)\n    at /var/www/htg/src/routes/patients.js:42:18`; 
        throw err; 
    }
    res.json({ id: id, name: 'Patient A', records: 'Confidential' });
});

// Express default error handler (leaks stack)
app.use((err, req, res, next) => {
    res.status(500).send(err.stack);
});

// ==============================================================================
app.listen(3000, () => console.log('Vulnerable Server running on port 3000'));
