const express = require('express');
const app = express();
app.use(express.json());

// FLAW 5 VULNERABLE: No central error handler, leaks stack trace
app.get('/api/v1/patients/:id/profile', (req, res) => {
    const id = req.params.id;
    
    if (isNaN(id)) {
        // Simulate database error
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

app.listen(3000, () => console.log('Flaw 5 VULNERABLE running on port 3000'));
