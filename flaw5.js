const express = require('express');
const app = express();
app.use(express.json());

// ==============================================================================
// FLAW 5: STACK LEAK
// ==============================================================================

//  VULNERABLE (Before Fix)
app.get('/vulnerable/error-leak', (req, res) => {
    res.status(500).send(`Error: invalid input syntax for type integer: "abc"
    at Query.run (/var/www/htg/node_modules/pg/lib/query.js:12:34)
    at /var/www/htg/src/routes/patients.js:42:18`);
});

//  SECURE (After Fix)
app.get('/api/v1/patients/:id/profile', (req, res, next) => {
    const id = req.params.id;
    
    if (Number.isNaN(Number(id))) {
        const err = new Error(`invalid input syntax for type integer: "${id}"`);
        return next(err); // Pass to central handler
    }
    res.json({ id: id, name: 'Patient A', records: 'Confidential' });
});

// SECURE CENTRAL ERROR HANDLER
app.use((err, req, res, next) => {
    console.error(`[SECURITY LOG] Error details: ${err.stack}`); 
    
    res.status(500).json({ 
        error: 'Internal Server Error. Contact the admin.',
        errorId: 'ERR-' + Math.floor(Math.random() * 10000) 
    }); 
});

app.listen(3000, () => console.log('Flaw 5 Server running on http://localhost:3000'));
