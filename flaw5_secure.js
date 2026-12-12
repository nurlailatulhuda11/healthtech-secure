const express = require('express');
const app = express();
app.use(express.json());

// FLAW 5 ROUTE
app.get('/api/v1/patients/:id/profile', (req, res, next) => {
    const id = req.params.id;
    
    if (Number.isNaN(Number(id))) {
        const err = new Error(`invalid input syntax for type integer: "${id}"`);
        return next(err); // Pass to central handler
    }
    res.json({ id: id, name: 'Patient A', records: 'Confidential' });
});

// FLAW 5 MITIGATION: SECURE CENTRAL ERROR HANDLER
app.use((err, req, res, next) => {
    // Log full details to server (VS Code terminal)
    console.error(`[SECURITY LOG] Error details: ${err.stack}`); 
    
    // Send generic message to client
    res.status(500).json({ 
        error: 'Internal Server Error. Contact the admin.',
        errorId: 'ERR-' + Math.floor(Math.random() * 10000) 
    }); 
});

app.listen(3000, () => console.log('Flaw 5 SECURE running on port 3000'));
