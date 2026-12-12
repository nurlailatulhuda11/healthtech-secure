const express = require('express');
const app = express();
const port = 3001;

app.use(express.json());

// ==========================================
// FLAW 2: SQL INJECTION
// ==========================================

// ------------------------------------------
// 1. VULNERABLE (Before)
// ------------------------------------------
app.get('/vulnerable/search', (req, res) => {
    const q = req.query.q;

    const queryExecuted = `SELECT * FROM clinical_notes WHERE note LIKE '%${q}%'`;

    res.status(200).json({
        status: 'VULNERABLE',
        message: 'SQL Injection SUCCESSFUL! Data dumped.',
        user_input: q,
        query_executed: queryExecuted,
        data: [
            'Patient A - HIV Positive',
            'Patient B - Cancer Stage 4',
            'Patient C - Diabetes Type 2'
        ],
        warning: 'Attacker boleh dump semua data, bypass auth, atau drop table!'
    });
});

// ------------------------------------------
// 2. SECURE (After)
// ------------------------------------------
app.get('/api/v1/clinical/search', (req, res) => {
    const q = req.query.q;

    
    const SEARCH_WHITELIST = /^[a-zA-Z0-9\s\-_.]{1,100}$/;

    // Layer 1: Type check
    if (typeof q !== 'string') {
        return res.status(400).json({
            status: 'SECURE',
            error: 'Invalid search term. Must be a string.'
        });
    }

    // Layer 2: Whitelist validation (block SQL characters)
    if (!SEARCH_WHITELIST.test(q)) {
        return res.status(400).json({
            status: 'SECURE',
            error: 'Invalid search term. SQL characters are blocked.',
            blocked_characters: ['\'', '"', ';', '--', '%', '*', '=', 'OR', 'DROP']
        });
    }

    // Layer 3: Parameterized query
    // db.query('SELECT * FROM clinical_notes WHERE note LIKE ?', [`%${q}%`])
    const safeQuery = 'SELECT * FROM clinical_notes WHERE note LIKE ?';
    const safeParams = [`%${q}%`];

    res.json({
        status: 'SECURE',
        message: 'Search successful',
        query_template: safeQuery,
        query_params: safeParams,
        note: 'Parameterized query digunakan — input tidak diinterpolasi ke SQL.'
    });
});

// ==========================================
// START SERVER
// ==========================================
app.listen(port, () => {
    console.log(`[FLAW 2 - SQL Injection] Server running at http://localhost:${port}`);
    console.log(`  Vulnerable: GET /vulnerable/search?q=test`);
    console.log(`  Secure    : GET /api/v1/clinical/search?q=test`);
});
