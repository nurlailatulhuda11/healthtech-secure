const express = require('express');
const app = express();

app.use(express.json());

// Simulated patient database
const patients = {
    1002: {
        id: 1002,
        name: "Ali Ahmad",
        diagnosis: "Flu",
        medicalRecord: "Patient 1002 medical record"
    },
    1003: {
        id: 1003,
        name: "Siti Aminah",
        diagnosis: "Diabetes",
        medicalRecord: "Patient 1003 medical record"
    }
};

// ==========================================
// BEFORE FIX - VULNERABLE (BOLA / IDOR)
// ==========================================

app.get('/vulnerable/api/v1/patients/:id/profile', (req, res) => {

    const patientId = req.params.id;

    // Vulnerability:
    // Server directly retrieves patient data
    // without checking ownership.

    const patient = patients[patientId];

    if (!patient) {
        return res.status(404).json({
            message: "Patient not found"
        });
    }

    res.status(200).json({
        message: "Patient profile retrieved successfully",
        data: patient
    });
});


// ==========================================
// AFTER FIX - SECURE (BOLA / IDOR FIXED)
// ==========================================

app.get('/api/v1/patients/:id/profile', (req, res) => {

    const patientId = req.params.id;

    // Simulated authenticated user ID
    const userId = req.header('x-user-id');

    // Check authentication
    if (!userId) {
        return res.status(401).json({
            message: "Unauthorized. Please login first."
        });
    }

    // Check whether patient exists
    const patient = patients[patientId];

    if (!patient) {
        return res.status(404).json({
            message: "Patient not found"
        });
    }

    // FIX: Verify patient ownership
    if (String(patient.id) !== String(userId)) {
        return res.status(403).json({
            message: "Forbidden. You cannot access another patient's profile."
        });
    }

    res.status(200).json({
        message: "Patient profile retrieved successfully",
        data: patient
    });
});


// Start server
app.listen(3000, () => {
    console.log("Server running at http://localhost:3000");
});
