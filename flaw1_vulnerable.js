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
