code README.md
# StealthScan

StealthScan is a lightweight static code scanner that detects suspicious and malicious patterns in source code before execution.

## What it does
- Scans source files (Python, JavaScript) for high-risk patterns
- Flags obfuscation techniques commonly used in malware
- Produces an explainable risk score with rule-based findings

## What it does NOT do (yet)
- It does not execute or sandbox code
- It is not a full antivirus or EDR
- It does not rely on machine learning models

## Why it exists
Modern malware is increasingly AI-generated and heavily obfuscated, allowing it to bypass traditional signature-based tools. StealthScan focuses on pre-execution visibility by identifying suspicious logic and structure before code ever runs.

## Current status
Early MVP. Rule-based detection under active development.

## Roadmap
- Expand rule coverage
- Add language support
- Introduce AI-likelihood scoring
