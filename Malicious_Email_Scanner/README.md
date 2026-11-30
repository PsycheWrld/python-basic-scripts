# Cybersecurity Email Threat Scanner
A Python-based email security analysis tool that identifies potentially malicious emails using phishing indicators, suspicious attachments, sender reputation analysis, and MITRE ATT&CK mappings.

This project simulates how security analysts perform initial email triage and threat assessment by assigning risk scores and classifying messages as benign, suspicious, or malicious.
___________________________________________________________________________________________________________
# Project Overview
Email phishing remains one of the most common attack vectors used by cybercriminals. This project analyzes email content and identifies indicators commonly associated with phishing campaigns, business email compromise (BEC), and social engineering attacks.

# The scanner evaluates:

Phishing keywords
Suspicious URLs
Risky file attachments
Free email providers
Executive impersonation attempts
Urgency-based social engineering language
Each email receives a risk score and classification.
___________________________________________________________________________________________________________
# Features
Threat Scoring Engine
Assigns weighted scores to suspicious behaviors and indicators.

Examples:

Urgent requests
Wire transfer requests
Gift card scams
Account verification messages
Payment update requests
Attachment Inspection
Detects potentially dangerous file types such as:

.exe
.zip
.ps1
.bat
.js
.dll
URL Detection
Identifies hyperlinks embedded in email messages and increases risk scores based on quantity and context.

Executive Impersonation Detection
Attempts to identify impersonation attempts targeting executives and high-value personnel.

MITRE ATT&CK Mapping
Maps identified behaviors to MITRE ATT&CK techniques to provide security context.

Examples:

T1566 – Phishing
T1204 – User Execution
T1656 – Impersonation
CSV Reporting
Exports scan results for further analysis and reporting.
___________________________________________________________________________________________________________
# Technologies Used
# • Python
# • Regular Expressions (Regex)
# • CSV Processing
# • File Handling
# • MITRE ATT&CK Framework
___________________________________________________________________________________________________________
# Example Results
|Classification	|Risk Score|	Example Finding|
|---------------|-----------|-----------------|
|LOW RISK	  |0|Legitimate internal communication|
|MEDIUM RISK	|30-45|	Phishing indicators detected|
|HIGH RISK	|60+	|Multiple high-confidence malicious indicators|

___________________________________________________________________________________________________________
# Detection Logic
The scanner evaluates:

Sender domain reputation
Phishing-related keywords
Social engineering language
Embedded URLs
Suspicious attachments
Executive impersonation attempts
Each triggered rule contributes to a cumulative risk score.
___________________________________________________________________________________________________________
# Sample Findings
Detected examples include:

Verify Your Account phishing attempts
Fake payroll notifications
Wire transfer scams
Gift card fraud requests
Suspicious executable attachments
Credential harvesting links
___________________________________________________________________________________________________________
# Example Output
Email #20 - HIGH RISK (Score: 75)
