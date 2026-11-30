import os
import re
import csv

# ==========================================================
# Configuration
# ==========================================================

TRUSTED_DOMAINS = [
    "company.com",
    "college.ca"
]

EXECUTIVES = [
    "Sir John A. Macdonald",
    "Pierre Trudeau",
    "Stephen Harper",
    "Justin Trudeau"
]

PHISHING_KEYWORDS = {
    "urgent": ("T1566", 10),
    "wire transfer": ("T1566", 15),
    "gift card": ("T1656", 15),
    "verify your account": ("T1566", 10),
    "click here": ("T1566", 10),
    "password expires": ("T1566", 10),
    "login immediately": ("T1566", 10),
    "confidential": ("T1656", 10),
    "update payment": ("T1566", 10),
    "invoice attached": ("T1204", 10),
    "crypto investment": ("T1566",10),
    "tax refund": ("T1566",10),
    "verify payroll": ("T1566",10),
    "account suspended": ("T1566",15),
    "bitcoin giveaway": ("T1566",15),
}

SUSPICIOUS_ATTACHMENTS = [
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".js",
    ".vbs",
    ".ps1",
    ".zip",
    ".iso",
    ".msi",
    ".dll",
    ".jar",
    ".hta"
    
]

FREE_PROVIDERS = [
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "yahoo.com"
]

# ==========================================================
# Helper Functions
# ==========================================================

def get_domain(sender):
    match = re.search(r'@([^\s>]+)', sender)
    if match:
        return match.group(1).lower()
    return "unknown"


def classify_risk(score):

    if score >= 60:
        return "HIGH RISK"

    if score >= 30:
        return "MEDIUM RISK"

    return "LOW RISK"


def classify_disposition(score):

    if score >= 60:
        return "Malicious"

    if score >= 30:
        return "Suspicious"

    return "Benign"


# ==========================================================
# Email Analysis Engine
# ==========================================================

def analyze_email(email_text):

    score = 0
    findings = []
    mitre = set()
    urgent_terms = [
        "urgent",
        "immediately",
        "asap",
        "action required"
    ]

    matches = sum(
        1 for term in urgent_terms
        if term.lower() in email_text.lower()
    )

    if matches >= 2:
        score += 15
        findings.append(
            "Multiple urgency indicators detected"
        )


    # ------------------------------------------------------
    # Keyword Analysis
    # ------------------------------------------------------

    for keyword, (technique, points) in PHISHING_KEYWORDS.items():

        if keyword.lower() in email_text.lower():

            score += points

            findings.append(
                f"Keyword detected: {keyword}"
            )

            mitre.add(technique)
    

    # ------------------------------------------------------
    # URL Analysis
    # ------------------------------------------------------

    urls = re.findall(
        r'https?://[^\s]+',
        email_text,
        re.IGNORECASE
    )
    
    if urls:

        score += len(urls) * 5

        findings.append(
            f"{len(urls)} URL(s) detected"
        )

        mitre.add("T1566")
    if len(urls) >= 3:
        score += 15
        findings.append(
            "Excessive number of URLs detected"
        )

    # ------------------------------------------------------
    # Attachment Analysis
    # ------------------------------------------------------

    attachments = re.findall(
        r'Attachment:\s*(\S+)',
        email_text,
        re.IGNORECASE
    )

    for attachment in attachments:

        for extension in SUSPICIOUS_ATTACHMENTS:

            if attachment.lower().endswith(extension):

                score += 25

                findings.append(
                    f"Suspicious attachment: {attachment}"
                )

                mitre.add("T1204")

    # ------------------------------------------------------
    # Sender Analysis
    # ------------------------------------------------------

    sender_match = re.search(
        r'From:\s*(.+)',
        email_text,
        re.IGNORECASE
    )

    if sender_match:

        sender = sender_match.group(1).strip()

        domain = get_domain(sender)

        # Free email provider detection

        if domain in FREE_PROVIDERS:

            score += 5

            findings.append(
                f"Free email provider used: {domain}"
            )

        # Executive impersonation detection

        sender_lower = sender.lower()

        for executive in EXECUTIVES:

            parts = executive.lower().split()

            if len(parts) < 2:
                continue

            first = parts[0]
            last = parts[-1]

            if (
                first in sender_lower
                and last in sender_lower
                and domain not in TRUSTED_DOMAINS
            ):

                score += 35

                findings.append(
                    f"Possible executive impersonation: {executive}"
                )

                mitre.add("T1656")

    return {
        "score": score,
        "findings": findings,
        "mitre": sorted(mitre),
        "classification": classify_risk(score),
        "disposition": classify_disposition(score)
    }


# ==========================================================
# Main Program
# ==========================================================

def main():

    filename = "SampleEmails.txt"
    csv_filename = "EmailScanResults.csv"

    print("=" * 60)
    print("EMAIL SECURITY SCANNER")
    print("=" * 60)

    if not os.path.exists(filename):

        print(f"\nERROR: {filename} not found.")
        print("Place the sample email file in the same folder.")
        return

    with open(
        filename,
        "r",
        encoding="utf-8"
    ) as file:

        content = file.read()

    if not content.strip():

        print("ERROR: Input file is empty.")
        return

    emails = content.split("===EMAIL===")

    emails_processed = 0
    results = []

    print()

    for i, email in enumerate(emails, start=1):

        email = email.strip()

        if not email:
            continue

        emails_processed += 1

        result = analyze_email(email)

        # Simple one-line output on screen

        print(
            f"Email #{emails_processed} - "
            f"{result['classification']} "
            f"(Score: {result['score']})"
        )

        # Store detailed results for CSV

        results.append({
            "Email Number": emails_processed,
            "Classification": result["classification"],
            "Disposition": result["disposition"],
            "Risk Score": result["score"],
            "Findings": "; ".join(result["findings"]),
            "MITRE ATT&CK": "; ".join(result["mitre"])
        })

    # ------------------------------------------------------
    # Export Results to CSV
    # ------------------------------------------------------

    with open(
        csv_filename,
        "w",
        newline="",
        encoding="utf-8"
    ) as csvfile:

        writer = csv.DictWriter(
            csvfile,
            fieldnames=[
                "Email Number",
                "Classification",
                "Disposition",
                "Risk Score",
                "Findings",
                "MITRE ATT&CK"
            ]
        )

        writer.writeheader()

        for row in results:
            writer.writerow(row)

    # ------------------------------------------------------
    # Summary
    # ------------------------------------------------------

    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)
    print(f"Emails Processed : {emails_processed}")
    print(f"Results File     : {csv_filename}")
    print("Scan Complete")


if __name__ == "__main__":
    main()
