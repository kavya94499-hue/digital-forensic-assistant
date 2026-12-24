# Digital Forensic Assistant
### Digital Forensics Evidence Analyser and Integrity System

## Project Overview
The Digital Forensic Assistant is a web-based application developed using Python and Flask to help investigators manage, analyse and verify digital evidence during cybercrime investigations.

The system provides tools for evidence management, file integrity verification, metadata extraction, keyword searching and maintaining a chain of custody.

This project is developed as an academic prototype to demonstrate fundamental digital forensic investigation processes.

## Objectives
1. To develop a centralized system for uploading, organizing and managing digital forensic evidence.
2. To verify the integrity of digital evidence using the SHA-256 hashing algorithm.

## Technologies Used

- **Programming Language:** Python
- **Backend:** Flask
- **Frontend:** HTML5, CSS3, JavaScript
- **Database:** SQLite
- **Hashing Algorithm:** SHA-256
- **Libraries:** Pillow, pypdf, Pandas, ReportLab
- **Development Environment:** Visual Studio Code

## Key Features

1. **User Authentication** – Secure login interface for investigators.
2. **Case Management** – Create and manage digital forensic investigation cases.
3. **Evidence Upload** – Upload and organize digital evidence files.
4. **Integrity Verification** – Verify evidence integrity using SHA-256 hashing.
5. **Metadata Analysis** – Extract relevant file metadata.
6. **Keyword Search** – Search evidence for specific keywords.
7. **Evidence Timeline** – View evidence-related activities chronologically.
8. **Chain of Custody** – Maintain records of evidence handling and activities.
9. **PDF Report Generation** – Generate investigation reports.

## System Modules

- Dashboard
- Cases
- Evidence Upload
- Integrity Verification
- Metadata Analysis
- Keyword Search
- Evidence Timeline
- Chain of Custody
- Reports

## How to Run the Project

### 1. Clone the repository

```bash
git clone https://github.com/kavya94499-hue/digital-forensic-assistant.git
```

### 2. Open the project folder

```bash
cd digital-forensic-assistant
```

### 3. Install the required libraries

```bash
py -m pip install Flask Pillow pypdf pandas reportlab
```

Install any additional dependencies used by the project.

### 4. Run the application

```bash
py app.py
```

### 5. Open in your browser

```text
http://127.0.0.1:5000/
```

## Project Purpose

This project demonstrates how digital forensic evidence can be organized, analysed and verified through a web-based application. It focuses on evidence integrity, investigation management and maintaining proper evidence handling records.

## Author

**Kavya**

Computer Science and Engineering Student

## Project Type

Academic Project – Digital Forensics and Cybersecurity

## License

This project is licensed under the MIT License. See the LICENSE file for details.


## Project Screenshots

### Login Page
![Login Page](screenshots/login.png)

### Dashboard
![Dashboard](screenshots/dashboard.png)

### Case Management
![Case Management](screenshots/case-management.png)

### Evidence Upload
![Evidence Upload](screenshots/evidence-upload.png)

### Integrity Verification
![Integrity Verification](screenshots/integrity-verification.png)

### Metadata Analysis
![Metadata Analysis](screenshots/metadata-analysis.png)

### Keyword Search
![Keyword Search](screenshots/keyword-search.png)