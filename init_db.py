
import sqlite3
import os

os.makedirs("database", exist_ok=True)

connection = sqlite3.connect("database/forensic.db")
connection.execute("PRAGMA foreign_keys = ON")

cursor = connection.cursor()

# 1. Investigators
cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'investigator',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
""")

# 2. Investigation cases
cursor.execute("""
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    investigator_id INTEGER NOT NULL,
    investigation_date TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (investigator_id) REFERENCES users(id)
)
""")

# 3. Evidence files
cursor.execute("""
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL,
    file_extension TEXT,
    detected_type TEXT,
    file_size INTEGER,
    sha256_hash TEXT NOT NULL,
    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (case_id) REFERENCES cases(id)
)
""")

# 4. Hash records
cursor.execute("""
CREATE TABLE IF NOT EXISTS hash_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    sha256_hash TEXT NOT NULL,
    record_type TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
)
""")

# 5. Analysis results
cursor.execute("""
CREATE TABLE IF NOT EXISTS analysis_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    analysis_type TEXT NOT NULL,
    result TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
)
""")

# 6. Keyword search results
cursor.execute("""
CREATE TABLE IF NOT EXISTS keyword_search_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    keyword TEXT NOT NULL,
    match_count INTEGER,
    snippets TEXT,
    searched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
)
""")

# 7. Timeline events
cursor.execute("""
CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    evidence_id INTEGER,
    event_type TEXT NOT NULL,
    event_description TEXT,
    event_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
)
""")

# 8. Chain of custody
cursor.execute("""
CREATE TABLE IF NOT EXISTS custody_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    case_id INTEGER NOT NULL,
    investigator_id INTEGER NOT NULL,
    activity TEXT NOT NULL,
    previous_hash TEXT,
    new_hash TEXT,
    verification_result TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id),
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (investigator_id) REFERENCES users(id)
)
""")

# 9. Generated reports
cursor.execute("""
CREATE TABLE IF NOT EXISTS generated_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    generated_by INTEGER NOT NULL,
    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (generated_by) REFERENCES users(id)
)
""")

connection.commit()

print("Database tables created successfully!")

# Create initial investigator only if no account exists
user_count = cursor.execute(
    "SELECT COUNT(*) FROM users"
).fetchone()[0]

if user_count == 0:
    from werkzeug.security import generate_password_hash

    username = input("Create investigator username: ").strip()
    password = input("Create investigator password: ")

    if username and len(password) >= 8:
        cursor.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password))
        )
        connection.commit()
        print("Investigator account created!")
    else:
        print("Account not created. Username and password are required; password must have 8 characters.")

else:
    print("Existing investigator accounts preserved.")

connection.close()
