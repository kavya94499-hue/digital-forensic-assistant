
import hashlib
import uuid
import shutil
from pathlib import Path
from werkzeug.utils import secure_filename

from modules.hashing import calculate_sha256, verify_integrity
from modules.metadata import extract_metadata

from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
import os
import webbrowser
import threading
from io import BytesIO
from xml.sax.saxutils import escape

from flask import send_file

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from functools import wraps
from werkzeug.security import check_password_hash

app = Flask(__name__)

 
# Secret key for session security
app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "development-key-change-before-deployment"
)

DATABASE = "database/forensic.db"
UPLOAD_FOLDER = "uploads"
WORKING_FOLDER = "working_copies"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(WORKING_FOLDER, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
ALLOWED_EXTENSIONS = {
    ".pdf", ".txt", ".docx",
    ".jpg", ".jpeg", ".png",
    ".csv", ".zip"
}



# Database connection
def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


# Protect pages from unauthorized access
def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# Login page
@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        connection = get_db()

        user = connection.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        connection.close()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            return redirect(url_for("home"))

        flash("Invalid username or password.")

    return render_template("login.html")


# Dashboard

@app.route("/")
@login_required
def home():

    connection = get_db()

    total_cases = connection.execute("""
        SELECT COUNT(*) FROM cases
        WHERE investigator_id = ?
    """, (session["user_id"],)).fetchone()[0]

    total_evidence = connection.execute("""
        SELECT COUNT(*)
        FROM evidence e
        JOIN cases c ON e.case_id = c.id
        WHERE c.investigator_id = ?
    """, (session["user_id"],)).fetchone()[0]

    total_verifications = connection.execute("""
        SELECT COUNT(*)
        FROM custody_logs cl
        JOIN cases c ON cl.case_id = c.id
        WHERE c.investigator_id = ?
        AND cl.activity = 'Integrity verification'
    """, (session["user_id"],)).fetchone()[0]

    successful_verifications = connection.execute("""
        SELECT COUNT(*)
        FROM custody_logs cl
        JOIN cases c ON cl.case_id = c.id
        WHERE c.investigator_id = ?
        AND cl.verification_result = 'MATCH'
    """, (session["user_id"],)).fetchone()[0]

    connection.close()

    return render_template(
        "index.html",
        username=session["username"],
        total_cases=total_cases,
        total_evidence=total_evidence,
        total_verifications=total_verifications,
        successful_verifications=successful_verifications
    )



# Logout
@app.route("/logout")
@login_required
def logout():

    session.clear()

    return redirect(url_for("login"))

# CASE MANAGEMENT

@app.route("/cases", methods=["GET", "POST"])
@login_required
def cases():

    connection = get_db()

    if request.method == "POST":

        case_number = request.form.get("case_id", "").strip()
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        investigation_date = request.form.get("investigation_date", "").strip()

        if not case_number or not title:
            flash("Case ID and title are required.")
        else:
            try:
                connection.execute("""
                    INSERT INTO cases
                    (case_id, title, description, investigator_id,
                     investigation_date)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    case_number,
                    title,
                    description,
                    session["user_id"],
                    investigation_date
                ))

                connection.commit()
                flash("Investigation case created successfully!")

            except sqlite3.IntegrityError:
                flash("This Case ID already exists.")

        connection.close()
        return redirect(url_for("cases"))

    case_list = connection.execute("""
        SELECT * FROM cases
        WHERE investigator_id = ?
        ORDER BY created_at DESC
    """, (session["user_id"],)).fetchall()

    connection.close()

    return render_template("cases.html", cases=case_list)

# MODULE NAVIGATION

@app.route("/module/<module_name>")
@login_required
def module_page(module_name):

    modules = {
        "upload": "Evidence Upload",
        "integrity": "Integrity Verification",
        "metadata": "Metadata Analysis",
        "search": "Keyword Search",
        "timeline": "Evidence Timeline",
        "custody": "Chain of Custody",
        "reports": "Investigation Reports"
    }

    if module_name not in modules:
        flash("Module not found.")
        return redirect(url_for("home"))

    connection = get_db()

    case_list = connection.execute("""
        SELECT id, case_id, title
        FROM cases
        WHERE investigator_id = ?
        ORDER BY created_at DESC
    """, (session["user_id"],)).fetchall()

    connection.close()

    return render_template(
        "module_page.html",
        module_name=module_name,
        module_title=modules[module_name],
        cases=case_list
    )


# EDIT CASE

@app.route("/cases/edit/<int:case_pk>", methods=["GET", "POST"])
@login_required
def edit_case(case_pk):

    connection = get_db()

    case = connection.execute("""
        SELECT * FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        connection.close()
        flash("Case not found or access denied.")
        return redirect(url_for("cases"))

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        investigation_date = request.form.get("investigation_date", "").strip()

        if not title:
            flash("Case title is required.")
        else:
            connection.execute("""
                UPDATE cases
                SET title = ?, description = ?, investigation_date = ?
                WHERE id = ? AND investigator_id = ?
            """, (
                title,
                description,
                investigation_date,
                case_pk,
                session["user_id"]
            ))

            connection.commit()
            connection.close()

            flash("Case updated successfully!")
            return redirect(url_for("cases"))

    connection.close()

    return render_template("edit_case.html", case=case)


# DELETE CASE

@app.route("/cases/delete/<int:case_pk>", methods=["POST"])
@login_required
def delete_case(case_pk):

    connection = get_db()

    case = connection.execute("""
        SELECT id FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        flash("Case not found or access denied.")
    else:
        # Do not delete cases containing evidence.
        evidence = connection.execute("""
            SELECT id FROM evidence WHERE case_id = ?
        """, (case_pk,)).fetchone()

        if evidence:
            flash("This case contains evidence and cannot be deleted.")
        else:
            connection.execute("""
                DELETE FROM cases
                WHERE id = ? AND investigator_id = ?
            """, (case_pk, session["user_id"]))

            connection.commit()
            flash("Case deleted successfully!")

    connection.close()

    return redirect(url_for("cases"))

# EVIDENCE UPLOAD

@app.route("/cases/<int:case_pk>/evidence", methods=["GET", "POST"])
@login_required
def case_evidence(case_pk):


    connection = get_db()

    case = connection.execute("""
        SELECT * FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        connection.close()
        flash("Case not found or access denied.")
        return redirect(url_for("cases"))

    if request.method == "POST":

        uploaded_file = request.files.get("evidence_file")

        if not uploaded_file or not uploaded_file.filename:
            flash("Please select an evidence file.")
        else:
            safe_name = secure_filename(uploaded_file.filename)
            extension = Path(safe_name).suffix.lower()

            if not safe_name or extension not in ALLOWED_EXTENSIONS:
                flash("Unsupported file extension.")
            else:
                stored_name = uuid.uuid4().hex + extension
                original_path = os.path.join(
                    UPLOAD_FOLDER, stored_name
                )
                working_path = os.path.join(
                    WORKING_FOLDER, stored_name
                )

                try:
                    uploaded_file.save(original_path)

                    file_size = os.path.getsize(original_path)

                    if file_size == 0:
                        os.remove(original_path)
                        flash("Empty files cannot be uploaded.")

                    else:
                        file_hash = calculate_sha256(original_path)
                        detected_type = detect_file_type(original_path)

                        # Extract evidence metadata
                        metadata = extract_metadata(original_path)

                        print("\n--- EVIDENCE METADATA ---")
                        for key, value in metadata.items():
                            print(f"{key}: {value}")
                        print("-------------------------\n")

                        # Create a separate analysis copy
                        shutil.copy2(original_path, working_path)

                        # Detect common extension/signature mismatches
                        expected = {
                            ".pdf": "PDF Document",
                            ".png": "PNG Image",
                            ".jpg": "JPEG Image",
                            ".jpeg": "JPEG Image",
                            ".docx": "ZIP-based Archive (possibly DOCX)",
                            ".zip": "ZIP-based Archive (possibly DOCX)"
                        }

                        warning = ""
                        if extension in expected and detected_type != expected[extension]:
                            warning = (
                                f"Extension/signature mismatch: "
                                f"{extension} file detected as {detected_type}"
                            )

                        cursor = connection.execute("""
                            INSERT INTO evidence (
                                case_id, original_filename,
                                stored_filename, file_extension,
                                detected_type, file_size, sha256_hash
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                        """, (
                            case_pk,
                            safe_name,
                            stored_name,
                            extension,
                            detected_type,
                            file_size,
                            file_hash
                        ))

                        evidence_id = cursor.lastrowid

                        connection.execute("""
                            INSERT INTO hash_records
                            (evidence_id, sha256_hash, record_type)
                            VALUES (?, ?, ?)
                        """, (evidence_id, file_hash, "Original reference"))

                        connection.execute("""
                            INSERT INTO custody_logs
                            (evidence_id, case_id, investigator_id,
                             activity, new_hash)
                            VALUES (?, ?, ?, ?, ?)
                        """, (
                            evidence_id, case_pk,
                            session["user_id"],
                            "Evidence uploaded and SHA-256 recorded",
                            file_hash
                        ))

                        connection.execute("""
                            INSERT INTO timeline_events
                            (case_id, evidence_id, event_type, event_description)
                            VALUES (?, ?, ?, ?)
                        """, (
                            case_pk, evidence_id,
                            "Evidence Upload",
                            f"Uploaded {safe_name}"
                        ))

                        if warning:
                            connection.execute("""
                                INSERT INTO analysis_results
                                (evidence_id, analysis_type, result)
                                VALUES (?, ?, ?)
                            """, (
                                evidence_id,
                                "File Signature Warning",
                                warning
                            ))

                        connection.commit()
                        flash("Evidence uploaded and SHA-256 recorded successfully.")

                except Exception:
                    connection.rollback()

                    if os.path.exists(original_path):
                        os.remove(original_path)

                    if os.path.exists(working_path):
                        os.remove(working_path)

                    app.logger.exception("Evidence upload failed")
                    flash("Upload failed. Check the application log.")

      # SEARCH AND FILTER EVIDENCE
    search_query = request.args.get("search", "").strip()

    evidence_list = connection.execute("""
        SELECT * FROM evidence
        WHERE case_id = ?
        AND (
            original_filename LIKE ?
            OR detected_type LIKE ?
        )
        ORDER BY uploaded_at DESC
    """, (
        case_pk,
        f"%{search_query}%",
        f"%{search_query}%"
    )).fetchall()
    metadata_by_id = {}

    for item in evidence_list:
        file_path = os.path.join(
            UPLOAD_FOLDER,
            item["stored_filename"]
        )

        if os.path.isfile(file_path):
            metadata_by_id[item["id"]] = extract_metadata(file_path)

    connection.close()

    return render_template(
        "uploads.html",
        case=case,
        evidence=evidence_list,
        metadata_by_id=metadata_by_id
    )
# EVIDENCE TIMELINE

@app.route("/cases/<int:case_pk>/timeline")
@login_required
def evidence_timeline(case_pk):

    connection = get_db()

    case = connection.execute("""
        SELECT * FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        connection.close()
        flash("Case not found or access denied.")
        return redirect(url_for("cases"))

    events = connection.execute("""
        SELECT * FROM timeline_events
        WHERE case_id = ?
        ORDER BY event_time DESC
    """, (case_pk,)).fetchall()

    verification_history = connection.execute("""
        SELECT
            cl.*,
            e.original_filename
        FROM custody_logs cl
        JOIN evidence e ON cl.evidence_id = e.id
        WHERE cl.case_id = ?
        AND cl.activity = 'Integrity verification'
        ORDER BY cl.created_at DESC
    """, (case_pk,)).fetchall()

    connection.close()

    connection.close()

    return render_template(
        "timeline.html",
        case=case,
        events=events
    )

# CHAIN OF CUSTODY

@app.route("/cases/<int:case_pk>/custody")
@login_required
def chain_of_custody(case_pk):

    connection = get_db()

    case = connection.execute("""
        SELECT * FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        connection.close()
        flash("Case not found or access denied.")
        return redirect(url_for("cases"))

    custody_records = connection.execute("""
        SELECT
            cl.*,
            e.original_filename
        FROM custody_logs cl
        LEFT JOIN evidence e ON cl.evidence_id = e.id
        WHERE cl.case_id = ?
        ORDER BY cl.created_at DESC
    """, (case_pk,)).fetchall()

    connection.close()

    return render_template(
        "custody.html",
        case=case,
        records=custody_records
    )


# PDF INVESTIGATION REPORT

@app.route("/cases/<int:case_pk>/report")
@login_required
def generate_report(case_pk):

    connection = get_db()

    case = connection.execute("""
        SELECT * FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        connection.close()
        flash("Case not found or access denied.")
        return redirect(url_for("cases"))

    evidence_list = connection.execute("""
        SELECT * FROM evidence
        WHERE case_id = ?
        ORDER BY uploaded_at DESC
    """, (case_pk,)).fetchall()
    events = connection.execute("""
        SELECT * FROM timeline_events
        WHERE case_id = ?
        ORDER BY event_time DESC
    """, (case_pk,)).fetchall()
    verification_history = connection.execute("""
        SELECT
            cl.*,
            e.original_filename
        FROM custody_logs cl
        JOIN evidence e ON cl.evidence_id = e.id
        WHERE cl.case_id = ?
        AND cl.activity = 'Integrity verification'
        ORDER BY cl.created_at DESC
    """, (case_pk,)).fetchall()

    connection.close()

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph(
        "DIGITAL FORENSIC INVESTIGATION REPORT",
        styles["Title"]
    ))

    story.append(Spacer(1, 20))

    story.append(Paragraph(
        "<b>1. Investigation Case Details</b>",
        styles["Heading2"]
    ))

    case_data = [
        ["Case ID", escape(str(case["case_id"]))],
        ["Case Title", escape(str(case["title"]))],
        ["Description", escape(str(case["description"] or "Not provided"))],
        ["Investigation Date", escape(str(case["investigation_date"] or "Not provided"))]
    ]

    case_table = Table(case_data, colWidths=[120, 390])

    case_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(case_table)
    story.append(Spacer(1, 20))

    story.append(Paragraph(
        "2. Registered Digital Evidence",
        styles["Heading2"]
    ))

    evidence_data = [[
        "Filename", "File Type", "Size (bytes)", "SHA-256 Hash"
    ]]

    for item in evidence_list:
        hash_text = str(item["sha256_hash"])
        formatted_hash = "<br/>".join(
            escape(hash_text[i:i+32])
            for i in range(0, len(hash_text), 32)
        )

        evidence_data.append([
            Paragraph(escape(str(item["original_filename"]),), styles["BodyText"]),
            Paragraph(escape(str(item["detected_type"])), styles["BodyText"]),
            str(item["file_size"]),
            Paragraph(formatted_hash, styles["BodyText"])
        ])

    evidence_table = Table(
        evidence_data,
        colWidths=[105, 90, 65, 250],
        repeatRows=1
    )

    evidence_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(evidence_table)
    story.append(Spacer(1, 20))

    story.append(Paragraph(
        "3. Investigation Timeline",
        styles["Heading2"]
    ))

    timeline_data = [[
        "Event Type", "Description", "Date and Time"
    ]]

    for event in events:
        timeline_data.append([
            Paragraph(escape(str(event["event_type"])), styles["BodyText"]),
            Paragraph(escape(str(event["event_description"] or "")), styles["BodyText"]),
            Paragraph(escape(str(event["event_time"] or "")), styles["BodyText"])
        ])

    if not events:
        timeline_data.append(["No events recorded", "", ""])

    timeline_table = Table(
        timeline_data,
        colWidths=[115, 245, 150],
        repeatRows=1
    )

    timeline_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(timeline_table)
    story.append(Spacer(1, 20))

    story.append(Paragraph(
        "4. Integrity Verification History",
        styles["Heading2"]
    ))

    verification_data = [[
        "Evidence File",
        "Previous Hash",
        "Current Hash",
        "Result",
        "Date and Time"
    ]]

    for record in verification_history:

        previous_hash = str(record["previous_hash"] or "Not Available")
        current_hash = str(record["new_hash"] or "Not Available")

        formatted_previous = "<br/>".join(
            escape(previous_hash[i:i+32])
            for i in range(0, len(previous_hash), 32)
        )

        formatted_current = "<br/>".join(
            escape(current_hash[i:i+32])
            for i in range(0, len(current_hash), 32)
        )

        verification_data.append([
            Paragraph(
                escape(str(record["original_filename"])),
                styles["BodyText"]
            ),
            Paragraph(formatted_previous, styles["BodyText"]),
            Paragraph(formatted_current, styles["BodyText"]),
            Paragraph(
                escape(str(record["verification_result"] or "Unknown")),
                styles["BodyText"]
            ),
            Paragraph(
                escape(str(record["created_at"] or "")),
                styles["BodyText"]
            )
        ])

    if not verification_history:
        verification_data.append([
            "No verification records",
            "",
            "",
            "",
            ""
        ])

    verification_table = Table(
        verification_data,
        colWidths=[95, 120, 120, 65, 125],
        repeatRows=1
    )

    verification_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(verification_table)

    story.append(Spacer(1, 25))

    story.append(Paragraph(
        "End of Investigation Report",
        styles["Italic"]
    ))

    document.build(story)

    buffer.seek(0)

    filename = secure_filename(
        f"Investigation_Report_{case['case_id']}.pdf"
    )

    return send_file(
        buffer,
        as_attachment=True,
        download_name=filename,
        mimetype="application/pdf"
    )


# METADATA ANALYSIS PAGE

@app.route("/cases/<int:case_pk>/metadata")
@login_required
def metadata_page(case_pk):

    connection = get_db()

    case = connection.execute("""
        SELECT * FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        connection.close()
        flash("Case not found or access denied.")
        return redirect(url_for("cases"))

    evidence_list = connection.execute("""
        SELECT * FROM evidence
        WHERE case_id = ?
        ORDER BY uploaded_at DESC
    """, (case_pk,)).fetchall()

    connection.close()

    metadata_records = []

    for item in evidence_list:

        file_path = os.path.join(
            UPLOAD_FOLDER,
            item["stored_filename"]
        )

        metadata = {}

        if os.path.isfile(file_path):
            try:
                metadata = extract_metadata(file_path)
            except Exception as error:
                metadata = {"Metadata Error": str(error)}
        else:
            metadata = {"Status": "Evidence file missing"}

        metadata_records.append({
            "filename": item["original_filename"],
            "detected_type": item["detected_type"],
            "file_size": item["file_size"],
            "sha256_hash": item["sha256_hash"],
            "metadata": metadata
        })

    return render_template(
        "metadata.html",
        case=case,
        metadata_records=metadata_records
    )


# KEYWORD SEARCH PAGE

@app.route("/cases/<int:case_pk>/search")
@login_required
def search_page(case_pk):

    connection = get_db()

    case = connection.execute("""
        SELECT * FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        connection.close()
        flash("Case not found or access denied.")
        return redirect(url_for("cases"))

    search_query = request.args.get("search", "").strip()

    evidence_list = connection.execute("""
        SELECT * FROM evidence
        WHERE case_id = ?
        AND (
            original_filename LIKE ?
            OR detected_type LIKE ?
        )
        ORDER BY uploaded_at DESC
    """, (
        case_pk,
        f"%{search_query}%",
        f"%{search_query}%"
    )).fetchall()

    connection.close()

    return render_template(
        "search.html",
        case=case,
        evidence=evidence_list,
        search_query=search_query
    )


# INTEGRITY VERIFICATION PAGE

@app.route("/cases/<int:case_pk>/integrity")
@login_required
def integrity_page(case_pk):

    connection = get_db()

    case = connection.execute("""
        SELECT * FROM cases
        WHERE id = ? AND investigator_id = ?
    """, (case_pk, session["user_id"])).fetchone()

    if case is None:
        connection.close()
        flash("Case not found or access denied.")
        return redirect(url_for("cases"))

    evidence_list = connection.execute("""
        SELECT * FROM evidence
        WHERE case_id = ?
        ORDER BY uploaded_at DESC
    """, (case_pk,)).fetchall()

    verification_history = connection.execute("""
        SELECT
            cl.*,
            e.original_filename
        FROM custody_logs cl
        JOIN evidence e ON cl.evidence_id = e.id
        WHERE cl.case_id = ?
        AND cl.activity = 'Integrity verification'
        ORDER BY cl.created_at DESC
    """, (case_pk,)).fetchall()

    connection.close()

    return render_template(
        "integrity.html",
        case=case,
        evidence=evidence_list,
        verification_history=verification_history
    )


# SHA-256 INTEGRITY VERIFICATION

@app.route("/evidence/verify/<int:evidence_pk>", methods=["POST"])
@login_required
def verify_evidence(evidence_pk):

    connection = get_db()

    evidence = connection.execute("""
        SELECT e.*, c.investigator_id
        FROM evidence e
        JOIN cases c ON e.case_id = c.id
        WHERE e.id = ? AND c.investigator_id = ?
    """, (evidence_pk, session["user_id"])).fetchone()

    if evidence is None:
        connection.close()
        flash("Evidence not found or access denied.")
        return redirect(url_for("cases"))

    original_hash = evidence["sha256_hash"]

    file_path = os.path.join(
        UPLOAD_FOLDER,
        evidence["stored_filename"]
    )

    if not os.path.isfile(file_path):
        flash("Evidence file is missing from storage.")
        current_hash = None
        result = "FILE MISSING"
    else:
        current_hash = calculate_sha256(file_path)

        result = (
            "MATCH" if verify_integrity(original_hash, current_hash)
            else "MISMATCH"
        )

    connection.execute("""
        INSERT INTO hash_records
        (evidence_id, sha256_hash, record_type)
        VALUES (?, ?, ?)
    """, (
        evidence_pk,
        current_hash or "NOT AVAILABLE",
        "Verification"
    ))

    connection.execute("""
        INSERT INTO custody_logs
        (evidence_id, case_id, investigator_id,
         activity, previous_hash, new_hash, verification_result)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        evidence_pk,
        evidence["case_id"],
        session["user_id"],
        "Integrity verification",
        original_hash,
        current_hash,
        result
    ))

    connection.execute("""
        INSERT INTO timeline_events
        (case_id, evidence_id, event_type, event_description)
        VALUES (?, ?, ?, ?)
    """, (
        evidence["case_id"],
        evidence_pk,
        "Integrity Verification",
        f"Verification result: {result}"
    ))

    connection.commit()
    connection.close()

    flash(
        f"Verification: {result} | "
        f"Original: {original_hash} | "
        f"Current: {current_hash or 'Not Available'}"
    )

    return redirect(url_for(
        "case_evidence",
        case_pk=evidence["case_id"]
    ))




def detect_file_type(file_path):

    with open(file_path, "rb") as file:
        header = file.read(16)

    if header.startswith(b"%PDF-"):
        return "PDF Document"

    elif header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image"

    elif header.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"

    elif header.startswith(b"PK\x03\x04"):
        return "ZIP-based Archive (possibly DOCX)"

    elif header.startswith(b"GIF87a") or header.startswith(b"GIF89a"):
        return "GIF Image"

    elif header.startswith(b"MZ"):
        return "Windows Executable"

    elif len(header) >= 12 and header[4:8] == b"ftyp":
        return "MP4 Media"

    return "Unknown / Unidentified"


def get_category(extension):

    if extension in [".pdf", ".txt", ".docx", ".csv"]:
        return "Documents"

    elif extension in [".jpg", ".jpeg", ".png"]:
        return "Images"

    elif extension == ".zip":
        return "Archives"

    return "Other"
if __name__ == "__main__":

    # Automatically open the website in Chrome/default browser
    threading.Timer(
        1.5,
        lambda: webbrowser.open("http://127.0.0.1:5000")
    ).start()

    app.run(debug=False, use_reloader=False)