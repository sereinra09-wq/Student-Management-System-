import os
import mysql.connector
from dotenv import load_dotenv

load_dotenv()
from mysql.connector import IntegrityError
from contextlib import contextmanager
from datetime import date
from functools import wraps
from urllib.parse import quote
from flask import Flask, render_template, request, redirect, url_for, flash, session, send_from_directory, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
MYSQL_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", "localhost"),
    "port": int(os.environ.get("MYSQL_PORT", "3306")),
    "user": os.environ.get("MYSQL_USER", "root"),
    "password": os.environ.get("MYSQL_PASSWORD", ""),
    "database": os.environ.get("MYSQL_DATABASE", "college_admission_tracking_db"),
    "charset": "utf8mb4",
    "use_unicode": True,
}
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "pdf"}
MAX_CONTENT_LENGTH = 8 * 1024 * 1024

CATEGORIES = ["Open", "OBC", "SC", "ST", "VJ/NT", "SBC", "EWS"]

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key-before-deployment")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

DOCUMENTS = [
    "10th Marksheet", "12th Marksheet", "Graduation Marksheet",
    "Leaving Certificate / Transfer Certificate", "Aadhaar Card",
    "Passport-size Photograph", "Caste Certificate (if applicable)",
    "Income Certificate (if applicable)", "Migration Certificate (if applicable)"
]

class MySQLSession:
    """Small helper that keeps the existing db.execute(...) calls readable."""
    def __init__(self, connection):
        self.connection = connection

    def execute(self, query, params=()):
        cursor = self.connection.cursor(dictionary=True, buffered=True)
        cursor.execute(query, params)
        return cursor

    def executemany(self, query, params):
        cursor = self.connection.cursor(dictionary=True, buffered=True)
        cursor.executemany(query, params)
        return cursor


@contextmanager
def connect_db():
    connection = mysql.connector.connect(**MYSQL_CONFIG)
    try:
        yield MySQLSession(connection)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_db():
    with connect_db() as db:
        db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(120) NOT NULL,
            email VARCHAR(255) NOT NULL UNIQUE,
            phone VARCHAR(25) DEFAULT '',
            course ENUM('MCA','MBA') NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role ENUM('student','admin') NOT NULL DEFAULT 'student',
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        db.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
            student_id INT NOT NULL,
            document_name VARCHAR(180) NOT NULL,
            has_document TINYINT(1) NOT NULL DEFAULT 0,
            file_name VARCHAR(255) DEFAULT '',
            due_date VARCHAR(10) DEFAULT '',
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uq_student_document (student_id, document_name),
            CONSTRAINT fk_documents_student FOREIGN KEY (student_id)
                REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        # Add the new columns to a database created by the old version.
        for table, column, spec in (
            ("users", "category", "VARCHAR(20) NOT NULL DEFAULT ''"),
            ("documents", "review_status", "VARCHAR(10) NOT NULL DEFAULT 'Pending'"),
            ("documents", "admin_comment", "VARCHAR(500) NOT NULL DEFAULT ''"),
        ):
            if not db.execute(f"SHOW COLUMNS FROM {table} LIKE %s", (column,)).fetchone():
                db.execute(f"ALTER TABLE {table} ADD {column} {spec}")
        # Demo admin: change these credentials after first login.
        admin = db.execute("SELECT id FROM users WHERE email = %s", ("harshadasukte@svims-pune.edu.in",)).fetchone()
        if not admin:
            db.execute(
                "INSERT INTO users(name,email,phone,course,password_hash,role) VALUES(%s,%s,%s,%s,%s,%s)",
                ("System Admin", "harshadasukte@svims-pune.edu.in", "", "MCA",
                 generate_password_hash("SVIMS@2503"), "admin")
            )

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.context_processor
def inject_current_user():
    return {"current_user": current_user(), "categories": CATEGORIES,
            "college_name": os.environ.get("COLLEGE_NAME", "Your College Name")}

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    with connect_db() as db:
        return db.execute("SELECT * FROM users WHERE id = %s", (uid,)).fetchone()

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

def role_required(role):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                flash("Please log in first.", "warning")
                return redirect(url_for("login"))
            if user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator

@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="You do not have permission to access this page."), 403

@app.errorhandler(413)
def too_large(_error):
    flash("File is too large. Maximum size is 8 MB.", "danger")
    return redirect(request.referrer or url_for("student_dashboard"))

@app.route("/")
def index():
    user = current_user()
    if not user:
        return render_template("index.html")
    return redirect(url_for("admin_dashboard" if user["role"] == "admin" else "student_dashboard"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        course = request.form.get("course", "")
        password = request.form.get("password", "")
        category = request.form.get("category", "")
        if not name or not email or not password or course not in ("MCA", "MBA") or category not in CATEGORIES:
            flash("Please fill all required fields correctly.", "danger")
            return render_template("register.html")
        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return render_template("register.html")
        try:
            with connect_db() as db:
                db.execute(
                    "INSERT INTO users(name,email,phone,course,password_hash,role,category) VALUES(%s,%s,%s,%s,%s,'student',%s)",
                    (name, email, phone, course, generate_password_hash(password), category)
                )
                new_id = db.execute("SELECT id FROM users WHERE email=%s", (email,)).fetchone()["id"]
                db.executemany(
                    "INSERT INTO documents(student_id,document_name) VALUES(%s,%s)",
                    [(new_id, doc) for doc in DOCUMENTS]
                )
            flash("Account created. You can now log in.", "success")
            return redirect(url_for("login"))
        except IntegrityError:
            flash("That email is already registered.", "danger")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with connect_db() as db:
            user = db.execute("SELECT * FROM users WHERE email=%s", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            flash(f"Welcome, {user['name']}!", "success")
            return redirect(url_for("admin_dashboard" if user["role"] == "admin" else "student_dashboard"))
        flash("Invalid email or password.", "danger")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))

@app.route("/student")
@login_required
@role_required("student")
def student_dashboard():
    user = current_user()
    with connect_db() as db:
        docs = db.execute("SELECT * FROM documents WHERE student_id=%s ORDER BY id", (user["id"],)).fetchall()
    total = len(docs)
    submitted = sum(1 for d in docs if d["has_document"] and d["file_name"])
    missing = sum(1 for d in docs if not d["has_document"])
    return render_template("student_dashboard.html", user=user, docs=docs, total=total, submitted=submitted, missing=missing)

@app.route("/documents/save", methods=["POST"])
@login_required
@role_required("student")
def save_documents():
    user = current_user()
    with connect_db() as db:
        docs = db.execute("SELECT * FROM documents WHERE student_id=%s", (user["id"],)).fetchall()
        for doc in docs:
            key = f"status_{doc['id']}"
            status = request.form.get(key, "no")
            has_document = 1 if status == "yes" else 0
            filename = doc["file_name"] or ""
            uploaded = request.files.get(f"file_{doc['id']}")
            if has_document and uploaded and uploaded.filename:
                if not allowed_file(uploaded.filename):
                    flash(f"Unsupported file type for {doc['document_name']}. Use JPG, PNG, or PDF.", "danger")
                    return redirect(url_for("student_dashboard"))
                safe_original = secure_filename(uploaded.filename)
                stored_name = f"student{user['id']}_doc{doc['id']}_{safe_original}"
                uploaded.save(os.path.join(app.config["UPLOAD_FOLDER"], stored_name))
                filename = stored_name
            if not has_document:
                filename = ""
            db.execute(
                "UPDATE documents SET has_document=%s, file_name=%s, updated_at=CURRENT_TIMESTAMP WHERE id=%s AND student_id=%s",
                (has_document, filename, doc["id"], user["id"])
            )
            if not has_document or (uploaded and uploaded.filename):
                db.execute("UPDATE documents SET review_status='Pending', admin_comment='' WHERE id=%s", (doc["id"],))
    flash("Your document checklist has been saved.", "success")
    return redirect(url_for("student_dashboard"))

@app.route("/my-document/<int:document_id>")
@login_required
@role_required("student")
def my_document(document_id):
    with connect_db() as db:
        doc = db.execute("SELECT file_name FROM documents WHERE id=%s AND student_id=%s",
                         (document_id, session["user_id"])).fetchone()
    if not doc or not doc["file_name"]:
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], doc["file_name"])

@app.route("/admin/document/<int:document_id>/review", methods=["POST"])
@login_required
@role_required("admin")
def review_document(document_id):
    action = request.form.get("action")
    comment = request.form.get("comment", "").strip()[:500]
    if action not in ("Accepted", "Rejected"):
        abort(400)
    with connect_db() as db:
        doc = db.execute("SELECT * FROM documents WHERE id=%s", (document_id,)).fetchone()
        if not doc or not doc["file_name"]:
            abort(404)
        if action == "Rejected" and not comment:
            flash("Add a comment to reject a document.", "danger")
        else:
            db.execute("UPDATE documents SET review_status=%s, admin_comment=%s WHERE id=%s",
                       (action, comment, document_id))
            flash(f"Document {action.lower()}.", "success")
    return redirect(url_for("admin_student", student_id=doc["student_id"]))
@app.route("/admin")
@login_required
@role_required("admin")
def admin_dashboard():
    search = request.args.get("q", "").strip()
    course = request.args.get("course", "")
    query = """
      SELECT u.id, u.name, u.email, u.phone, u.course,
             COUNT(d.id) AS total_docs,
             SUM(CASE WHEN d.has_document=0 THEN 1 ELSE 0 END) AS missing_docs,
             SUM(CASE WHEN d.has_document=1 AND d.file_name<>'' THEN 1 ELSE 0 END) AS uploaded_docs
      FROM users u LEFT JOIN documents d ON d.student_id=u.id
      WHERE u.role='student'
    """
    params = []
    if search:
        query += " AND (u.name LIKE %s OR u.email LIKE %s)"
        params += [f"%{search}%", f"%{search}%"]
    if course in ("MCA", "MBA"):
        query += " AND u.course=%s"
        params.append(course)
    query += " GROUP BY u.id ORDER BY u.course, u.name"
    with connect_db() as db:
        students = db.execute(query, params).fetchall()
        totals = db.execute("""
            SELECT COUNT(*) AS students,
                   COALESCE(SUM(CASE WHEN d.has_document=0 THEN 1 ELSE 0 END),0) AS missing,
                   COALESCE(SUM(CASE WHEN d.has_document=1 AND d.file_name<>'' THEN 1 ELSE 0 END),0) AS uploaded
            FROM users u LEFT JOIN documents d ON d.student_id=u.id
            WHERE u.role='student'
        """).fetchone()
    return render_template("admin_dashboard.html", students=students, totals=totals, search=search, course=course)

@app.route("/admin/student/<int:student_id>")
@login_required
@role_required("admin")
def admin_student(student_id):
    with connect_db() as db:
        student = db.execute("SELECT * FROM users WHERE id=%s AND role='student'", (student_id,)).fetchone()
        if not student:
            abort(404)
        docs = db.execute("SELECT * FROM documents WHERE student_id=%s ORDER BY id", (student_id,)).fetchall()
    return render_template("admin_student.html", student=student, docs=docs)

@app.route("/admin/document/<int:document_id>/due-date", methods=["POST"])
@login_required
@role_required("admin")
def set_due_date(document_id):
    due_date = request.form.get("due_date", "").strip()
    with connect_db() as db:
        doc = db.execute("SELECT * FROM documents WHERE id=%s", (document_id,)).fetchone()
        if not doc:
            abort(404)
        db.execute("UPDATE documents SET due_date=%s WHERE student_id=%s AND review_status<>'Accepted'",
                   (due_date, doc["student_id"]))
        student_id = doc["student_id"]
    flash("Due date set for all pending documents.", "success")
    return redirect(url_for("admin_student", student_id=student_id))

@app.route("/admin/document-file/<int:document_id>")
@login_required
@role_required("admin")
def admin_document_file(document_id):
    with connect_db() as db:
        doc = db.execute("""
            SELECT d.file_name FROM documents d JOIN users u ON u.id=d.student_id
            WHERE d.id=%s AND u.role='student'
        """, (document_id,)).fetchone()
    if not doc or not doc["file_name"]:
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], doc["file_name"], as_attachment=False)

@app.route("/admin/reminder/<int:student_id>")
@login_required
@role_required("admin")
def reminder(student_id):
    with connect_db() as db:
        student = db.execute("SELECT * FROM users WHERE id=%s AND role='student'", (student_id,)).fetchone()
        docs = db.execute("SELECT * FROM documents WHERE student_id=%s AND (file_name='' OR review_status='Rejected') ORDER BY document_name", (student_id,)).fetchall()
    if not student:
        abort(404)
    if not docs:
        flash("This student has no documents marked missing.", "info")
        return redirect(url_for("admin_student", student_id=student_id))
    missing_names = ", ".join(d["document_name"] for d in docs)
    due_dates = sorted(set(d["due_date"] for d in docs if d["due_date"]))
    due_text = ", ".join(due_dates) if due_dates else "the date given by the college"
    message = f"Dear {student['name']}, our records show that these admission documents are pending: {missing_names}. Please submit them by {due_text}. If you have already submitted them, please contact the college office."
    number = "".join(c for c in (student["phone"] or "") if c.isdigit()).lstrip("0")
    if len(number) == 10:
        number = "91" + number
    if len(number) < 11:
        number = ""
    whatsapp_url = "https://wa.me/" + number + "?text=" + quote(message)
    return render_template("reminder.html", student=student, message=message, whatsapp_url=whatsapp_url)
@app.route("/admin/analysis")
@login_required
@role_required("admin")
def analysis():
    category = request.args.get("category", "")
    where, params = "u.role='student'", []
    if category in CATEGORIES:
        where += " AND u.category=%s"
        params.append(category)
    with connect_db() as db:
        course_rows = db.execute(f"""
            SELECT u.course, COUNT(DISTINCT u.id) AS students
            FROM users u WHERE {where} GROUP BY u.course""", params).fetchall()
        doc_rows = db.execute(f"""
            SELECT d.document_name,
              SUM(d.has_document=0) AS missing,
              SUM(d.has_document=1 AND d.file_name<>'') AS uploaded,
              SUM(d.review_status='Accepted') AS accepted,
              SUM(d.review_status='Rejected') AS rejected
            FROM documents d JOIN users u ON u.id=d.student_id
            WHERE {where} GROUP BY d.document_name ORDER BY missing DESC""", params).fetchall()
        overdue = db.execute(f"""
            SELECT COUNT(*) AS count FROM documents d JOIN users u ON u.id=d.student_id
            WHERE {where} AND (d.has_document=0 OR d.review_status='Rejected')
              AND d.due_date<>'' AND d.due_date<%s""",
            params + [date.today().isoformat()]).fetchone()["count"]
    counts = {r["course"]: r["students"] for r in course_rows}
    return render_template("analysis.html", counts=counts, doc_rows=doc_rows,
                           overdue=overdue, category=category)

if __name__ == "__main__":
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    init_db()
    app.run(debug=True)
