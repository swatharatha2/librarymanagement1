import os
import uuid
import ipaddress
import logging
from datetime import date, datetime, timedelta
from functools import wraps
from time import monotonic

import mysql.connector
from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
import re


app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY") or os.urandom(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=int(os.getenv("SESSION_IDLE_MINUTES", "30"))),
    WTF_CSRF_TIME_LIMIT=None,
)
csrf = CSRFProtect(app)
logging.basicConfig(level=logging.INFO)

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "127.0.0.1"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "library_management"),
}

LOGIN_ATTEMPTS = {}
MAX_LOGIN_ATTEMPTS = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
LOGIN_WINDOW_SECONDS = int(os.getenv("LOGIN_WINDOW_SECONDS", "900"))


def get_db():
    return mysql.connector.connect(**DB_CONFIG)


def password_is_strong(password):
    return (
        len(password) >= 12
        and re.search(r"[a-z]", password)
        and re.search(r"[A-Z]", password)
        and re.search(r"\d", password)
        and re.search(r"[^A-Za-z0-9]", password)
    )


def client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    candidate = forwarded.split(",", 1)[0].strip() if forwarded else request.remote_addr or ""
    try:
        ipaddress.ip_address(candidate)
        return candidate
    except ValueError:
        return request.remote_addr or "unknown"


def security_log(event, details=None, user_id=None):
    app.logger.info("security_event=%s ip=%s user_id=%s details=%s", event, client_ip(),
                    user_id if user_id is not None else "-", details or "")
    try:
        db = get_db()
        cur = db.cursor()
        cur.execute(
            "INSERT INTO security_logs(event,details,user_id,ip_address) VALUES(%s,%s,%s,%s)",
            (event, details or "", user_id, client_ip()),
        )
        db.commit()
        cur.close()
        db.close()
    except mysql.connector.Error:
        app.logger.warning("security_log database write failed for event=%s", event)


def verify_admin_password(password):
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT password FROM users WHERE id=%s AND role='admin'", (session.get("user_id"),))
    user = cur.fetchone()
    cur.close()
    db.close()
    return bool(user and password and check_password_hash(user["password"], password))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        now = datetime.now().timestamp()
        last_activity = session.get("last_activity")
        idle_seconds = int(os.getenv("SESSION_IDLE_MINUTES", "30")) * 60
        if last_activity and now - last_activity > idle_seconds:
            session.clear()
            flash("Your session expired due to inactivity.", "error")
            return redirect(url_for("login"))
        session["last_activity"] = now
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            security_log("unauthorized_admin_access", request.endpoint)
            return redirect(url_for("student_dashboard"))
        return view(*args, **kwargs)
    return wrapped


@app.before_request
def security_session_check():
    if "user_id" in session:
        now = datetime.now().timestamp()
        last = session.get("last_activity")
        idle_seconds = int(os.getenv("SESSION_IDLE_MINUTES", "30")) * 60
        if last and now - last > idle_seconds:
            session.clear()
    if "user_id" in session:
        session["last_activity"] = datetime.now().timestamp()


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    if os.getenv("COOKIE_SECURE", "0") == "1":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.context_processor
def inject_user():
    return {
        "current_user": session.get("user_name", ""),
        "current_role": session.get("role", ""),
    }


@app.route("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return redirect(url_for("student_dashboard") if session.get("role") == "student" else url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        ip = client_ip()
        attempts = LOGIN_ATTEMPTS.get(ip, [])
        attempts = [timestamp for timestamp in attempts if monotonic() - timestamp < LOGIN_WINDOW_SECONDS]
        if len(attempts) >= MAX_LOGIN_ATTEMPTS:
            security_log("login_rate_limited", "account=redacted")
            flash("Too many login attempts. Try again later.", "error")
            return render_template("login.html")
        db = get_db()
        cur = db.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE email=%s", (email,))
        user = cur.fetchone()
        cur.close()
        db.close()
        if user and check_password_hash(user["password"], password):
            LOGIN_ATTEMPTS.pop(ip, None)
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["role"] = user.get("role", "student")
            session["student_id"] = user.get("student_id")
            session["last_activity"] = datetime.now().timestamp()
            security_log("login_success", user_id=user["id"])
            return redirect(url_for("student_dashboard") if user.get("role") == "student" else url_for("dashboard"))
        attempts.append(monotonic())
        LOGIN_ATTEMPTS[ip] = attempts
        security_log("login_failed", "account=redacted")
        flash("Invalid email or password.", "error")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(name) < 2 or len(name) > 100 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Enter a valid name and email.", "error")
            return render_template("register.html")
        if not password_is_strong(password):
            flash("Password must be 12+ characters with upper, lower, number and symbol.", "error")
            return render_template("register.html")
        db = get_db()
        cur = db.cursor(dictionary=True)
        cur.execute("SELECT id FROM users WHERE email=%s", (email,))
        if cur.fetchone():
            cur.close()
            db.close()
            flash("An account with that email already exists.", "error")
            return render_template("register.html")
        cur.execute(
            "SELECT id FROM students WHERE email=%s", (email,)
        )
        student = cur.fetchone()
        if student:
            student_id = student["id"]
        else:
            cur.execute(
                "INSERT INTO students(name,student_number,email) VALUES(%s,%s,%s)",
                (name, f"STU-{uuid.uuid4().hex[:10].upper()}", email),
            )
            student_id = cur.lastrowid
        cur.execute(
            "INSERT INTO users (name,email,password,role,student_id) VALUES (%s,%s,%s,'student',%s)",
            (name, email, generate_password_hash(password), student_id),
        )
        db.commit()
        cur.close()
        db.close()
        flash("Registration successful. Please sign in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout")
def logout():
    security_log("logout", user_id=session.get("user_id"))
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@admin_required
def dashboard():
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT COALESCE(SUM(quantity),0) total_copies, COALESCE(SUM(available),0) available_copies FROM books")
    totals = cur.fetchone()
    cur.execute("SELECT COUNT(*) total FROM students")
    students = cur.fetchone()["total"]
    cur.execute("SELECT COUNT(*) total FROM issue_books WHERE status='issued'")
    loans = cur.fetchone()["total"]
    cur.execute(
        "SELECT i.id,b.title,s.name,i.issue_date,i.due_date FROM issue_books i "
        "JOIN books b ON b.id=i.book_id JOIN students s ON s.id=i.student_id "
        "WHERE i.status='issued' ORDER BY i.due_date LIMIT 8"
    )
    recent = cur.fetchall()
    cur.close()
    db.close()
    return render_template("dashboard.html", totals=totals, students=students, loans=loans, recent=recent)


@app.route("/student/dashboard")
@login_required
def student_dashboard():
    if session.get("role") != "student":
        return redirect(url_for("dashboard"))
    db = get_db()
    cur = db.cursor(dictionary=True)
    student_id = session.get("student_id")
    if not student_id:
        cur.execute("SELECT id FROM students WHERE email=(SELECT email FROM users WHERE id=%s)", (session["user_id"],))
        found = cur.fetchone()
        student_id = found["id"] if found else None
        session["student_id"] = student_id
    cur.execute("SELECT COUNT(*) total FROM issue_books WHERE student_id=%s AND status='issued'", (student_id,))
    active_loans = cur.fetchone()["total"]
    cur.execute("SELECT COUNT(*) total FROM issue_books WHERE student_id=%s AND status='returned'", (student_id,))
    returned = cur.fetchone()["total"]
    cur.execute("SELECT COALESCE(SUM(available),0) total FROM books")
    available = cur.fetchone()["total"]
    cur.execute(
        "SELECT i.id,b.title,i.issue_date,i.due_date,i.status "
        "FROM issue_books i JOIN books b ON b.id=i.book_id "
        "WHERE i.student_id=%s ORDER BY i.issue_date DESC LIMIT 10",
        (student_id,),
    )
    loans = cur.fetchall()
    cur.close()
    db.close()
    return render_template("student_dashboard.html", active_loans=active_loans, returned=returned,
                           available=available, loans=loans)


@app.route("/books", methods=["GET", "POST"])
@admin_required
def books():
    db = get_db()
    cur = db.cursor(dictionary=True)
    if request.method == "POST":
        action = request.form.get("action")
        book_id = request.form.get("id")
        if action == "delete":
            if not verify_admin_password(request.form.get("admin_password")):
                flash("Administrator password verification failed.", "error")
                security_log("admin_sensitive_action_denied", "book_delete")
                cur.close()
                db.close()
                return redirect(url_for("books"))
            cur.execute("SELECT COUNT(*) count FROM issue_books WHERE book_id=%s", (book_id,))
            if cur.fetchone()["count"]:
                flash("A book with issue history cannot be deleted.", "error")
            else:
                cur.execute("DELETE FROM books WHERE id=%s", (book_id,))
                db.commit()
                security_log("admin_book_deleted", f"book_id={book_id}", session.get("user_id"))
                flash("Book deleted.", "success")
        else:
            title = request.form.get("title", "").strip()
            author = request.form.get("author", "").strip()
            isbn = request.form.get("isbn", "").strip() or None
            category = request.form.get("category", "").strip()
            quantity = max(1, int(request.form.get("quantity", 1)))
            description = request.form.get("description", "").strip()
            if action == "update":
                cur.execute("SELECT quantity, available FROM books WHERE id=%s", (book_id,))
                old = cur.fetchone()
                issued = old["quantity"] - old["available"]
                if quantity < issued:
                    flash("Quantity cannot be less than currently issued copies.", "error")
                else:
                    cur.execute(
                        "UPDATE books SET title=%s,author=%s,isbn=%s,category=%s,quantity=%s,"
                        "available=%s,description=%s WHERE id=%s",
                        (title, author, isbn, category, quantity, quantity - issued, description, book_id),
                    )
                    db.commit()
                    security_log("admin_book_updated", f"book_id={book_id}", session.get("user_id"))
                    flash("Book updated.", "success")
            else:
                cur.execute(
                    "INSERT INTO books(title,author,isbn,category,quantity,available,description) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s)",
                    (title, author, isbn, category, quantity, quantity, description),
                )
                db.commit()
                security_log("admin_book_added", f"book_id={cur.lastrowid}", session.get("user_id"))
                flash("Book added.", "success")
    query = request.args.get("q", "").strip()
    if query:
        like = f"%{query}%"
        cur.execute(
            "SELECT * FROM books WHERE title LIKE %s OR author LIKE %s OR isbn LIKE %s "
            "OR category LIKE %s ORDER BY title", (like, like, like, like)
        )
    else:
        cur.execute("SELECT * FROM books ORDER BY title")
    rows = cur.fetchall()
    edit_book = None
    edit_id = request.args.get("edit")
    if edit_id:
        cur.execute("SELECT * FROM books WHERE id=%s", (edit_id,))
        edit_book = cur.fetchone()
    cur.close()
    db.close()
    return render_template("books.html", books=rows, query=query, edit_book=edit_book)


@app.route("/students", methods=["GET", "POST"])
@admin_required
def students():
    db = get_db()
    cur = db.cursor(dictionary=True)
    if request.method == "POST":
        action = request.form.get("action")
        student_id = request.form.get("id")
        if action == "delete":
            if not verify_admin_password(request.form.get("admin_password")):
                flash("Administrator password verification failed.", "error")
                security_log("admin_sensitive_action_denied", "student_delete")
                cur.close()
                db.close()
                return redirect(url_for("students"))
            cur.execute("SELECT COUNT(*) count FROM issue_books WHERE student_id=%s", (student_id,))
            if cur.fetchone()["count"]:
                flash("A student with issue history cannot be deleted.", "error")
            else:
                cur.execute("DELETE FROM students WHERE id=%s", (student_id,))
                db.commit()
                security_log("admin_student_deleted", f"student_id={student_id}", session.get("user_id"))
                flash("Student deleted.", "success")
        else:
            values = (
                request.form.get("name", "").strip(),
                request.form.get("student_number", "").strip(),
                request.form.get("email", "").strip() or None,
                request.form.get("phone", "").strip(),
            )
            if action == "update":
                cur.execute("UPDATE students SET name=%s,student_number=%s,email=%s,phone=%s WHERE id=%s", (*values, student_id))
            else:
                cur.execute("INSERT INTO students(name,student_number,email,phone) VALUES(%s,%s,%s,%s)", values)
            db.commit()
            flash("Student saved.", "success")
    cur.execute("SELECT * FROM students ORDER BY name")
    rows = cur.fetchall()
    edit_student = None
    edit_id = request.args.get("edit")
    if edit_id:
        cur.execute("SELECT * FROM students WHERE id=%s", (edit_id,))
        edit_student = cur.fetchone()
    cur.close()
    db.close()
    return render_template("students.html", students=rows, edit_student=edit_student)


def authenticated_student_id():
    if session.get("role") != "student":
        return None
    if session.get("student_id"):
        return session["student_id"]
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT student_id FROM users WHERE id=%s", (session.get("user_id"),))
    row = cur.fetchone()
    cur.close()
    db.close()
    if row:
        session["student_id"] = row["student_id"]
    return row["student_id"] if row else None


@app.route("/student/reservations", methods=["GET", "POST"])
@login_required
def student_reservations():
    if session.get("role") != "student":
        return redirect(url_for("dashboard"))
    student_id = authenticated_student_id()
    db = get_db()
    cur = db.cursor(dictionary=True)
    if request.method == "POST":
        book_id = request.form.get("book_id")
        cur.execute("SELECT available FROM books WHERE id=%s", (book_id,))
        book = cur.fetchone()
        if not book or book["available"] < 1:
            flash("This book is unavailable.", "error")
        else:
            cur.execute(
                "SELECT id FROM reservations WHERE student_id=%s AND book_id=%s "
                "AND status IN ('pending','approved')",
                (student_id, book_id),
            )
            if cur.fetchone():
                flash("You already have an active reservation for this book.", "error")
            else:
                cur.execute(
                    "INSERT INTO reservations(student_id,book_id,status) VALUES(%s,%s,'pending')",
                    (student_id, book_id),
                )
                db.commit()
                reservation_id = cur.lastrowid
                security_log("reservation_created", f"reservation_id={reservation_id}", session.get("user_id"))
                flash("Reservation request submitted.", "success")
    cur.execute("SELECT id,title,available FROM books WHERE available>0 ORDER BY title")
    available_books = cur.fetchall()
    cur.execute(
        "SELECT r.id,b.title,r.status,r.created_at FROM reservations r "
        "JOIN books b ON b.id=r.book_id WHERE r.student_id=%s ORDER BY r.created_at DESC",
        (student_id,),
    )
    reservations = cur.fetchall()
    cur.close()
    db.close()
    return render_template("student_reservations.html", available_books=available_books,
                           reservations=reservations)


@app.route("/student/reservations/<int:reservation_id>/cancel", methods=["POST"])
@login_required
def cancel_reservation(reservation_id):
    if session.get("role") != "student":
        return redirect(url_for("dashboard"))
    student_id = authenticated_student_id()
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT id,status FROM reservations WHERE id=%s AND student_id=%s", (reservation_id, student_id))
    reservation = cur.fetchone()
    if reservation and reservation["status"] == "pending":
        cur.execute("DELETE FROM reservations WHERE id=%s AND student_id=%s", (reservation_id, student_id))
        db.commit()
        security_log("reservation_cancelled", f"reservation_id={reservation_id}", session.get("user_id"))
        flash("Reservation cancelled.", "success")
    else:
        flash("Reservation not found or cannot be cancelled.", "error")
    cur.close()
    db.close()
    return redirect(url_for("student_reservations"))


@app.route("/student/profile", methods=["GET", "POST"])
@login_required
def student_profile():
    if session.get("role") != "student":
        return redirect(url_for("dashboard"))
    student_id = authenticated_student_id()
    db = get_db()
    cur = db.cursor(dictionary=True)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        if not (2 <= len(name) <= 150):
            flash("Enter a valid name.", "error")
        else:
            cur.execute("UPDATE students SET name=%s,phone=%s WHERE id=%s", (name, phone, student_id))
            cur.execute("UPDATE users SET name=%s WHERE id=%s", (name, session["user_id"]))
            db.commit()
            session["user_name"] = name
            security_log("profile_updated", "student_profile", session.get("user_id"))
            flash("Profile updated.", "success")
    cur.execute("SELECT id,name,student_number,email,phone FROM students WHERE id=%s", (student_id,))
    profile = cur.fetchone()
    cur.close()
    db.close()
    return render_template("student_profile.html", profile=profile)


@app.route("/admin/reservations")
@admin_required
def admin_reservations():
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute(
        "SELECT r.id,r.status,r.created_at,b.title,s.name,s.student_number "
        "FROM reservations r JOIN books b ON b.id=r.book_id JOIN students s ON s.id=r.student_id "
        "ORDER BY r.created_at DESC"
    )
    reservations = cur.fetchall()
    cur.close()
    db.close()
    return render_template("admin_reservations.html", reservations=reservations)


@app.route("/issue", methods=["GET", "POST"])
@admin_required
def issue():
    db = get_db()
    cur = db.cursor(dictionary=True)
    if request.method == "POST":
        book_id = request.form.get("book_id")
        student_id = request.form.get("student_id")
        due_date = request.form.get("due_date") or (date.today() + timedelta(days=14)).isoformat()
        cur.execute("SELECT available FROM books WHERE id=%s FOR UPDATE", (book_id,))
        book = cur.fetchone()
        if not book or book["available"] < 1:
            flash("This book is not available.", "error")
        else:
            cur.execute("UPDATE books SET available=available-1 WHERE id=%s", (book_id,))
            cur.execute(
                "INSERT INTO issue_books(book_id,student_id,issue_date,due_date,status) VALUES(%s,%s,CURDATE(),%s,'issued')",
                (book_id, student_id, due_date),
            )
            db.commit()
            security_log("book_issued", f"book_id={book_id} student_id={student_id}", session.get("user_id"))
            flash("Book issued successfully.", "success")
    cur.execute("SELECT id,title FROM books WHERE available>0 ORDER BY title")
    available_books = cur.fetchall()
    cur.execute("SELECT id,name,student_number FROM students ORDER BY name")
    students_rows = cur.fetchall()
    cur.execute(
        "SELECT i.id,b.title,s.name,i.issue_date,i.due_date FROM issue_books i "
        "JOIN books b ON b.id=i.book_id JOIN students s ON s.id=i.student_id "
        "WHERE i.status='issued' ORDER BY i.issue_date DESC"
    )
    loans = cur.fetchall()
    cur.close()
    db.close()
    return render_template("issue.html", available_books=available_books, students=students_rows, loans=loans)


@app.route("/returns", methods=["POST"])
@admin_required
def returns():
    issue_id = request.form.get("issue_id")
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT book_id FROM issue_books WHERE id=%s AND status='issued'", (issue_id,))
    loan = cur.fetchone()
    if not loan:
        flash("Active loan not found.", "error")
    else:
        cur.execute("UPDATE issue_books SET status='returned',returned_at=NOW() WHERE id=%s", (issue_id,))
        cur.execute("INSERT INTO return_books(issue_id,return_date) VALUES(%s,CURDATE())", (issue_id,))
        cur.execute("UPDATE books SET available=available+1 WHERE id=%s", (loan["book_id"],))
        db.commit()
        security_log("book_returned", f"issue_id={issue_id}", session.get("user_id"))
        flash("Book returned successfully.", "success")
    cur.close()
    db.close()
    return redirect(url_for("issue"))


@app.route("/available")
@login_required
def available():
    if session.get("role") == "student":
        template = "student_available.html"
    else:
        template = "available.html"
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT * FROM books WHERE available>0 ORDER BY title")
    rows = cur.fetchall()
    cur.close()
    db.close()
    return render_template(template, books=rows)


@app.route("/search")
@login_required
def search():
    template = "student_search.html" if session.get("role") == "student" else "search.html"
    query = request.args.get("q", "").strip()
    rows = []
    if query:
        db = get_db()
        cur = db.cursor(dictionary=True)
        like = f"%{query}%"
        cur.execute(
            "SELECT * FROM books WHERE title LIKE %s OR author LIKE %s OR isbn LIKE %s "
            "OR category LIKE %s ORDER BY title", (like, like, like, like)
        )
        rows = cur.fetchall()
        cur.close()
        db.close()
    return render_template(template, books=rows, query=query)


@app.route("/contact", methods=["GET", "POST"])
@login_required
def contact():
    if request.method == "POST":
        flash("Thank you. Your message has been received.", "success")
    return render_template("student_contact.html" if session.get("role") == "student" else "contact.html")


@app.errorhandler(mysql.connector.Error)
def database_error(error):
    app.logger.error("Database error: %s", error)
    flash("Database unavailable. Check MySQL settings and import database.sql.", "error")
    return redirect(url_for("login") if "user_id" not in session else url_for("dashboard"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=os.getenv("FLASK_DEBUG") == "1")
