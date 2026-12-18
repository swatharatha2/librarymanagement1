# Northstar Library Management System

A complete responsive Flask, HTML, CSS, JavaScript, and MySQL library management application.

## Features

- User registration and login
- Dashboard statistics
- Add, update, and delete books
- Student management
- Book issue and return workflows
- Catalog search and available-books view
- Contact page
- Sample MySQL data

## Project structure

```text
LibraryManagementSystem/
├── app.py                 # Flask routes and MySQL integration
├── database.sql           # Database schema and sample data
├── requirements.txt       # Python dependencies
├── templates/             # Separate HTML/Jinja templates
├── static/css/style.css   # Shared responsive CSS
└── static/js/app.js       # Browser navigation behavior
```

## Installation

1. Install Python 3.10+ and MySQL 8/MariaDB.
2. Open a terminal in this folder.
3. Create and activate a virtual environment:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

4. Install dependencies:

   ```powershell
   py -m pip install -r requirements.txt
   ```

5. Import the database. In MySQL Workbench, open `database.sql` and execute it, or run:

   ```powershell
   mysql -u root -p < database.sql
   ```

6. Configure MySQL with environment variables if needed (PowerShell):

   ```powershell
   $env:DB_HOST="127.0.0.1"
   $env:DB_PORT="3306"
   $env:DB_USER="root"
   $env:DB_PASSWORD="your_mysql_password"
   $env:DB_NAME="library_management"
   $env:SECRET_KEY="a-long-random-value"
   $env:COOKIE_SECURE="0" # use "1" only behind HTTPS
   ```

For production, set `COOKIE_SECURE=1`, terminate TLS with a trusted certificate/reverse proxy,
and set `SECRET_KEY` to a persistent random value (32+ random bytes).

7. Run the server:

   ```powershell
   py app.py
   ```

8. Visit `http://127.0.0.1:5000`.

## Test login

- Email: `admin@library.local`
- Password: `admin123`

You can also create another account through the Registration page.

## Frontend/backend connection

Browser requests are sent to Flask routes in `app.py`. Jinja templates in `templates/` render responses and HTML forms post to those routes. Flask uses `mysql-connector-python` and the `DB_*` environment variables to open MySQL connections. Static CSS and JavaScript are served from `static/`.

## Database update

The provided SQL creates `users`, `books`, `students`, `issue_books`, `return_books`,
`reservations`, and `security_logs`, plus sample records. For a clean reset, drop
`library_management` in MySQL and execute `database.sql` again.

## Security upgrade

- Werkzeug password hashing and 12-character strong-password registration checks.
- Flask-WTF CSRF protection for POST forms, HttpOnly/SameSite session cookies.
- Session fixation prevention and inactivity expiration.
- Login attempt throttling and security event logging.
- Backend role checks and session-derived student identity checks.
- Database credentials from environment variables and parameterized SQL.
- Security headers including CSP, frame denial and optional HSTS.
- Sensitive delete operations require administrator password verification.

Production HTTPS is required for `COOKIE_SECURE=1`. CORS is not enabled.