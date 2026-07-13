"""
app.py - Main Flask Application for the SQL Injection Vulnerability Lab

This file runs the Flask development server and defines all routes, login authentication
logic (both vulnerable and secure), registration handles, dashboard, search query utilities,
and the administrator panel.

EDUCATIONAL DISCLAIMER:
- This application contains intentional security vulnerabilities (SQL Injection).
- It is designed exclusively for offline learning, classroom training, and security awareness.
- Never deploy this application to production or expose it to the public internet.
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
import os

# Import database initialization helper functions
from database import init_db, get_db_connection, DATABASE_FILE

app = Flask(__name__)

# A simple secret key used to sign session cookies.
# In production, this must be a strong random secret key.
app.secret_key = 'educational_secret_key_123_do_not_use_in_prod'

def verify_db_exists():
    """
    Checks if the SQLite database file exists. If it doesn't,
    it runs initialization to seed the database tables automatically.
    """
    if not os.path.exists(DATABASE_FILE):
        print(f"[*] Database file '{DATABASE_FILE}' not found. Initializing...")
        init_db(force_recreate=False)

@app.route('/')
def index():
    """
    Root route: Redirects logged-in users to the dashboard,
    and guests to the authentication login portal.
    """
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Handles authentication.
    GET: Renders the login UI.
    POST: Processes authentication requests using the selected mode (vulnerable or secure).
    """
    # Redirect if already authenticated
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        login_mode = request.form.get('login_mode', 'vulnerable')

        conn = get_db_connection()
        cursor = conn.cursor()
        user = None
        executed_query = ""

        if login_mode == 'vulnerable':
            # VULNERABLE IMPLEMENTATION (Raw String Concatenation)
            # Direct insertion of username and password variables into the SQL command template.
            # This allows attackers to close the quote structure and insert logical statements.
            executed_query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
            
            try:
                # Running raw command directly on the database
                cursor.execute(executed_query)
                user = cursor.fetchone()
            except sqlite3.Error as e:
                # Catch SQL errors (e.g. syntax errors due to unclosed quotes)
                # Displaying this to the user is key to demonstrating Error-Based SQL Injection.
                error_msg = f"<strong>Database SQLite OperationalError:</strong> {e}<br><br>" \
                            f"<strong>Query Executed:</strong> <code>{executed_query}</code>"
                flash(error_msg, 'error')
                conn.close()
                return render_template('login.html', mode='vulnerable')

        else:
            # SECURE IMPLEMENTATION (Parameterized Statement / Prepared Statement)
            # The database engine treats values in the tuple strictly as data values, not executable code.
            executed_query = "SELECT * FROM users WHERE username = ? AND password = ?"
            
            try:
                # Parameters are passed separately to be bound during execution
                cursor.execute(executed_query, (username, password))
                user = cursor.fetchone()
            except sqlite3.Error as e:
                flash(f"Database Error: {e}", 'error')
                conn.close()
                return render_template('login.html', mode='secure')

        conn.close()

        if user:
            # Log in successfully
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            flash(f"Successfully authenticated using <strong>{login_mode.capitalize()} Mode</strong>! Welcome back, {user['username']}.", 'success')
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid credentials. Try again.", 'error')
            return render_template('login.html', mode=login_mode)

    return render_template('login.html', mode='vulnerable')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """
    Handles user registration.
    Inserts a new user record securely to ensure students don't compromise registration.
    """
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        role = request.form.get('role', 'guest')
        secret = request.form.get('secret', '').strip()

        if not username or not password or not secret:
            flash("All registration fields are required.", 'error')
            return render_template('register.html')

        # Restrict direct registration of admin role to simulate escalation goals
        if role.lower() == 'admin':
            flash("Direct registration of administrator role is locked for security simulations.", 'error')
            return render_template('register.html')

        conn = get_db_connection()
        cursor = conn.cursor()

        # Check if username already exists
        cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
        if cursor.fetchone():
            flash("Username already exists in lab database.", 'error')
            conn.close()
            return render_template('register.html')

        # Insert new user with default avatar seed from dicebear APIs
        avatar_url = f"https://api.dicebear.com/7.x/bottts/svg?seed={username}"
        
        try:
            cursor.execute('''
                INSERT INTO users (username, password, role, secret, avatar_url)
                VALUES (?, ?, ?, ?, ?)
            ''', (username, password, role, secret, avatar_url))
            conn.commit()
            
            # Log the registration event in audit log
            cursor.execute("INSERT INTO system_logs (event, severity) VALUES (?, ?)", 
                           (f"New user registered: {username}", "INFO"))
            conn.commit()
            
            flash(f"Account <strong>{username}</strong> created successfully! Use the login form to authenticate.", 'success')
            conn.close()
            return redirect(url_for('login'))
        except sqlite3.Error as e:
            flash(f"Registration database exception: {e}", 'error')
            conn.close()

    return render_template('register.html')

@app.route('/dashboard', methods=['GET'])
def dashboard():
    """
    Displays the authenticated user dashboard.
    Includes an interactive search directory demonstrating SQL injection query leakages.
    """
    if 'user_id' not in session:
        flash("Authentication required to access dashboard.", 'error')
        return redirect(url_for('login'))

    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Retrieve user information safely
    cursor.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],))
    user = cursor.fetchone()

    search_query = request.args.get('q')
    search_mode = request.args.get('search_mode', 'vulnerable')
    search_results = None

    if search_query is not None:
        # User is running a directory lookup search
        if search_mode == 'vulnerable':
            # VULNERABLE SEARCH QUERY (String Formatting)
            # Vulnerable to UNION injections and logical bypasses
            executed_search_query = f"SELECT username, role, secret, avatar_url FROM users WHERE username LIKE '%{search_query}%'"
            
            try:
                cursor.execute(executed_search_query)
                # We fetch all rows and convert rows to dictionaries.
                # In UNION attacks, column keys might match another table (e.g. system_logs), 
                # so we dynamic key display them to reveal the hacked columns directly.
                search_results = [dict(row) for row in cursor.fetchall()]
            except sqlite3.Error as e:
                # Flash database error (e.g. union column count mismatch)
                flash(f"<strong>Search SQL Error:</strong> {e}<br>"
                      f"<strong>Query Executed:</strong> <code>{executed_search_query}</code>", 'error')
                search_results = []
        else:
            # SECURE SEARCH QUERY (Parameterized placeholders)
            # Safe from UNION queries as search input is escaped and searched inside LIKE parameter
            executed_search_query = "SELECT username, role, secret, avatar_url FROM users WHERE username LIKE ?"
            
            try:
                cursor.execute(executed_search_query, (f"%{search_query}%",))
                search_results = [dict(row) for row in cursor.fetchall()]
            except sqlite3.Error as e:
                flash(f"Search Query Error: {e}", 'error')
                search_results = []

    conn.close()
    return render_template('dashboard.html', 
                           user=user, 
                           search_results=search_results, 
                           search_query=search_query, 
                           search_mode=search_mode)

@app.route('/admin')
def admin():
    """
    Administrator Panel
    Requires user session 'role' to be 'admin'.
    Displays all system users (with passwords in plaintext) and security log history.
    """
    if 'user_id' not in session:
        flash("Authentication required.", 'error')
        return redirect(url_for('login'))

    # Check if role matches admin. Bypassing session validation can also be discussed,
    # but normally authenticating as the admin user populates session['role'] as 'admin'.
    if session.get('role') != 'admin':
        flash("⛔ <strong>Access Denied:</strong> Root admin privileges are required to view this panel.", 'danger')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    cursor = conn.cursor()

    # Query all credentials and logs to display on panel
    cursor.execute("SELECT id, username, password, role, secret, avatar_url FROM users")
    users = cursor.fetchall()

    cursor.execute("SELECT id, timestamp, event, severity FROM system_logs ORDER BY id DESC")
    logs = cursor.fetchall()

    conn.close()

    return render_template('admin.html', users=users, logs=logs)

@app.route('/explain')
def explain():
    """
    Educational Resource Page
    Explains SQL Injection concept, root cause, impact, and prepared statement prevention.
    """
    if 'user_id' not in session:
        flash("Authentication required to access educational guides.", 'error')
        return redirect(url_for('login'))
    return render_template('explain.html')

@app.route('/reset-db')
def reset_database():
    """
    Utility endpoint to drop all tables and seed fresh sample data.
    This lets users easily reset the state of the database and clean records.
    """
    try:
        init_db(force_recreate=True)
        flash("🔄 <strong>Database Reset Complete!</strong> All tables dropped, recreated, and loaded with sample data.", 'success')
    except Exception as e:
        flash(f"Error resetting database: {e}", 'error')
    
    # If user was logged in, log them out to clear cache sessions
    session.clear()
    return redirect(url_for('login'))

@app.route('/logout')
def logout():
    """
    Clears current Flask session elements and redirects to the login screen.
    """
    session.clear()
    flash("Successfully logged out of the vulnerability lab environment.", 'info')
    return redirect(url_for('login'))

if __name__ == '__main__':
    # Verify the database exists or create it before starting Flask dev server
    verify_db_exists()
    
    # Run the web server on localhost port 5000.
    # debug=True automatically reloads files on modifications and prints traceback in console.
    app.run(host='127.0.0.1', port=5000, debug=True)
