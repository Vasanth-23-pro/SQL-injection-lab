# SQL Injection (SQLi) Vulnerability Lab

An interactive, educational local web application built using **Python Flask** and **SQLite** to demonstrate the mechanics, exploitation, and prevention of SQL Injection vulnerabilities.

The application features a modern responsive dark cybersecurity theme (neon colors, glassmorphic cards, custom code blocks) and real-time SQL execution query previews that update as you type.

---

> [!WARNING]
> **EDUCATIONAL USE ONLY**  
> This project contains intentional security vulnerabilities (specifically SQL Injection). It is built strictly for local testing, classroom instruction, and educational demonstrations. **Never deploy this application to production or expose it to the public internet.**

---

## Features
1. **Interactive Authentication Portal**:
   - **Vulnerable Login**: Uses raw string formatting to construct SQL queries (`SELECT * FROM users WHERE username = '{username}' ...`), allowing query bypasses and database syntax crashes.
   - **Secure Login**: Implements parameterized queries (prepared statements) to escape inputs.
   - **SQL Live Preview**: Displays the exact query structure being executed on the database backend in real-time as you type.
2. **User Dashboard & Search Utility**:
   - Displays logged-in user profile, security roles, and user secrets.
   - Includes a user search feature toggleable between **Vulnerable** (UNION SQL Injection path) and **Secure** (parameterized query path) modes.
3. **Administrator Control Panel**:
   - Lists all credentials in plaintext.
   - Shows active database system logs (audit log events).
   - Reveals the CTF flags indicating root lab bypass.
4. **Lab reset utility**: An easy-to-use database reset button in the footer to restore default users and clear custom database state.

---

## Installation & Setup

### Prerequisites
- **Python 3.8 or higher** installed on your operating system.
- **pip** (Python package installer).

### Step-by-Step Guide
1. Navigate to the project directory:
   ```bash
   cd C:\Users\DELL\.gemini\antigravity\scratch\sql_injection_lab
   ```
2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Start the Flask application:
   ```bash
   python app.py
   ```
4. Open your browser and navigate to:
   ```
   http://127.0.0.1:5000
   ```

---

## Guided Lab Exercises

### Exercise 1: Authentication Bypass (SQL Injection)
- **Goal**: Log in as the administrator user without knowing their password.
- **Method**:
  1. Open the login page (`http://127.0.0.1:5000/login`).
  2. Select the **Vulnerable Implementation** tab.
  3. Enter the following in the **Username** field:
     ```sql
     admin' OR '1'='1
     ```
  4. Enter any random string in the **Password** field.
  5. Watch the **Active Backend SQL Execution** card below the form. Notice how the query is transformed into:
     ```sql
     SELECT * FROM users WHERE username = 'admin' OR '1'='1' AND password = 'xxx';
     ```
  6. Click **Execute Vulnerable Login Query**. You will bypass authentication and log in as `admin`.
  7. Repeat the process under the **Secure Implementation** tab. Observe how the query uses placeholders (`?`) and safely rejects the bypass.

### Exercise 2: Data Exfiltration via UNION SQL Injection
- **Goal**: Access sensitive database logs belonging to the system administration audit tables from a normal guest account.
- **Method**:
  1. Log in as a normal user (e.g., username: `alice_security`, password: `alicepass123`).
  2. Scroll to the **User Search Directory** on the dashboard.
  3. Select **Vulnerable Search** mode.
  4. Paste the following payload into the search bar:
     ```sql
     alice%' UNION SELECT id, timestamp, event, severity FROM system_logs --
     ```
  5. Click **Search**.
  6. Scroll down to the **Query Results Card**. You will see the entire contents of the `system_logs` table returned in the grid alongside or instead of normal user profiles!
  7. Try doing the same under the **Secure Search** mode. Parameterization prevents the statement from being interpreted as a SQL command, returning zero results safely.

### Exercise 3: Triggering SQL Errors (Error-Based SQL Injection)
- **Goal**: Cause a database execution error to confirm a database exists and deduce its SQL flavor.
- **Method**:
  1. Go to the login page.
  2. Choose **Vulnerable Implementation**.
  3. Enter a single quote (`'`) in the **Username** field and press submit.
  4. A red warning banner will display containing the database trace:
     `Database SQLite OperationalError: near "AND": syntax error`
     This error tells an attacker that the query is unsanitized and is running under a SQLite interpreter.

---

## Seeded Credentials (For Lab Testing)

| Username | Password | Role | Secret Flag |
| :--- | :--- | :--- | :--- |
| `admin` | `SuperSecureAdmin2026!` | admin | `FLAG{sql_injection_master_bypass_983}` |
| `alice_security` | `alicepass123` | analyst | `Secret Flag: Always use prepared statements...` |
| `bob_dev` | `password321` | developer | `Developer Flag: I think raw string formatting...` |
| `charlie_guest` | `charlie987` | guest | `Guest Flag: Just checking out this cyber range.` |
