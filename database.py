"""
database.py - Database Initialization and Management Module

This file manages the SQLite database for the SQL Injection Vulnerability Lab.
It handles database connection establishment, schema creation, and seeding sample data.

EDUCATIONAL DISCLAIMER:
- This database stores passwords in plaintext. In a production environment,
  passwords must ALWAYS be hashed (e.g., using bcrypt, Argon2, or PBKDF2).
  Plaintext is used here strictly to keep SQL query bypasses and database contents
  transparent and easy to understand for beginners.
"""

import sqlite3
import os

# Define the database file path
DATABASE_FILE = 'vulnerable_lab.db'

def get_db_connection():
    """
    Establishes and returns a connection to the SQLite database.
    Row factory is set to sqlite3.Row so we can access columns by name.
    """
    conn = sqlite3.connect(DATABASE_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db(force_recreate=False):
    """
    Initializes the database schema and seeds sample user data.
    If force_recreate is True, it will drop the existing tables and start fresh.
    This is extremely helpful for students to reset the lab after experiments.
    """
    # If forced, remove database file if it exists
    if force_recreate and os.path.exists(DATABASE_FILE):
        try:
            os.remove(DATABASE_FILE)
            print("[*] Existing database file deleted for reset.")
        except Exception as e:
            print(f"Error resetting database file: {e}")

    conn = get_db_connection()
    cursor = conn.cursor()

    # Create the 'users' table
    # This table stores the user profile, credentials, role, and secrets.
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            secret TEXT NOT NULL,
            avatar_url TEXT
        )
    ''')

    # Create a 'system_logs' table
    # This can be used to show how UNION injections can leak data from other tables!
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS system_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            event TEXT NOT NULL,
            severity TEXT NOT NULL
        )
    ''')

    # Check if database is already populated
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        print("[*] Seeding sample users and logs into database...")

        # Seed sample users
        # 1. admin: Has the flag / main secret.
        # 2. alice_security: A security analyst user.
        # 3. bob_dev: A developer who likes vulnerable style.
        # 4. charlie_guest: A normal guest user.
        sample_users = [
            ('admin', 'SuperSecureAdmin2026!', 'admin', 'FLAG{sql_injection_master_bypass_983}', 'https://api.dicebear.com/7.x/bottts/svg?seed=admin'),
            ('alice_security', 'alicepass123', 'analyst', 'Secret Flag: Always use prepared statements to prevent SQL Injection!', 'https://api.dicebear.com/7.x/bottts/svg?seed=alice'),
            ('bob_dev', 'password321', 'developer', 'Developer Flag: I think raw string formatting in SQL is faster and easier.', 'https://api.dicebear.com/7.x/bottts/svg?seed=bob'),
            ('charlie_guest', 'charlie987', 'guest', 'Guest Flag: Just checking out this amazing cyber range.', 'https://api.dicebear.com/7.x/bottts/svg?seed=charlie')
        ]

        cursor.executemany('''
            INSERT INTO users (username, password, role, secret, avatar_url)
            VALUES (?, ?, ?, ?, ?)
        ''', sample_users)

        # Seed sample system logs
        sample_logs = [
            ("Database initialized successfully.", "INFO"),
            ("User Alice logged in securely.", "INFO"),
            ("Failed login attempt on user 'admin' from IP 192.168.1.5", "WARNING"),
            ("SQL Injection Lab Server online.", "INFO"),
            ("System backup completed.", "DEBUG")
        ]

        cursor.executemany('''
            INSERT INTO system_logs (event, severity)
            VALUES (?, ?)
        ''', sample_logs)

        conn.commit()
        print("[*] Seeding complete.")
    else:
        print("[*] Database already contains data. Skipping seeding.")

    conn.close()

if __name__ == '__main__':
    # Initialize database when run directly
    init_db(force_recreate=True)
