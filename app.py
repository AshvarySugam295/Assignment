from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os
import re

app = Flask(__name__)

# ── Secret key from environment variable (fallback to random bytes) ──
app.secret_key = os.environ.get('SECRET_KEY', os.urandom(24))


# ── Email format validator ──
def is_valid_email(email):
    pattern = r'^[\w\.-]+@[\w\.-]+\.\w{2,}$'
    return re.match(pattern, email) is not None


# ── Get DB connection ──
def get_db():
    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row  # Allows column access by name
    return conn


# ── Create database and table ──
def init_db():
    try:
        conn = get_db()
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                name     TEXT NOT NULL,
                email    TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        ''')
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Database initialization error: {e}")


# ── Initialize DB when app starts (works with Gunicorn too) ──
with app.app_context():
    init_db()


# ── Home Page ──
@app.route('/')
def home():
    return render_template('home.html')


# ── Register Page ──
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':

        name             = request.form.get('name', '').strip()
        email            = request.form.get('email', '').strip().lower()
        password         = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # ── Validation ──
        if not name:
            flash('Name is required.', 'danger')
            return render_template('register.html')

        if not email:
            flash('Email is required.', 'danger')
            return render_template('register.html')

        if not is_valid_email(email):
            flash('Please enter a valid email address.', 'danger')
            return render_template('register.html')

        if not password:
            flash('Password is required.', 'danger')
            return render_template('register.html')

        if len(password) < 6:
            flash('Password must be at least 6 characters.', 'danger')
            return render_template('register.html')

        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('register.html')

        # ── Check if email already exists ──
        try:
            conn = get_db()
            user = conn.execute(
                'SELECT id FROM users WHERE email = ?', (email,)
            ).fetchone()

            if user:
                flash('This email is already registered. Please login.', 'danger')
                conn.close()
                return render_template('register.html')

            # ── Save user ──
            hashed_password = generate_password_hash(password)
            conn.execute(
                'INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
                (name, email, hashed_password)
            )
            conn.commit()
            conn.close()

        except sqlite3.Error as e:
            flash('A database error occurred. Please try again.', 'danger')
            print(f"DB error: {e}")
            return render_template('register.html')

        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


# ── Login Page ──
@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_name' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':

        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if not email or not password:
            flash('Email and password are required.', 'danger')
            return render_template('login.html')

        try:
            conn = get_db()
            user = conn.execute(
                'SELECT * FROM users WHERE email = ?', (email,)
            ).fetchone()
            conn.close()
        except sqlite3.Error as e:
            flash('A database error occurred. Please try again.', 'danger')
            print(f"DB error: {e}")
            return render_template('login.html')

        if user and check_password_hash(user['password'], password):
            session['user_name'] = user['name']
            session['user_id']   = user['id']
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Wrong email or password.', 'danger')
            return render_template('login.html')

    return render_template('login.html')


# ── Dashboard Page ──
@app.route('/dashboard')
def dashboard():
    if 'user_name' not in session:
        flash('Please login first.', 'warning')
        return redirect(url_for('login'))
    return render_template('dashboard.html')


# ── Logout ──
@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# ── Run the app ──
if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', 'False') == 'True'
    app.run(debug=debug_mode)