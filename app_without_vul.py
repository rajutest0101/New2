from flask import Flask, request, render_template, redirect, flash
from markupsafe import escape
import sqlite3
import os
import subprocess

app = Flask(__name__)
app.secret_key = "a_strong_random_secret_key"  # required for flash messages


# -----------------------------
# Secure DB helper function
# -----------------------------
def get_db_connection():
    conn = sqlite3.connect('test.db')
    conn.row_factory = sqlite3.Row
    return conn


# -----------------------------
# Routes
# -----------------------------
@app.route('/')
def home():
    return '''
    <h1>Welcome!</h1>
    <p><a href="/login">Login</a> | <a href="/signup">Sign Up</a></p>
    <p>Leave a comment: <a href="/comment">Comment Page</a></p>
    <p>Admin Page: <a href="/admin">Admin Command</a></p>
    '''


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = ''
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        try:
            conn = get_db_connection()
            c = conn.cursor()
            # ✅ Use parameterized query to prevent SQL Injection
            c.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
            user = c.fetchone()
            conn.close()

            if user:
                return f"<h2>Login successful. Welcome, {escape(username)}!</h2>"
            else:
                error = "Invalid credentials."
        except Exception as e:
            error = f"Database error: {escape(str(e))}"

    return render_template('login.html', error=error)


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    error = ''
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        try:
            conn = get_db_connection()
            c = conn.cursor()
            # ✅ Check for duplicates first
            c.execute("SELECT username FROM users WHERE username=?", (username,))
            if c.fetchone():
                error = "Username already exists."
            else:
                # ✅ Use parameterized query
                c.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
                conn.commit()
                conn.close()
                flash("Signup successful. Please log in.")
                return redirect('/login')
        except Exception as e:
            error = f"Signup error: {escape(str(e))}"

    return render_template('signup.html', error=error)


@app.route('/comment', methods=['GET', 'POST'])
def comment():
    message = ''
    if request.method == 'POST':
        comment_text = request.form.get('comment', '')

        # ✅ Escape to prevent XSS
        safe_comment = escape(comment_text)

        message = f"Comment received: {safe_comment}"

        # ✅ Save safely to file
        with open('comments.txt', 'a', encoding='utf-8') as f:
            f.write(safe_comment + '\n')

        return render_template('comment.html', message=message)

    return render_template('comment.html', message=message)


@app.route('/admin', methods=['GET', 'POST'])
def admin_rce():
    output = ""
    if request.method == 'POST':
        cmd = request.form.get('cmd', '')

        # ✅ Only allow safe commands (whitelist)
        ALLOWED_COMMANDS = ['whoami', 'date', 'uptime']  # you can expand this list

        if cmd not in ALLOWED_COMMANDS:
            output = "Command not allowed."
        else:
            try:
                # ✅ Use subprocess securely (no shell=True)
                result = subprocess.run([cmd], capture_output=True, text=True, check=True)
                output = f"Output:<pre>{escape(result.stdout)}</pre>"
            except subprocess.CalledProcessError as e:
                output = f"Command error: {escape(str(e))}"

    return render_template('admin.html', output=output)


# -----------------------------
# Main
# -----------------------------
if __name__ == '__main__':
    app.run(debug=False)  # ✅ Debug off in production

