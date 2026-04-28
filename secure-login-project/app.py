import sqlite3
from flask import Flask, render_template, request, redirect, session
import bcrypt, time, pyotp, qrcode

app = Flask(__name__)
app.secret_key = "secret123"

# ---------------- DATABASE ----------------
def init_db():
    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        password TEXT,
        totp_secret TEXT,
        failed_attempts INTEGER DEFAULT 0,
        locked_until REAL DEFAULT 0
    )''')
    
    conn.commit()
    conn.close()

init_db()

# ---------------- REGISTER ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        secret = pyotp.random_base32()

        conn = sqlite3.connect("users.db")
        c = conn.cursor()
        c.execute("INSERT INTO users (username, password, totp_secret) VALUES (?, ?, ?)",
                  (username, hashed, str(secret)))
        conn.commit()
        conn.close()

        totp = pyotp.TOTP(secret)
        uri = totp.provisioning_uri(username, issuer_name="SecureApp")

        img = qrcode.make(uri)
        img.save("static/qrcode.png")

        return f"""
        <h2>Registered Successfully!</h2>
        <p>Scan this QR code using Google Authenticator:</p>
        <img src="/static/qrcode.png">
        <br><br>
        <a href="/login">Go to Login</a>
        """

    return render_template("register.html")

# ---------------- LOGIN (NO RATE LIMIT) ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect("users.db")
        c = conn.cursor()
        c.execute("SELECT password, totp_secret, failed_attempts, locked_until FROM users WHERE username=?", (username,))
        user = c.fetchone()

        if user:
            stored_hash, secret, attempts, locked_until = user

            # ❌ RATE LIMIT DISABLED
            # if time.time() < locked_until:
            #     return "Account locked. Try again later."

            if bcrypt.checkpw(password.encode(), stored_hash):
                session['user'] = username
                session['secret'] = secret

                # ❌ reset attempts removed
                # c.execute("UPDATE users SET failed_attempts=0 WHERE username=?", (username,))
                # conn.commit()

                return redirect('/otp')
            else:
                # ❌ RATE LIMIT DISABLED
                # attempts += 1
                # if attempts >= 5:
                #     lock_time = time.time() + 60
                #     c.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE username=?",
                #               (attempts, lock_time, username))
                # else:
                #     c.execute("UPDATE users SET failed_attempts=? WHERE username=?",
                #               (attempts, username))
                # conn.commit()

                return "Invalid password"

        return "User not found"

    return render_template("login.html")

# ---------------- OTP ----------------
@app.route('/otp', methods=['GET', 'POST'])
def otp():
    if request.method == 'POST':
        user_otp = request.form['otp']
        secret = session.get('secret')

        if not secret:
            return "Session expired. Login again."

        totp = pyotp.TOTP(secret)

        if totp.verify(user_otp, valid_window=1):
            return redirect('/dashboard')
        else:
            return "Invalid OTP"

    return render_template("otp.html")

# ---------------- DASHBOARD ----------------
@app.route('/dashboard')
def dashboard():
    if 'user' in session:
        return "Welcome " + session['user']
    return redirect('/login')

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)