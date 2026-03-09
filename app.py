from flask import Flask, render_template, request, redirect, url_for, session
import pickle
import numpy as np
import os
import sqlite3
import datetime
from flask_bcrypt import Bcrypt
from androguard.misc import AnalyzeAPK

app = Flask(__name__)
app.secret_key = "supersecretkey"

app.config['MAX_CONTENT_LENGTH'] = 20 * 1024 * 1024

# 🔒 Handle large file upload error (413)
@app.errorhandler(413)
def too_large(e):
    return render_template("scan.html",
                           error="File too large. Maximum size is 20MB."), 200

bcrypt = Bcrypt(app)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

rf_model = pickle.load(open("rf_model.pkl", "rb"))

top_features = [
    'ACCESS_NETWORK_STATE','READ_SMS','PROCESS_INCOMING_CALLS',
    'WRITE_EXTERNAL_STORAGE','INTERNET','READ_PHONE_STATE',
    'ACCESS_FINE_LOCATION','RECEIVE_BOOT_COMPLETED',
    'SEND_SMS','ACCESS_COARSE_LOCATION','CALL_PHONE',
    'WAKE_LOCK','READ_CONTACTS','VIBRATE','READ_EXTERNAL_STORAGE'
]

# ================= DATABASE =================
def init_db():
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT DEFAULT 'user',
            failed_attempts INTEGER DEFAULT 0,
            lock_until TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            filename TEXT,
            risk_score INTEGER,
            threat_level TEXT,
            ip_address TEXT,
            timestamp TEXT
        )
    """)

    conn.commit()
    conn.close()

init_db()

# ================= ROOT =================
@app.route("/")
def home():
    return redirect(url_for("login"))

# ================= SIGNUP =================
@app.route("/signup", methods=["GET","POST"])
def signup():
    if request.method == "POST":
        username = request.form["username"]
        password = bcrypt.generate_password_hash(
            request.form["password"]).decode("utf-8")

        conn = sqlite3.connect("database.db")
        c = conn.cursor()

        c.execute("SELECT COUNT(*) FROM users")
        role = "admin" if c.fetchone()[0] == 0 else "user"

        try:
            c.execute("INSERT INTO users (username,password,role) VALUES (?,?,?)",
                      (username,password,role))
            conn.commit()
        except:
            conn.close()
            return "Username already exists!"

        conn.close()
        return redirect(url_for("login", success="Account created successfully. Please login."))

    return render_template("signup.html")

# ================= LOGIN =================
@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        conn.row_factory = sqlite3.Row
        c = conn.cursor()

        c.execute("SELECT * FROM users WHERE username=?", (username,))
        user = c.fetchone()

        if not user:
            conn.close()
            return render_template("login.html", error="Invalid username or password")

        # 🔒 Check Lock
        if user["lock_until"]:
            lock_time = datetime.datetime.fromisoformat(user["lock_until"])
            if datetime.datetime.now() < lock_time:
                conn.close()
                return render_template("login.html", error="Account locked. Try again later.")

        if bcrypt.check_password_hash(user["password"], password):
            # Reset failed attempts
            c.execute("""
                UPDATE users
                SET failed_attempts=0, lock_until=NULL
                WHERE username=?
            """, (username,))
            conn.commit()

            session["user"] = username
            session["role"] = user["role"]
            conn.close()
            return redirect(url_for("dashboard"))

        else:
            failed = user["failed_attempts"] + 1

            if failed >= 5:
                lock_until = datetime.datetime.now() + datetime.timedelta(minutes=2)
                c.execute("""
                    UPDATE users
                    SET failed_attempts=?, lock_until=?
                    WHERE username=?
                """, (failed, lock_until.isoformat(), username))
            else:
                c.execute("""
                    UPDATE users
                    SET failed_attempts=?
                    WHERE username=?
                """, (failed, username))

            conn.commit()
            conn.close()
            return render_template("login.html", error="Invalid username or password")

    success = request.args.get("success")
    return render_template("login.html", success=success)

# ================= DASHBOARD =================
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM logs WHERE username=?",(session["user"],))
    total_scans = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM logs WHERE username=? AND threat_level='HIGH'",(session["user"],))
    malware_count = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM logs WHERE username=? AND threat_level='LOW'",(session["user"],))
    benign_count = c.fetchone()[0]

    conn.close()

    return render_template("dashboard.html",
                           total_scans=total_scans,
                           malware_count=malware_count,
                           benign_count=benign_count)

# ================= SCAN =================
@app.route("/scan", methods=["GET","POST"])
def scan():
    if "user" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":

        file = request.files.get("apkfile")

        # 🔒 File presence check
        if not file or file.filename == "":
            return render_template("scan.html", error="Please select an APK file.")

        # 🔒 File extension check
        if not file.filename.lower().endswith(".apk"):
            return render_template("scan.html", error="Only APK files are allowed.")

        # 🔒 File size validation (20MB)
        file.seek(0, os.SEEK_END)
        size = file.tell()
        file.seek(0)

        if size > 20 * 1024 * 1024:
            return render_template("scan.html", error="File too large. Maximum size is 20MB.")

        # 🔒 Secure filename
        from werkzeug.utils import secure_filename
        filename = secure_filename(file.filename)

        filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        file.save(filepath)

        # 🔍 Static Analysis
        a, d, dx = AnalyzeAPK(filepath)
        extracted_permissions = a.get_permissions()
        
        # Permission risk groups
        high_perm = ["READ_SMS","SEND_SMS","CALL_PHONE","READ_CONTACTS","PROCESS_INCOMING_CALLS"]
        medium_perm = ["INTERNET","ACCESS_FINE_LOCATION","READ_PHONE_STATE","WRITE_EXTERNAL_STORAGE"]
        low_perm = ["VIBRATE","WAKE_LOCK"]

        high_count = 0
        medium_count = 0
        low_count = 0

        for perm in extracted_permissions:
            if any(h in perm for h in high_perm):
                high_count += 1
            elif any(m in perm for m in medium_perm):
                medium_count += 1
            else:
                low_count += 1

        # -------- Feature Vector --------
        input_values = [
            1 if any(f in p for p in extracted_permissions) else 0
            for f in top_features
        ]

        input_array = np.array(input_values).reshape(1, -1)

        prediction = rf_model.predict(input_array)
        probability = rf_model.predict_proba(input_array)[0][1]
        risk_score = int(probability * 100)

        # ---------------- Balanced Risk Score ----------------
        risk_score = 0

        risk_score += high_count * 30
        risk_score += medium_count * 15
        risk_score += low_count * 5

        risk_score = min(risk_score, 100)

        # ---------------- Threat Decision ----------------
        if risk_score >= 70:
            threat_level = "HIGH"
            result = "Malware"

        elif risk_score >= 40:
            threat_level = "MEDIUM"
            result = "Suspicious"

        else:
            threat_level = "LOW"
            result = "Benign"

        result = "Malware" if prediction[0] == 1 else "Benign"

        # -------- Permission Categorization --------
        high_risk = ['READ_SMS','SEND_SMS','CALL_PHONE','READ_CONTACTS']
        medium_risk = ['INTERNET','ACCESS_FINE_LOCATION','READ_PHONE_STATE']

        categorized = {"high": [], "medium": [], "low": []}

        for perm in extracted_permissions:
            if any(hr in perm for hr in high_risk):
                categorized["high"].append(perm)
            elif any(mr in perm for mr in medium_risk):
                categorized["medium"].append(perm)
            else:
                categorized["low"].append(perm)

        # -------- Threat Explanation Dictionary --------
        permission_explanations = {
            "READ_SMS": "App can read your SMS including OTP and private messages.",
            "SEND_SMS": "App can send SMS without your knowledge (possible fraud).",
            "CALL_PHONE": "App can initiate calls without user confirmation.",
            "READ_CONTACTS": "App can access and steal your contact list.",
            "ACCESS_FINE_LOCATION": "App can track your exact real-time location.",
            "READ_PHONE_STATE": "App can access device ID and phone state.",
            "INTERNET": "App can send collected data to remote servers.",
            "WRITE_EXTERNAL_STORAGE": "App can modify files in device storage."
        }

        threat_reasons = []
        for perm in extracted_permissions:
            for key in permission_explanations:
                if key in perm:
                    threat_reasons.append(permission_explanations[key])

        # Remove duplicates
        threat_reasons = list(set(threat_reasons))

        # -------- Suggestions --------
        suggestion = [
            "Avoid installing apps from unknown sources.",
            "Revoke unnecessary permissions from device settings.",
            "Keep your apps updated to latest versions.",
            "Use antivirus or Play Protect regularly."
        ]

        # -------- Log to Database --------
        conn = sqlite3.connect("database.db")
        c = conn.cursor()
        c.execute("""
            INSERT INTO logs (username,filename,risk_score,
            threat_level,ip_address,timestamp)
            VALUES (?,?,?,?,?,?)
        """, (
            session["user"],
            file.filename,
            risk_score,
            threat_level,
            request.remote_addr,
            str(datetime.datetime.now())
        ))
        conn.commit()
        conn.close()

        return render_template("result.html",
                               result=result,
                               risk_score=risk_score,
                               threat_level=threat_level,
                               permissions=extracted_permissions,
                               categorized_permissions=categorized,
                               threat_reasons=threat_reasons,
                               before_features=120,
                               after_features=len(top_features),
                               removed_features=120-len(top_features),
                               filename=file.filename,
                               suggestion=suggestion)

    return render_template("scan.html")

# ================= HISTORY =================
@app.route("/history")
def history():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    c.execute("""
        SELECT filename, risk_score, threat_level,
               ip_address, timestamp
        FROM logs
        WHERE username=?
        ORDER BY id DESC
    """, (session["user"],))

    scans = c.fetchall()
    conn.close()

    return render_template("history.html", scans=scans)

# ================= ADMIN =================
@app.route("/admin")
def admin():
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    # 📊 Total Users
    c.execute("SELECT COUNT(*) FROM users")
    total_users = c.fetchone()[0]

    # 📊 Total Scans
    c.execute("SELECT COUNT(*) FROM logs")
    total_scans = c.fetchone()[0]

    # 🚨 High Risk Scans
    c.execute("SELECT COUNT(*) FROM logs WHERE threat_level='HIGH'")
    high_risk = c.fetchone()[0]

    # 👥 Users List
    c.execute("SELECT id, username, role FROM users")
    users = c.fetchall()

    conn.close()

    return render_template("admin.html",
                           users=users,
                           total_users=total_users,
                           total_scans=total_scans,
                           high_risk=high_risk)
    
# ================= ADMIN ACTION =================
@app.route("/admin/action/<int:user_id>/<action>")
def admin_action(user_id, action):

    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    # Get target user
    c.execute("SELECT * FROM users WHERE id=?", (user_id,))
    target_user = c.fetchone()

    if not target_user:
        conn.close()
        return redirect(url_for("admin"))

    # ❌ Prevent admin deleting themselves
    if action == "delete":
        if target_user["username"] == session.get("user"):
            conn.close()
            return redirect(url_for("admin"))

        # ❌ Prevent deleting last admin
        if target_user["role"] == "admin":
            c.execute("SELECT COUNT(*) FROM users WHERE role='admin'")
            admin_count = c.fetchone()[0]
            if admin_count <= 1:
                conn.close()
                return redirect(url_for("admin"))

        c.execute("DELETE FROM users WHERE id=?", (user_id,))

    elif action == "promote":
        c.execute("UPDATE users SET role='admin' WHERE id=?", (user_id,))

    elif action == "unlock":
        c.execute("""
            UPDATE users
            SET failed_attempts=0, lock_until=NULL
            WHERE id=?
        """, (user_id,))

    else:
        conn.close()
        return redirect(url_for("admin"))

    conn.commit()
    conn.close()

    return redirect(url_for("admin"))

# ================= LOGOUT =================
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ================= MONITOR =================
@app.route("/monitor")
def monitor():
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    # ================= BASIC STATS =================
    c.execute("SELECT COUNT(*) FROM users")
    total_users = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM logs")
    total_scans = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM logs WHERE threat_level='HIGH'")
    high_count = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM logs WHERE threat_level='MEDIUM'")
    medium_count = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM logs WHERE threat_level='LOW'")
    low_count = c.fetchone()[0]

    # ================= TODAY SCANS =================
    today_date = datetime.date.today().strftime("%Y-%m-%d")
    c.execute("""
        SELECT COUNT(*) FROM logs
        WHERE timestamp LIKE ?
    """, (today_date + "%",))
    today_scans = c.fetchone()[0]

    # ================= SECURITY ALERTS =================
    c.execute("""
        SELECT username, failed_attempts
        FROM users
        WHERE failed_attempts >= 3
    """)
    suspicious_users = c.fetchall()

    c.execute("""
        SELECT username
        FROM users
        WHERE lock_until IS NOT NULL
    """)
    locked_accounts = c.fetchall()

    # ================= RECENT ACTIVITY =================
    c.execute("""
        SELECT username, filename, threat_level, timestamp
        FROM logs
        ORDER BY id DESC
        LIMIT 10
    """)
    recent_logs = c.fetchall()

    # ================= 7-DAY TREND =================
    trend_labels = []
    trend_values = []

    for i in range(6, -1, -1):
        day = datetime.date.today() - datetime.timedelta(days=i)
        formatted_day = day.strftime("%Y-%m-%d")

        trend_labels.append(day.strftime("%d-%b"))

        c.execute("""
            SELECT COUNT(*) FROM logs
            WHERE timestamp LIKE ?
        """, (formatted_day + "%",))

        trend_values.append(c.fetchone()[0])

    conn.close()

    return render_template(
        "monitor.html",
        total_users=total_users,
        total_scans=total_scans,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        today_scans=today_scans,
        suspicious_users=suspicious_users,
        locked_accounts=locked_accounts,
        recent_logs=recent_logs,
        trend_labels=trend_labels,
        trend_values=trend_values
    )

if __name__ == "__main__":
    app.run()