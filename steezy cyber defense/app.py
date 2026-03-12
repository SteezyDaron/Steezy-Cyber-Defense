from flask import Flask, render_template, request, redirect, session, jsonify
import sqlite3
import socket
import datetime
import random
import re
import requests
import nmap

app = Flask(__name__)
app.secret_key = "cybersecretkey"

# ---------------- DATABASE ---------------- #
def init_db():
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    # Scans table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT,
        ip TEXT,
        ports TEXT,
        risk TEXT,
        server TEXT,
        date TEXT
    )
    """)

    # Users table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        password TEXT
    )
    """)
    cursor.execute("INSERT OR IGNORE INTO users VALUES (1,'admin','admin123')")

    conn.commit()
    conn.close()

init_db()

# ---------------- HOME ---------------- #
@app.route("/")
def home():
    return render_template("index.html")

# ---------------- LOGIN ---------------- #
@app.route("/login", methods=["GET","POST"])
def login():
    error=""
    if request.method=="POST":
        username=request.form["username"]
        password=request.form["password"]

        conn=sqlite3.connect("database.db")
        cursor=conn.cursor()
        cursor.execute(
            "SELECT * FROM users WHERE username=? AND password=?",
            (username,password)
        )
        user=cursor.fetchone()
        conn.close()

        if user:
            session["user"]=username
            return redirect("/dashboard")
        else:
            error="Invalid login"
    return render_template("login.html",error=error)

# ---------------- LOGOUT ---------------- #
@app.route("/logout")
def logout():
    session.pop("user",None)
    return redirect("/")

# ---------------- SCANNER ---------------- #
@app.route("/scanner", methods=["GET","POST"])
def scanner():
    result=""
    if request.method=="POST":
        target=request.form["target"]
        try:
            ip=socket.gethostbyname(target)

            # Nmap Scan
            nm=nmap.PortScanner()
            nm.scan(ip,"1-1024")
            open_ports=[]
            if ip in nm.all_hosts():
                for port in nm[ip]["tcp"]:
                    if nm[ip]["tcp"][port]["state"]=="open":
                        open_ports.append(f"{port} - {nm[ip]['tcp'][port]['name']}")
            ports=", ".join(open_ports)
            risk="Low"

            # Security header check
            server=""
            try:
                r=requests.get("http://"+target)
                headers=r.headers
                server=headers.get("Server","Unknown")
                if "X-Frame-Options" not in headers:
                    risk="Medium"
            except:
                pass

            if len(open_ports)>5:
                risk="High"

            # Store scan
            conn=sqlite3.connect("database.db")
            cursor=conn.cursor()
            cursor.execute(
                "INSERT INTO scans(target,ip,ports,risk,server,date) VALUES(?,?,?,?,?,?)",
                (target,ip,ports,risk,server,str(datetime.datetime.now()))
            )
            conn.commit()
            conn.close()

            result=f"Target: {target}\nIP: {ip}\nServer: {server}\nOpen Ports: {ports}\nRisk Level: {risk}"
        except:
            result="Scan failed"
    return render_template("scanner.html",result=result)

# ---------------- PASSWORD CHECK ---------------- #
@app.route("/password",methods=["GET","POST"])
def password():
    strength=""
    if request.method=="POST":
        pwd=request.form["password"]
        score=0
        if len(pwd)>=8: score+=1
        if re.search("[A-Z]",pwd): score+=1
        if re.search("[0-9]",pwd): score+=1
        if re.search("[!@#$%^&*]",pwd): score+=1
        if score<=1: strength="Weak"
        elif score==2: strength="Medium"
        else: strength="Strong"
    return render_template("password.html",strength=strength)

# ---------------- DASHBOARD ---------------- #
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")
    conn=sqlite3.connect("database.db")
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY id DESC")
    scans=cursor.fetchall()
    cursor.execute("SELECT COUNT(*) FROM scans")
    total=cursor.fetchone()[0]
    conn.close()
    return render_template("dashboard.html",scans=scans,total=total)

# ---------------- LIVE DASHBOARD DATA ---------------- #
@app.route("/api/dashboard_data")
def dashboard_data():
    conn=sqlite3.connect("database.db")
    cursor=conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM scans")
    total_scans=cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM scans")
    total_attacks=cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM scans WHERE risk='High'")
    high_risk=cursor.fetchone()[0]

    conn.close()
    return jsonify({
        "total_scans": total_scans,
        "total_attacks": total_attacks,
        "high_risk": high_risk
    })

# ---------------- LIVE SCANS TABLE ---------------- #
@app.route("/api/scans_table")
def scans_table():
    conn=sqlite3.connect("database.db")
    cursor=conn.cursor()
    cursor.execute("SELECT id,target,ip,ports,risk,server,date FROM scans ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    scans=[]
    for r in rows:
        scans.append({
            "id": r[0],
            "target": r[1],
            "ip": r[2],
            "ports": r[3],
            "risk": r[4],
            "server": r[5],
            "date": r[6]
        })
    return jsonify(scans)

# ---------------- ATTACK SIMULATION ---------------- #
@app.route("/simulate")
def simulate():
    attacks=[
        "Brute Force Login Attempt",
        "SQL Injection Attempt",
        "Port Scan Detected",
        "Suspicious Traffic Spike",
        "Malware Activity Detected"
    ]
    alert=random.choice(attacks)
    return render_template("simulate.html",alert=alert)

# ---------------- TERMINAL ---------------- #
@app.route("/terminal")
def terminal():
    return render_template("terminal.html")

# ---------------- REPORT ---------------- #
@app.route("/report")
def report():
    conn=sqlite3.connect("database.db")
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY id DESC")
    scans=cursor.fetchall()
    conn.close()
    return render_template("report.html",scans=scans)

if __name__=="__main__":
    app.run(debug=True)