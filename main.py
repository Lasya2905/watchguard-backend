from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from ultralytics import YOLO
import cv2
import os
from datetime import datetime
import sqlite3
import smtplib
from email.mime.text import MIMEText

app = FastAPI()

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Folders
if not os.path.exists("alerts"):
    os.makedirs("alerts")

app.mount("/alerts", StaticFiles(directory="alerts"), name="alerts")

# YOLO Model
model = YOLO("yolov8n.pt")

# DATABASE
conn = sqlite3.connect("logs.db", check_same_thread=False)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time TEXT,
    threat TEXT,
    location TEXT,
    image TEXT
)
""")
conn.commit()

# EMAIL FUNCTION
def send_email_alert(threat):
    sender = "your_email@gmail.com"
    receiver = "receiver_email@gmail.com"
    password = "your_app_password"

    msg = MIMEText(f"🚨 ALERT: {threat} detected in WatchGuard system")
    msg["Subject"] = "WatchGuard Security Alert"
    msg["From"] = sender
    msg["To"] = receiver

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(sender, password)
        server.send_message(msg)
        server.quit()
    except:
        print("Email failed")

@app.get("/")
def home():
    return {"message": "WatchGuard Backend Running"}

# DETECTION
@app.post("/detect/")
async def detect_video(file: UploadFile = File(...)):

    filepath = f"temp_{file.filename}"

    with open(filepath, "wb") as f:
        f.write(await file.read())

    cap = cv2.VideoCapture(filepath)

    alert_data = []

    while cap.isOpened():
        ret, frame = cap.read()
        if not ret:
            break

        results = model(frame)
        count = len(results[0].boxes)

        threat = "LOW"
        if count > 2:
            threat = "MEDIUM"
        if count > 4:
            threat = "HIGH"

        if threat == "HIGH":
            filename = f"alerts/suspect_{datetime.now().strftime('%H%M%S')}.jpg"
            cv2.imwrite(filename, frame)

            alert = {
                "time": datetime.now().strftime("%H:%M:%S"),
                "threat": threat,
                "location": "Camera 1",
                "image": filename
            }

            alert_data.append(alert)

            # SAVE TO DB
            cursor.execute(
                "INSERT INTO logs (time, threat, location, image) VALUES (?, ?, ?, ?)",
                (alert["time"], alert["threat"], alert["location"], alert["image"])
            )
            conn.commit()

            # EMAIL ALERT
            send_email_alert(threat)

    cap.release()

    return {"alerts": alert_data}

# GET LOGS
@app.get("/logs/")
def get_logs():
    cursor.execute("SELECT * FROM logs ORDER BY id DESC")
    rows = cursor.fetchall()

    logs = []
    for row in rows:
        logs.append({
            "time": row[1],
            "threat": row[2],
            "location": row[3],
            "image": row[4]
        })

    return {"logs": logs}