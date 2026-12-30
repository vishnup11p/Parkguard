"""ParkGuard FastAPI backend compatible with the existing ParkGuard SQLite schema.

The database path is anchored to this file. Existing tables and records are preserved.
Startup does not create timestamped database copies or replace the database.
"""

import os
import sqlite3
import hashlib
import hmac
import secrets
import base64
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Depends, Header, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, FileResponse
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "parkguard.db"
EVIDENCE_DIR = BASE_DIR / "evidence"
CAMERA_URL = os.getenv("PARKGUARD_CAMERA_URL", "http://10.159.112.18").rstrip("/")
SECRET_KEY = os.getenv("PARKGUARD_SECRET_KEY", "CHANGE_THIS_TO_A_LONG_RANDOM_SECRET_BEFORE_DEPLOYMENT")
ADMIN_USERNAME = os.getenv("PARKGUARD_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("PARKGUARD_ADMIN_PASSWORD", "ChangeMe123!")
TOKEN_LIFETIME = 60 * 60 * 12

app = FastAPI(title="ParkGuard API", version="3.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://parkguard-frontend.vercel.app",
        "http://127.0.0.1:5500",
        "http://localhost:5500"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return str(uuid.uuid4())


def db():
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def table_columns(conn, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f'PRAGMA table_info("{table}")').fetchall()}


def initialize_database():
    """Create missing tables for a fresh install; leave existing schema intact."""
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            vehicle_plate TEXT,
            created_at TEXT NOT NULL,
            salt TEXT,
            plate TEXT,
            mobile TEXT
        );
        CREATE TABLE IF NOT EXISTS vehicles (
            plate TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            mobile TEXT DEFAULT '',
            vehicle_type TEXT DEFAULT 'Car',
            entrance_permission INTEGER DEFAULT 1,
            parking_permission INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS zones (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            zone_type TEXT NOT NULL,
            description TEXT DEFAULT '',
            fine_amount REAL DEFAULT 500,
            active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS gate_events (
            id TEXT PRIMARY KEY,
            plate TEXT NOT NULL,
            decision TEXT NOT NULL,
            message TEXT DEFAULT '',
            timestamp TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS violations (
            id TEXT PRIMARY KEY,
            plate TEXT NOT NULL,
            zone_id TEXT,
            violation_type TEXT NOT NULL,
            confidence REAL DEFAULT 1,
            evidence TEXT DEFAULT '',
            fine_amount REAL NOT NULL,
            status TEXT DEFAULT 'PENDING REVIEW',
            payment_status TEXT DEFAULT 'UNPAID',
            created_at TEXT NOT NULL,
            reviewed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS payments (
            id TEXT PRIMARY KEY,
            violation_id TEXT NOT NULL,
            amount REAL NOT NULL,
            payment_method TEXT DEFAULT 'MANUAL',
            reference TEXT DEFAULT '',
            status TEXT DEFAULT 'PENDING VERIFICATION',
            created_at TEXT NOT NULL,
            verified_at TEXT
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            plate TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT 'ParkGuard Alert',
            message TEXT NOT NULL,
            evidence TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS app_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS camera_snapshots (
            id TEXT PRIMARY KEY,
            filename TEXT NOT NULL,
            captured_at TEXT NOT NULL,
            content_type TEXT NOT NULL DEFAULT 'image/jpeg',
            size_bytes INTEGER NOT NULL DEFAULT 0
        );
        """)

        # Add only missing optional authentication columns to older users tables.
        cols = table_columns(conn, "users")
        for col in ("salt", "plate", "mobile"):
            if col not in cols:
                conn.execute(f'ALTER TABLE users ADD COLUMN "{col}" TEXT')
        cols = table_columns(conn, "users")
        if "vehicle_plate" in cols and "plate" in cols:
            conn.execute("UPDATE users SET plate = vehicle_plate WHERE (plate IS NULL OR plate = '') AND vehicle_plate IS NOT NULL")

        # Seed the default admin only when it does not exist. Repair only a missing salt.
        admin = conn.execute("SELECT * FROM users WHERE username = ? AND role = 'admin'", (ADMIN_USERNAME,)).fetchone()
        if admin is None:
            salt, digest = hash_password(ADMIN_PASSWORD)
            conn.execute(
                "INSERT INTO users (username,password_hash,role,vehicle_plate,created_at,salt,plate,mobile) VALUES (?,?,?,?,?,?,?,?)",
                (ADMIN_USERNAME, digest, "admin", None, now(), salt, None, None),
            )
        elif "salt" in admin.keys() and not admin["salt"]:
            salt, digest = hash_password(ADMIN_PASSWORD)
            conn.execute("UPDATE users SET salt = ?, password_hash = ? WHERE id = ?", (salt, digest, admin["id"]))

        conn.execute(
            "INSERT OR IGNORE INTO app_settings (setting_key,setting_value,updated_at) VALUES ('camera_url',?,?)",
            (CAMERA_URL, now()),
        )


def hash_password(password: str, salt: Optional[str] = None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 200000).hex()
    return salt, digest


def verify_password(password: str, salt: Optional[str], stored_hash: Optional[str]) -> bool:
    if not salt or not stored_hash:
        return False
    try:
        _, calculated = hash_password(password, salt)
        return hmac.compare_digest(calculated, stored_hash)
    except (ValueError, TypeError):
        return False


def create_token(user):
    payload = {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "plate": user["plate"] if "plate" in user.keys() else user["vehicle_plate"],
        "exp": int(time.time()) + TOKEN_LIFETIME,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    signature = hmac.new(SECRET_KEY.encode(), encoded.encode(), hashlib.sha256).hexdigest()
    return encoded + "." + signature


def decode_token(token: str):
    try:
        encoded, signature = token.split(".", 1)
        expected = hmac.new(SECRET_KEY.encode(), encoded.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError("Invalid signature")
        padded = encoded + "=" * (-len(encoded) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        if payload["exp"] < int(time.time()):
            raise ValueError("Expired")
        return payload
    except Exception:
        raise HTTPException(401, "Invalid or expired login session")


def current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Login required")
    return decode_token(authorization.split(" ", 1)[1])


def admin_only(user=Depends(current_user)):
    if user.get("role") != "admin":
        raise HTTPException(403, "Admin access required")
    return user


def owner_only(user=Depends(current_user)):
    if user.get("role") != "owner":
        raise HTTPException(403, "Vehicle owner access required")
    return user


def get_camera_url():
    with db() as conn:
        row = conn.execute("SELECT setting_value FROM app_settings WHERE setting_key='camera_url'").fetchone()
    return row["setting_value"].rstrip("/") if row else CAMERA_URL


def set_camera_url(url: str):
    clean = url.strip().rstrip("/")
    if not clean.startswith(("http://", "https://")):
        raise HTTPException(400, "Camera URL must start with http:// or https://")
    with db() as conn:
        conn.execute(
            "INSERT INTO app_settings(setting_key,setting_value,updated_at) VALUES('camera_url',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at",
            (clean, now()),
        )
    return clean


def normalize_plate(value: str) -> str:
    # License plates are case-insensitive; remove spaces and hyphens entered by users.
    return "".join(ch for ch in (value or "").upper() if ch.isalnum())


def normalize_mobile(value: str) -> str:
    # Normalize Indian mobile numbers so +91XXXXXXXXXX, 91XXXXXXXXXX,
    # 0XXXXXXXXXX and XXXXXXXXXX compare consistently.
    digits = "".join(ch for ch in (value or "") if ch.isdigit())
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits


def get_vehicle(plate: str):
    normalized = normalize_plate(plate)
    with db() as conn:
        rows = conn.execute("SELECT * FROM vehicles").fetchall()
    for row in rows:
        if normalize_plate(row["plate"]) == normalized:
            return row
    return None


def vehicle_dict(row):
    d = dict(row)
    d["owner_name"] = d.get("owner")
    d["allowed"] = bool(d.get("entrance_permission", 0) and d.get("parking_permission", 0))
    d["id"] = d.get("plate")  # stable display identifier; the table's primary key is plate
    return d


def zone_dict(row):
    d = dict(row)
    d["active"] = bool(d.get("active", 1))
    return d


def violation_dict(row):
    d = dict(row)
    d["zone"] = d.get("zone_id")
    d["evidence_url"] = d.get("evidence")
    d["description"] = d.get("violation_type")
    d["amount"] = d.get("fine_amount")
    # Normalize legacy state labels for the existing frontend.
    d["status"] = {"PENDING REVIEW": "PENDING", "PENDING": "PENDING", "APPROVED": "APPROVED", "REJECTED": "REJECTED", "PAID": "PAID"}.get(d.get("status"), d.get("status"))
    return d


class LoginRequest(BaseModel):
    username: str
    password: str

class OwnerRegisterRequest(BaseModel):
    plate: str
    mobile: str
    password: str = Field(min_length=8)

class VehicleRequest(BaseModel):
    plate: str
    owner_name: str
    mobile: str
    vehicle_type: str = "Car"
    allowed: bool = True

class ZoneRequest(BaseModel):
    name: str
    zone_type: str = "NO_PARKING"
    description: str = ""
    fine_amount: float = 500

class ViolationRequest(BaseModel):
    plate: str
    zone: str = ""
    evidence_url: str = ""
    description: str = "Parking violation"
    amount: float = 500

class ReviewRequest(BaseModel):
    approved: bool

class PaymentRequest(BaseModel):
    method: str
    reference: str

class CameraConfigRequest(BaseModel):
    camera_url: str = Field(min_length=8, max_length=300)


@app.get("/")
def root():
    return {"project": "ParkGuard", "status": "running", "version": "3.1.0", "database": str(DB_PATH)}

@app.get("/api/health")
def health():
    try:
        with db() as conn:
            conn.execute("SELECT 1")
        return {"status": "healthy", "database": "connected", "database_path": str(DB_PATH), "time": now()}
    except sqlite3.Error as exc:
        raise HTTPException(503, f"Database unavailable: {exc}")

@app.post("/api/auth/admin-login")
def admin_login(data: LoginRequest):
    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ? AND role = 'admin'", (data.username.strip(),)).fetchone()
    if not user or not verify_password(data.password, user["salt"], user["password_hash"]):
        raise HTTPException(401, "Invalid admin credentials")
    return {"token": create_token(user), "role": "admin", "username": user["username"]}

@app.post("/api/auth/owner-register")
def owner_register(data: OwnerRegisterRequest):
    plate = normalize_plate(data.plate)
    mobile = normalize_mobile(data.mobile)
    if not plate:
        raise HTTPException(400, "Enter a valid vehicle registration number.")
    if len(mobile) != 10:
        raise HTTPException(400, "Enter a valid 10-digit Indian mobile number.")

    vehicle = get_vehicle(plate)
    if vehicle is None:
        raise HTTPException(400, f"Vehicle {plate} is not registered. Ask the administrator to add it first.")

    registered_mobile = normalize_mobile(vehicle["mobile"])
    if not registered_mobile:
        raise HTTPException(400, f"No mobile number is saved for vehicle {plate}. Ask the administrator to update the vehicle record.")
    if registered_mobile != mobile:
        raise HTTPException(400, f"Mobile number does not match the number registered for vehicle {plate}. Check the vehicle record with the administrator.")

    with db() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ? AND role = 'owner'",
            (plate,),
        ).fetchone()
        if existing:
            raise HTTPException(409, "An owner account already exists for this vehicle. Please use Owner Login.")

        salt, digest = hash_password(data.password)
        try:
            conn.execute(
                "INSERT INTO users(username,password_hash,role,vehicle_plate,created_at,salt,plate,mobile) VALUES(?,?,?,?,?,?,?,?)",
                (plate, digest, "owner", plate, now(), salt, plate, mobile),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "An account already exists for this username or vehicle.") from exc

    return {"message": "Owner account created successfully", "username": plate, "plate": plate}

@app.post("/api/auth/owner-login")
def owner_login(data: LoginRequest):
    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ? AND role = 'owner'", (data.username.strip().upper(),)).fetchone()
    if not user or not verify_password(data.password, user["salt"], user["password_hash"]):
        raise HTTPException(401, "Invalid owner credentials")
    return {"token": create_token(user), "role": "owner", "username": user["username"], "plate": user["plate"] or user["vehicle_plate"]}

@app.get("/api/auth/me")
def me(user=Depends(current_user)):
    return user

@app.get("/api/dashboard")
def dashboard(user=Depends(admin_only)):
    with db() as conn:
        vehicles = conn.execute("SELECT COUNT(*) total FROM vehicles").fetchone()["total"]
        violations = conn.execute("SELECT COUNT(*) total FROM violations").fetchone()["total"]
        pending = conn.execute("SELECT COUNT(*) total FROM violations WHERE status IN ('PENDING REVIEW','PENDING')").fetchone()["total"]
        unpaid = conn.execute("SELECT COUNT(*) total FROM violations WHERE payment_status='UNPAID' AND status IN ('APPROVED','APPROVED FOR PAYMENT')").fetchone()["total"]
        payments = conn.execute("SELECT COUNT(*) total FROM payments WHERE status IN ('PENDING','PENDING VERIFICATION')").fetchone()["total"]
    return {"vehicles": vehicles, "violations": violations, "pending_violations": pending, "unpaid_fines": unpaid, "payments_to_verify": payments}

@app.get("/api/status")
def status(user=Depends(admin_only)):
    return {"backend": "online", "database": "connected", "camera": "configured", "camera_url": get_camera_url()}

@app.get("/api/vehicles")
def list_vehicles(user=Depends(admin_only)):
    with db() as conn:
        rows = conn.execute("SELECT * FROM vehicles ORDER BY created_at DESC").fetchall()
    return [vehicle_dict(r) for r in rows]

@app.post("/api/vehicles")
def add_vehicle(data: VehicleRequest, user=Depends(admin_only)):
    plate = normalize_plate(data.plate)
    mobile = normalize_mobile(data.mobile)
    with db() as conn:
        try:
            conn.execute("INSERT INTO vehicles(plate,owner,mobile,vehicle_type,entrance_permission,parking_permission,created_at) VALUES(?,?,?,?,?,?,?)", (plate, data.owner_name.strip(), mobile, data.vehicle_type, int(data.allowed), int(data.allowed), now()))
        except sqlite3.IntegrityError:
            raise HTTPException(400, "Vehicle already registered")
    return {"message": "Vehicle registered", "plate": plate}

@app.delete("/api/vehicles/{plate}")
def delete_vehicle(plate: str, user=Depends(admin_only)):
    with db() as conn:
        cur = conn.execute("DELETE FROM vehicles WHERE plate = ?", (plate.upper(),))
    if not cur.rowcount:
        raise HTTPException(404, "Vehicle not found")
    return {"message": "Vehicle deleted"}

@app.patch("/api/vehicles/{plate}/permissions")
def vehicle_permissions(plate: str, allowed: bool = Query(...), user=Depends(admin_only)):
    with db() as conn:
        cur = conn.execute("UPDATE vehicles SET entrance_permission=?, parking_permission=? WHERE plate=?", (int(allowed), int(allowed), plate.upper()))
    if not cur.rowcount:
        raise HTTPException(404, "Vehicle not found")
    return {"message": "Vehicle permissions updated"}

@app.get("/api/zones")
def list_zones(user=Depends(admin_only)):
    with db() as conn:
        rows = conn.execute("SELECT * FROM zones ORDER BY created_at DESC").fetchall()
    return [zone_dict(r) for r in rows]

@app.post("/api/zones")
def add_zone(data: ZoneRequest, user=Depends(admin_only)):
    zid = new_id()
    with db() as conn:
        conn.execute("INSERT INTO zones(id,name,zone_type,description,fine_amount,active,created_at) VALUES(?,?,?,?,?,?,?)", (zid, data.name, data.zone_type, data.description, data.fine_amount, 1, now()))
    return {"id": zid, "message": "Zone added"}

@app.delete("/api/zones/{zone_id}")
def delete_zone(zone_id: str, user=Depends(admin_only)):
    with db() as conn:
        cur = conn.execute("DELETE FROM zones WHERE id=?", (zone_id,))
    if not cur.rowcount:
        raise HTTPException(404, "Zone not found")
    return {"message": "Zone deleted"}

@app.get("/api/gate/events")
def gate_events(user=Depends(admin_only)):
    with db() as conn:
        rows = conn.execute("SELECT * FROM gate_events ORDER BY timestamp DESC LIMIT 100").fetchall()
    return [{**dict(r), "event": "ENTRY_CHECK", "result": r["decision"], "created_at": r["timestamp"]} for r in rows]

@app.post("/api/gate/check")
def gate_check(data: dict):
    plate = normalize_plate(str(data.get("plate", "")))
    if not plate:
        raise HTTPException(400, "Vehicle plate is required")
    vehicle = get_vehicle(plate)
    authorized = bool(vehicle and vehicle["entrance_permission"] and vehicle["parking_permission"])
    decision = "AUTHORIZED" if authorized else "DENIED"
    with db() as conn:
        conn.execute("INSERT INTO gate_events(id,plate,decision,message,timestamp) VALUES(?,?,?,?,?)", (new_id(), plate, decision, "Access granted" if authorized else "Access denied", now()))
    return {"plate": plate, "authorized": authorized, "gate": "OPEN" if authorized else "CLOSED", "decision": decision}

@app.get("/api/violations")
def list_violations(user=Depends(admin_only)):
    with db() as conn:
        rows = conn.execute("SELECT * FROM violations ORDER BY created_at DESC").fetchall()
    return [violation_dict(r) for r in rows]

@app.post("/api/violations")
def create_violation(data: ViolationRequest, user=Depends(admin_only)):
    plate = normalize_plate(data.plate)
    if data.amount <= 0:
        raise HTTPException(400, "Fine amount must be positive")
    if not get_vehicle(plate):
        raise HTTPException(400, "Vehicle is not registered")
    vid = new_id()
    zone_id = data.zone.strip() or None
    with db() as conn:
        conn.execute("INSERT INTO violations(id,plate,zone_id,violation_type,confidence,evidence,fine_amount,status,payment_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)", (vid, plate, zone_id, data.description, 1.0, data.evidence_url, data.amount, "PENDING REVIEW", "UNPAID", now()))
        conn.execute("INSERT INTO alerts(plate,title,message,evidence,created_at) VALUES(?,?,?,?,?)", (plate, "New parking violation", "A parking violation is awaiting admin review.", data.evidence_url, now()))
    return {"id": vid, "message": "Violation created for admin review"}

@app.patch("/api/violations/{violation_id}/review")
def review_violation(violation_id: str, data: ReviewRequest, user=Depends(admin_only)):
    new_status = "APPROVED" if data.approved else "REJECTED"
    with db() as conn:
        violation = conn.execute("SELECT * FROM violations WHERE id=?", (violation_id,)).fetchone()
        if not violation:
            raise HTTPException(404, "Violation not found")
        if violation["status"] not in ("PENDING REVIEW", "PENDING"):
            raise HTTPException(400, "Violation already reviewed")
        conn.execute("UPDATE violations SET status=?, reviewed_at=? WHERE id=?", (new_status, now(), violation_id))
        msg = f"Your parking fine of Rs. {violation['fine_amount']} was approved." if data.approved else "Your parking violation was rejected."
        conn.execute("INSERT INTO alerts(plate,title,message,evidence,created_at) VALUES(?,?,?,?,?)", (violation["plate"], "Violation review update", msg, violation["evidence"], now()))
    return {"message": "Violation reviewed", "status": new_status}

@app.get("/api/fines")
def list_fines(user=Depends(admin_only)):
    with db() as conn:
        rows = conn.execute("SELECT * FROM violations WHERE status IN ('APPROVED','PAID') ORDER BY created_at DESC").fetchall()
    return [violation_dict(r) for r in rows]

@app.get("/api/payments")
def list_payments(user=Depends(admin_only)):
    with db() as conn:
        rows = conn.execute("SELECT p.*, v.plate FROM payments p LEFT JOIN violations v ON v.id=p.violation_id ORDER BY p.created_at DESC").fetchall()
    return [{**dict(r), "method": r["payment_method"]} for r in rows]

@app.post("/api/fines/{violation_id}/payments")
def submit_payment(violation_id: str, data: PaymentRequest, user=Depends(owner_only)):
    with db() as conn:
        violation = conn.execute("SELECT * FROM violations WHERE id=?", (violation_id,)).fetchone()
        if not violation or violation["plate"] != user.get("plate"):
            raise HTTPException(404, "Fine not found")
        if violation["status"] != "APPROVED" or violation["payment_status"] == "PAID":
            raise HTTPException(400, "Fine is not payable")
        existing = conn.execute("SELECT id FROM payments WHERE violation_id=? AND status IN ('PENDING','PENDING VERIFICATION')", (violation_id,)).fetchone()
        if existing:
            raise HTTPException(400, "Payment is already submitted")
        conn.execute("INSERT INTO payments(id,violation_id,amount,payment_method,reference,status,created_at) VALUES(?,?,?,?,?,?,?)", (new_id(), violation_id, violation["fine_amount"], data.method, data.reference, "PENDING VERIFICATION", now()))
        conn.execute("INSERT INTO alerts(plate,title,message,evidence,created_at) VALUES(?,?,?,?,?)", (user.get("plate"), "Payment submitted", "Your payment details have been submitted for admin verification.", None, now()))
    return {"message": "Payment submitted for verification"}

@app.patch("/api/payments/{payment_id}/verify")
def verify_payment(payment_id: str, user=Depends(admin_only)):
    with db() as conn:
        payment = conn.execute("SELECT * FROM payments WHERE id=?", (payment_id,)).fetchone()
        if not payment:
            raise HTTPException(404, "Payment not found")
        if payment["status"] not in ("PENDING", "PENDING VERIFICATION"):
            raise HTTPException(400, "Payment already processed")
        conn.execute("UPDATE payments SET status='VERIFIED', verified_at=? WHERE id=?", (now(), payment_id))
        conn.execute("UPDATE violations SET payment_status='PAID', status='PAID' WHERE id=?", (payment["violation_id"],))
        violation = conn.execute("SELECT plate FROM violations WHERE id=?", (payment["violation_id"],)).fetchone()
        if violation:
            conn.execute("INSERT INTO alerts(plate,title,message,evidence,created_at) VALUES(?,?,?,?,?)", (violation["plate"], "Payment verified", "Your payment has been verified. Your fine is marked as paid.", None, now()))
    return {"message": "Payment verified successfully"}

@app.get("/api/owner/dashboard")
def owner_dashboard(user=Depends(owner_only)):
    plate = user.get("plate")
    with db() as conn:
        unpaid = conn.execute("SELECT COUNT(*) total FROM violations WHERE plate=? AND status='APPROVED' AND payment_status!='PAID'", (plate,)).fetchone()["total"]
        paid = conn.execute("SELECT COUNT(*) total FROM violations WHERE plate=? AND payment_status='PAID'", (plate,)).fetchone()["total"]
        pending = conn.execute("SELECT COUNT(*) total FROM violations WHERE plate=? AND status IN ('PENDING','PENDING REVIEW')", (plate,)).fetchone()["total"]
    return {"plate": plate, "unpaid_fines": unpaid, "paid_fines": paid, "pending_reviews": pending}

@app.get("/api/owner/fines")
def owner_fines(user=Depends(owner_only)):
    with db() as conn:
        rows = conn.execute("SELECT * FROM violations WHERE plate=? ORDER BY created_at DESC", (user.get("plate"),)).fetchall()
    return [violation_dict(r) for r in rows]

@app.get("/api/owner/payments")
def owner_payments(user=Depends(owner_only)):
    with db() as conn:
        rows = conn.execute("SELECT p.*,v.plate FROM payments p LEFT JOIN violations v ON v.id=p.violation_id WHERE v.plate=? ORDER BY p.created_at DESC", (user.get("plate"),)).fetchall()
    return [{**dict(r), "method": r["payment_method"]} for r in rows]

@app.get("/api/owner/alerts")
def owner_alerts(user=Depends(owner_only)):
    with db() as conn:
        rows = conn.execute("SELECT * FROM alerts WHERE plate=? ORDER BY created_at DESC", (user.get("plate"),)).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/owner/snapshots")
def owner_snapshots(user=Depends(owner_only)):
    with db() as conn:
        rows = conn.execute("SELECT id,plate,evidence,created_at FROM violations WHERE plate=? AND evidence IS NOT NULL AND evidence!='' ORDER BY created_at DESC", (user.get("plate"),)).fetchall()
    return [{**dict(r), "evidence_url": r["evidence"]} for r in rows]

@app.get("/api/admin/camera/status")
async def camera_status(user=Depends(admin_only)):
    """Check camera health without triggering a photograph."""
    url = get_camera_url()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=3.0)) as client:
            response = await client.get(url + "/status")
        if response.status_code == 200:
            try:
                camera_info = response.json()
            except ValueError:
                camera_info = {}
            return {
                "online": bool(camera_info.get("camera", True)),
                "camera_url": url,
                "message": "Camera online",
                "camera_info": camera_info
            }
        return {"online": False, "camera_url": url,
                "message": f"Camera returned HTTP {response.status_code}"}
    except httpx.TimeoutException:
        return {"online": False, "camera_url": url,
                "message": "Camera status check timed out. Check its IP and Wi-Fi."}
    except httpx.RequestError as exc:
        return {"online": False, "camera_url": url,
                "message": f"Cannot reach ESP32-CAM: {exc}"}


@app.get("/api/admin/camera/snapshot")
async def camera_snapshot(user=Depends(admin_only)):
    """Capture only when explicitly requested, archive JPEG, and return it."""
    url = get_camera_url()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(35.0, connect=6.0)) as client:
            response = await client.get(url + "/capture")
        if response.status_code != 200:
            raise HTTPException(502, f"ESP32-CAM snapshot endpoint returned HTTP {response.status_code}")
        ctype = response.headers.get("content-type", "").lower()
        if not ctype.startswith("image/jpeg") or not response.content:
            raise HTTPException(502, f"Expected non-empty JPEG; received {ctype or 'unknown content type'}")
        if not response.content.startswith(b"\xff\xd8"):
            raise HTTPException(502, "ESP32-CAM response is not a valid JPEG image")
        snapshot_id = new_id()
        filename = f"{snapshot_id}.jpg"
        destination = EVIDENCE_DIR / filename
        destination.write_bytes(response.content)
        captured_at = now()
        try:
            with db() as conn:
                conn.execute(
                    "INSERT INTO camera_snapshots(id,filename,captured_at,content_type,size_bytes) VALUES(?,?,?,?,?)",
                    (snapshot_id, filename, captured_at, "image/jpeg", len(response.content))
                )
        except Exception:
            destination.unlink(missing_ok=True)
            raise

        return Response(
            content=response.content,
            media_type="image/jpeg",
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "Content-Disposition": f'inline; filename="{filename}"',
                "X-Snapshot-ID": snapshot_id,
                "X-Snapshot-Captured-At": captured_at
            }
        )
    except httpx.TimeoutException:
        raise HTTPException(504, "ESP32-CAM snapshot timed out")
    except httpx.RequestError as exc:
        raise HTTPException(503, f"ESP32-CAM is unreachable: {exc}")


@app.get("/api/admin/camera/snapshots")
def list_camera_snapshots(user=Depends(admin_only)):
    with db() as conn:
        rows = conn.execute(
            "SELECT id,filename,captured_at,content_type,size_bytes "
            "FROM camera_snapshots ORDER BY captured_at DESC"
        ).fetchall()
    return [
        {
            **dict(row),
            "image_url": f"/api/admin/camera/snapshots/{row['id']}/image"
        }
        for row in rows
    ]


@app.get("/api/admin/camera/snapshots/{snapshot_id}/image")
def get_camera_snapshot_image(snapshot_id: str, user=Depends(admin_only)):
    with db() as conn:
        row = conn.execute(
            "SELECT filename FROM camera_snapshots WHERE id=?", (snapshot_id,)
        ).fetchone()
    if not row:
        raise HTTPException(404, "Snapshot not found")
    path = EVIDENCE_DIR / row["filename"]
    if not path.is_file():
        raise HTTPException(404, "Snapshot image file is missing from evidence storage")
    return FileResponse(path, media_type="image/jpeg", filename=row["filename"])


@app.patch("/api/admin/camera/config")
def update_camera_config(data: CameraConfigRequest, user=Depends(admin_only)):
    return {"message": "Camera URL updated", "camera_url": set_camera_url(data.camera_url)}

# Initialize once at import/startup. Existing database file and records are retained.
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
initialize_database()
