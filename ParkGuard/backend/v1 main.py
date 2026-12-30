
import os
import sqlite3
import hashlib
import hmac
import secrets
import base64
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Depends, Header, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field

# ==========================================================
# PARKGUARD - FASTAPI BACKEND
# Admin + Vehicle Owner + ESP32-CAM
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "parkguard.db"

CAMERA_URL = os.getenv(
    "PARKGUARD_CAMERA_URL",
    "http://10.159.112.18"
).rstrip("/")

SECRET_KEY = os.getenv(
    "PARKGUARD_SECRET_KEY",
    "CHANGE_THIS_TO_A_LONG_RANDOM_SECRET_BEFORE_DEPLOYMENT"
)

ADMIN_USERNAME = os.getenv("PARKGUARD_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("PARKGUARD_ADMIN_PASSWORD", "ChangeMe123!")

TOKEN_LIFETIME = 60 * 60 * 12

app = FastAPI(
    title="ParkGuard API",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==========================================================
# DATABASE
# ==========================================================

def db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():

    # Back up existing database before migration
    if DB_PATH.exists() and DB_PATH.stat().st_size > 0:

        backup_path = BASE_DIR / (
            f"parkguard_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
        )

        source = sqlite3.connect(DB_PATH)
        destination = sqlite3.connect(backup_path)

        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()

    with db() as conn:

        conn.executescript("""

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL,
            plate TEXT,
            mobile TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vehicles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            plate TEXT UNIQUE NOT NULL,
            owner_name TEXT NOT NULL,
            mobile TEXT NOT NULL,
            vehicle_type TEXT DEFAULT 'Car',
            allowed INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS zones (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            zone_type TEXT DEFAULT 'NO_PARKING',
            description TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS gate_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            plate TEXT,
            event TEXT NOT NULL,
            result TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS violations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            plate TEXT NOT NULL,
            zone TEXT DEFAULT 'ZONE-NP-01',
            evidence_url TEXT,
            description TEXT,
            amount REAL DEFAULT 500,
            status TEXT DEFAULT 'PENDING',
            created_at TEXT NOT NULL,
            reviewed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            violation_id INTEGER NOT NULL,
            plate TEXT NOT NULL,
            amount REAL NOT NULL,
            method TEXT,
            reference TEXT,
            status TEXT DEFAULT 'PENDING',
            created_at TEXT NOT NULL,
            verified_at TEXT,
            FOREIGN KEY (violation_id) REFERENCES violations(id)
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            plate TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS app_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        """)

        # Migrate older users tables
        user_columns = {
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        for column, definition in (
            ("salt", "TEXT"),
            ("plate", "TEXT"),
            ("mobile", "TEXT"),
        ):

            if column not in user_columns:
                conn.execute(
                    f"ALTER TABLE users ADD COLUMN {column} {definition}"
                )

        # Preserve old vehicle_plate values
        if "vehicle_plate" in user_columns:

            conn.execute("""
                UPDATE users
                SET plate = vehicle_plate
                WHERE (plate IS NULL OR plate = '')
                AND vehicle_plate IS NOT NULL
            """)

        # Default parking zone
        conn.execute("""
            INSERT INTO zones (
                name, zone_type, description, created_at
            )
            SELECT ?, ?, ?, ?
            WHERE NOT EXISTS (
                SELECT 1 FROM zones WHERE name = ?
            )
        """, (
            "Restricted Parking Area",
            "NO_PARKING",
            "Default no-parking zone",
            now(),
            "Restricted Parking Area"
        ))

        # Default admin account
        existing = conn.execute("""
            SELECT *
            FROM users
            WHERE username = ? AND role = 'admin'
        """, (ADMIN_USERNAME,)).fetchone()

        if not existing:

            salt, password_hash = hash_password(ADMIN_PASSWORD)

            conn.execute("""
                INSERT INTO users (
                    username,
                    password_hash,
                    salt,
                    role,
                    plate,
                    mobile,
                    created_at
                )
                VALUES (?, ?, ?, 'admin', NULL, NULL, ?)
            """, (
                ADMIN_USERNAME,
                password_hash,
                salt,
                now()
            ))

        elif not existing["salt"]:

            # Repair a legacy admin without a password salt
            salt, password_hash = hash_password(ADMIN_PASSWORD)

            conn.execute("""
                UPDATE users
                SET salt = ?, password_hash = ?
                WHERE id = ?
            """, (
                salt,
                password_hash,
                existing["id"]
            ))

        # Default camera configuration
        conn.execute("""
            INSERT OR IGNORE INTO app_settings (
                setting_key,
                setting_value,
                updated_at
            )
            VALUES ('camera_url', ?, ?)
        """, (
            CAMERA_URL,
            now()
        ))


def now():
    return datetime.now(timezone.utc).isoformat()


def get_camera_url():

    try:
        with db() as conn:

            row = conn.execute("""
                SELECT setting_value
                FROM app_settings
                WHERE setting_key = 'camera_url'
            """).fetchone()

            if row and row["setting_value"]:
                return row["setting_value"].rstrip("/")

    except sqlite3.Error:
        pass

    return CAMERA_URL


def set_camera_url(url: str):

    clean = url.strip().rstrip("/")

    if not clean.startswith(("http://", "https://")):
        raise HTTPException(
            400,
            "Camera URL must start with http:// or https://"
        )

    with db() as conn:

        conn.execute("""
            INSERT INTO app_settings (
                setting_key,
                setting_value,
                updated_at
            )
            VALUES ('camera_url', ?, ?)

            ON CONFLICT(setting_key)
            DO UPDATE SET
                setting_value = excluded.setting_value,
                updated_at = excluded.updated_at
        """, (
            clean,
            now()
        ))

    return clean


# ==========================================================
# PASSWORD AND AUTHENTICATION
# ==========================================================

def hash_password(password, salt=None):

    salt = salt or secrets.token_hex(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        200000
    ).hex()

    return salt, digest


def verify_password(password, salt, stored_hash):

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
        "exp": int(time.time()) + TOKEN_LIFETIME
    }

    encoded = base64.urlsafe_b64encode(
        json.dumps(payload).encode()
    ).decode().rstrip("=")

    signature = hmac.new(
        SECRET_KEY.encode(),
        encoded.encode(),
        hashlib.sha256
    ).hexdigest()

    return encoded + "." + signature


def decode_token(token):

    try:

        encoded, signature = token.split(".", 1)

        expected = hmac.new(
            SECRET_KEY.encode(),
            encoded.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(signature, expected):
            raise ValueError("Invalid signature")

        padded = encoded + "=" * (-len(encoded) % 4)

        payload = json.loads(
            base64.urlsafe_b64decode(padded)
        )

        if payload["exp"] < int(time.time()):
            raise ValueError("Token expired")

        return payload

    except Exception:

        raise HTTPException(
            status_code=401,
            detail="Invalid or expired login session"
        )


def current_user(
    authorization: Optional[str] = Header(None)
):

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Login required")

    return decode_token(
        authorization.split(" ", 1)[1]
    )


def admin_only(user=Depends(current_user)):

    if user["role"] != "admin":
        raise HTTPException(403, "Admin access required")

    return user


def owner_only(user=Depends(current_user)):

    if user["role"] != "owner":
        raise HTTPException(403, "Vehicle owner access required")

    return user


# ==========================================================
# REQUEST MODELS
# ==========================================================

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


class ViolationRequest(BaseModel):
    plate: str
    zone: str = "ZONE-NP-01"
    evidence_url: str = ""
    description: str = ""
    amount: float = 500


class ReviewRequest(BaseModel):
    approved: bool


class PaymentRequest(BaseModel):
    method: str
    reference: str


# ==========================================================
# HELPERS
# ==========================================================

def row_dict(row):
    return dict(row) if row else None


def get_vehicle(plate):

    with db() as conn:

        return conn.execute("""
            SELECT *
            FROM vehicles
            WHERE plate = ?
        """, (
            plate.upper()
        )).fetchone()


# ==========================================================
# GENERAL AND AUTH ROUTES
# ==========================================================

@app.get("/")
def root():

    return {
        "project": "ParkGuard",
        "status": "running",
        "version": "2.0.0"
    }


@app.get("/api/health")
def health():

    return {
        "status": "healthy",
        "time": now()
    }


@app.post("/api/auth/admin-login")
def admin_login(data: LoginRequest):

    with db() as conn:

        user = conn.execute("""
    SELECT *
    FROM users
    WHERE username = ?
""", 
        (data.username.strip(),)).fetchone()

    if not user or not verify_password(
        data.password,
        user["salt"],
        user["password_hash"]
    ):

        raise HTTPException(
            401,
            "Invalid admin credentials"
        )

    return {
        "token": create_token(user),
        "role": "admin",
        "username": user["username"]
    }


@app.post("/api/auth/owner-register")
def owner_register(data: OwnerRegisterRequest):

    plate = data.plate.strip().upper()
    mobile = "".join(
        ch for ch in data.mobile if ch.isdigit()
    )

    vehicle = get_vehicle(plate)

    registered_mobile = "".join(
        ch for ch in (vehicle["mobile"] if vehicle else "")
        if ch.isdigit()
    )

    if not vehicle or registered_mobile != mobile:

        raise HTTPException(
            400,
            "Vehicle registration and mobile number do not match"
        )

    salt, password_hash = hash_password(data.password)

    try:

        with db() as conn:

            conn.execute("""
                INSERT INTO users (
                    username,
                    password_hash,
                    salt,
                    role,
                    plate,
                    mobile,
                    created_at
                )
                VALUES (?, ?, ?, 'owner', ?, ?, ?)
            """, (
                plate,
                password_hash,
                salt,
                plate,
                mobile,
                now()
            ))

    except sqlite3.IntegrityError:

        raise HTTPException(
            400,
            "Owner account already exists"
        )

    return {
        "message": "Owner account created successfully"
    }


@app.post("/api/auth/owner-login")
def owner_login(data: LoginRequest):

    with db() as conn:

        user = conn.execute("""
            SELECT *
            FROM users
            WHERE username = ? AND role = 'owner'
        """, (
            data.username.strip().upper()
        )).fetchone()

    if not user or not verify_password(
        data.password,
        user["salt"],
        user["password_hash"]
    ):

        raise HTTPException(
            401,
            "Invalid owner credentials"
        )

    return {
        "token": create_token(user),
        "role": "owner",
        "username": user["username"],
        "plate": user["plate"]
    }


@app.get("/api/auth/me")
def me(user=Depends(current_user)):
    return user


# ==========================================================
# ADMIN DASHBOARD
# ==========================================================

@app.get("/api/dashboard")
def dashboard(user=Depends(admin_only)):

    with db() as conn:

        vehicles = conn.execute(
            "SELECT COUNT(*) AS total FROM vehicles"
        ).fetchone()["total"]

        violations = conn.execute(
            "SELECT COUNT(*) AS total FROM violations"
        ).fetchone()["total"]

        pending = conn.execute("""
            SELECT COUNT(*) AS total
            FROM violations
            WHERE status = 'PENDING'
        """).fetchone()["total"]

        unpaid = conn.execute("""
            SELECT COUNT(*) AS total
            FROM violations
            WHERE status = 'APPROVED'
        """).fetchone()["total"]

        payments = conn.execute("""
            SELECT COUNT(*) AS total
            FROM payments
            WHERE status = 'PENDING'
        """).fetchone()["total"]

    return {
        "vehicles": vehicles,
        "violations": violations,
        "pending_violations": pending,
        "unpaid_fines": unpaid,
        "payments_to_verify": payments
    }


@app.get("/api/status")
def status(user=Depends(admin_only)):

    return {
        "backend": "online",
        "database": "connected",
        "camera": "configured",
        "camera_url": get_camera_url()
    }


# ==========================================================
# VEHICLES
# ==========================================================

@app.get("/api/vehicles")
def list_vehicles(user=Depends(admin_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM vehicles
            ORDER BY id DESC
        """).fetchall()

    return [row_dict(r) for r in rows]


@app.post("/api/vehicles")
def add_vehicle(
    data: VehicleRequest,
    user=Depends(admin_only)
):

    plate = data.plate.strip().upper()

    mobile = "".join(
        ch for ch in data.mobile if ch.isdigit()
    )

    try:

        with db() as conn:

            conn.execute("""
                INSERT INTO vehicles (
                    plate,
                    owner_name,
                    mobile,
                    vehicle_type,
                    allowed,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                plate,
                data.owner_name.strip(),
                mobile,
                data.vehicle_type,
                int(data.allowed),
                now()
            ))

    except sqlite3.IntegrityError:

        raise HTTPException(
            400,
            "Vehicle already registered"
        )

    return {
        "message": "Vehicle registered",
        "plate": plate
    }


@app.delete("/api/vehicles/{plate}")
def delete_vehicle(
    plate: str,
    user=Depends(admin_only)
):

    with db() as conn:

        result = conn.execute("""
            DELETE FROM vehicles
            WHERE plate = ?
        """, (
            plate.upper()
        ))

    if result.rowcount == 0:
        raise HTTPException(404, "Vehicle not found")

    return {
        "message": "Vehicle deleted"
    }


@app.patch("/api/vehicles/{plate}/permissions")
def vehicle_permissions(
    plate: str,
    allowed: bool = Query(...),
    user=Depends(admin_only)
):

    with db() as conn:

        result = conn.execute("""
            UPDATE vehicles
            SET allowed = ?
            WHERE plate = ?
        """, (
            int(allowed),
            plate.upper()
        ))

    if result.rowcount == 0:
        raise HTTPException(404, "Vehicle not found")

    return {
        "message": "Vehicle permission updated"
    }


# ==========================================================
# PARKING ZONES
# ==========================================================

@app.get("/api/zones")
def list_zones(user=Depends(admin_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM zones
            ORDER BY id DESC
        """).fetchall()

    return [row_dict(r) for r in rows]


@app.post("/api/zones")
def add_zone(
    data: ZoneRequest,
    user=Depends(admin_only)
):

    with db() as conn:

        cursor = conn.execute("""
            INSERT INTO zones (
                name,
                zone_type,
                description,
                created_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            data.name,
            data.zone_type,
            data.description,
            now()
        ))

    return {
        "id": cursor.lastrowid,
        "message": "Zone added"
    }


@app.delete("/api/zones/{zone_id}")
def delete_zone(
    zone_id: int,
    user=Depends(admin_only)
):

    with db() as conn:

        result = conn.execute("""
            DELETE FROM zones
            WHERE id = ?
        """, (
            zone_id
        ))

    if result.rowcount == 0:
        raise HTTPException(404, "Zone not found")

    return {
        "message": "Zone deleted"
    }


# ==========================================================
# GATE EVENTS AND AUTHORIZATION
# ==========================================================

@app.get("/api/gate/events")
def gate_events(user=Depends(admin_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM gate_events
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

    return [row_dict(r) for r in rows]


@app.post("/api/gate/check")
def gate_check(data: dict):

    plate = str(
        data.get("plate", "")
    ).strip().upper()

    if not plate:
        raise HTTPException(
            400,
            "Vehicle plate is required"
        )

    vehicle = get_vehicle(plate)

    authorized = bool(
        vehicle and vehicle["allowed"]
    )

    result = (
        "AUTHORIZED"
        if authorized
        else "DENIED"
    )

    with db() as conn:

        conn.execute("""
            INSERT INTO gate_events (
                plate,
                event,
                result,
                created_at
            )
            VALUES (?, 'ENTRY_CHECK', ?, ?)
        """, (
            plate,
            result,
            now()
        ))

    return {
        "plate": plate,
        "authorized": authorized,
        "gate": "OPEN" if authorized else "CLOSED"
    }


# ==========================================================
# VIOLATIONS
# ==========================================================

@app.get("/api/violations")
def list_violations(user=Depends(admin_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM violations
            ORDER BY id DESC
        """).fetchall()

    return [row_dict(r) for r in rows]


@app.post("/api/violations")
def create_violation(
    data: ViolationRequest,
    user=Depends(admin_only)
):

    plate = data.plate.strip().upper()

    if data.amount <= 0:
        raise HTTPException(400, "Fine amount must be positive")

    if not get_vehicle(plate):
        raise HTTPException(400, "Vehicle is not registered")

    with db() as conn:

        cursor = conn.execute("""
            INSERT INTO violations (
                plate,
                zone,
                evidence_url,
                description,
                amount,
                status,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
        """, (
            plate,
            data.zone,
            data.evidence_url,
            data.description,
            data.amount,
            now()
        ))

        conn.execute("""
            INSERT INTO alerts (
                plate,
                message,
                created_at
            )
            VALUES (?, ?, ?)
        """, (
            plate,
            "A parking violation is awaiting admin review.",
            now()
        ))

    return {
        "id": cursor.lastrowid,
        "message": "Violation created for admin review"
    }


@app.patch("/api/violations/{violation_id}/review")
def review_violation(
    violation_id: int,
    data: ReviewRequest,
    user=Depends(admin_only)
):

    new_status = (
        "APPROVED"
        if data.approved
        else "REJECTED"
    )

    with db() as conn:

        violation = conn.execute("""
            SELECT *
            FROM violations
            WHERE id = ?
        """, (
            violation_id
        )).fetchone()

        if not violation:
            raise HTTPException(404, "Violation not found")

        if violation["status"] != "PENDING":
            raise HTTPException(400, "Violation already reviewed")

        conn.execute("""
            UPDATE violations
            SET status = ?, reviewed_at = ?
            WHERE id = ?
        """, (
            new_status,
            now(),
            violation_id
        ))

        message = (
            f"Your parking fine of Rs. {violation['amount']} was approved."
            if data.approved
            else "Your parking violation was rejected."
        )

        conn.execute("""
            INSERT INTO alerts (
                plate,
                message,
                created_at
            )
            VALUES (?, ?, ?)
        """, (
            violation["plate"],
            message,
            now()
        ))

    return {
        "message": "Violation reviewed",
        "status": new_status
    }


# ==========================================================
# FINES AND PAYMENTS
# ==========================================================

@app.get("/api/fines")
def list_fines(user=Depends(admin_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM violations
            WHERE status IN ('APPROVED', 'PAID')
            ORDER BY id DESC
        """).fetchall()

    return [row_dict(r) for r in rows]


@app.get("/api/payments")
def list_payments(user=Depends(admin_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM payments
            ORDER BY id DESC
        """).fetchall()

    return [row_dict(r) for r in rows]


@app.post("/api/fines/{violation_id}/payments")
def submit_payment(
    violation_id: int,
    data: PaymentRequest,
    user=Depends(owner_only)
):

    with db() as conn:

        violation = conn.execute("""
            SELECT *
            FROM violations
            WHERE id = ?
        """, (
            violation_id
        )).fetchone()

        if not violation or violation["plate"] != user["plate"]:
            raise HTTPException(404, "Fine not found")

        if violation["status"] != "APPROVED":
            raise HTTPException(400, "Fine is not payable")

        existing = conn.execute("""
            SELECT id
            FROM payments
            WHERE violation_id = ? AND status = 'PENDING'
        """, (
            violation_id
        )).fetchone()

        if existing:
            raise HTTPException(400, "Payment is already submitted")

        conn.execute("""
            INSERT INTO payments (
                violation_id,
                plate,
                amount,
                method,
                reference,
                status,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
        """, (
            violation_id,
            user["plate"],
            violation["amount"],
            data.method,
            data.reference,
            now()
        ))

        conn.execute("""
            INSERT INTO alerts (
                plate,
                message,
                created_at
            )
            VALUES (?, ?, ?)
        """, (
            user["plate"],
            "Your payment details have been submitted for admin verification.",
            now()
        ))

    return {
        "message": "Payment submitted for verification"
    }


@app.patch("/api/payments/{payment_id}/verify")
def verify_payment(
    payment_id: int,
    user=Depends(admin_only)
):

    with db() as conn:

        payment = conn.execute("""
            SELECT *
            FROM payments
            WHERE id = ?
        """, (
            payment_id
        )).fetchone()

        if not payment:
            raise HTTPException(404, "Payment not found")

        if payment["status"] != "PENDING":
            raise HTTPException(400, "Payment already processed")

        conn.execute("""
            UPDATE payments
            SET status = 'VERIFIED', verified_at = ?
            WHERE id = ?
        """, (
            now(),
            payment_id
        ))

        conn.execute("""
            UPDATE violations
            SET status = 'PAID'
            WHERE id = ?
        """, (
            payment["violation_id"]
        ))

        conn.execute("""
            INSERT INTO alerts (
                plate,
                message,
                created_at
            )
            VALUES (?, ?, ?)
        """, (
            payment["plate"],
            "Your payment has been verified. Your fine is marked as paid.",
            now()
        ))

    return {
        "message": "Payment verified successfully"
    }


# ==========================================================
# OWNER PORTAL
# ==========================================================

@app.get("/api/owner/dashboard")
def owner_dashboard(user=Depends(owner_only)):

    with db() as conn:

        fines = conn.execute("""
            SELECT COUNT(*) AS total
            FROM violations
            WHERE plate = ? AND status = 'APPROVED'
        """, (
            user["plate"],
        )).fetchone()["total"]

        paid = conn.execute("""
            SELECT COUNT(*) AS total
            FROM violations
            WHERE plate = ? AND status = 'PAID'
        """, (
            user["plate"],
        )).fetchone()["total"]

        pending = conn.execute("""
            SELECT COUNT(*) AS total
            FROM violations
            WHERE plate = ? AND status = 'PENDING'
        """, (
            user["plate"],
        )).fetchone()["total"]

    return {
        "plate": user["plate"],
        "unpaid_fines": fines,
        "paid_fines": paid,
        "pending_reviews": pending
    }


@app.get("/api/owner/fines")
def owner_fines(user=Depends(owner_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM violations
            WHERE plate = ?
            ORDER BY id DESC
        """, (
            user["plate"],
        )).fetchall()

    return [row_dict(r) for r in rows]


@app.get("/api/owner/payments")
def owner_payments(user=Depends(owner_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM payments
            WHERE plate = ?
            ORDER BY id DESC
        """, (
            user["plate"],
        )).fetchall()

    return [row_dict(r) for r in rows]


@app.get("/api/owner/alerts")
def owner_alerts(user=Depends(owner_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT *
            FROM alerts
            WHERE plate = ?
            ORDER BY id DESC
        """, (
            user["plate"],
        )).fetchall()

    return [row_dict(r) for r in rows]


@app.get("/api/owner/snapshots")
def owner_snapshots(user=Depends(owner_only)):

    with db() as conn:

        rows = conn.execute("""
            SELECT id, plate, evidence_url, description, created_at
            FROM violations
            WHERE plate = ? AND evidence_url != ''
            ORDER BY id DESC
        """, (
            user["plate"],
        )).fetchall()

    return [row_dict(r) for r in rows]


# ==========================================================
# ESP32-CAM - ADMIN SURVEILLANCE
# ==========================================================

class CameraConfigRequest(BaseModel):
    camera_url: str = Field(min_length=8, max_length=300)


@app.get("/api/admin/camera/status")
async def camera_status(user=Depends(admin_only)):

    camera_url = get_camera_url()

    try:

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(8.0, connect=4.0)
        ) as client:

            response = await client.get(
                camera_url + "/capture"
            )

        content_type = response.headers.get(
            "content-type", ""
        ).lower()

        online = (
            response.status_code == 200
            and content_type.startswith("image/")
        )

        return {
            "online": online,
            "camera_url": camera_url,
            "snapshot_url": "/api/admin/camera/snapshot",
            "http_status": response.status_code,
            "content_type": content_type,
            "message": (
                "Camera online"
                if online
                else (
                    f"Camera returned HTTP {response.status_code} "
                    f"({content_type or 'unknown content type'})"
                )
            )
        }

    except httpx.TimeoutException:

        return {
            "online": False,
            "camera_url": camera_url,
            "message": "Camera connection timed out. Check its IP address and Wi-Fi."
        }

    except httpx.RequestError as error:

        return {
            "online": False,
            "camera_url": camera_url,
            "message": f"Cannot reach ESP32-CAM: {error}"
        }


@app.get("/api/admin/camera/snapshot")
async def camera_snapshot(user=Depends(admin_only)):

    camera_url = get_camera_url()

    try:

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(20.0, connect=5.0)
        ) as client:

            response = await client.get(
                camera_url + "/capture"
            )

        if response.status_code != 200:

            raise HTTPException(
                status_code=502,
                detail=(
                    "ESP32-CAM snapshot endpoint returned "
                    f"HTTP {response.status_code}"
                )
            )

        content_type = response.headers.get(
            "content-type", ""
        ).lower()

        if not content_type.startswith("image/jpeg"):

            raise HTTPException(
                status_code=502,
                detail=(
                    "Expected JPEG from ESP32-CAM, received: "
                    f"{content_type or 'unknown content type'}"
                )
            )

        if not response.content:
            raise HTTPException(
                502,
                "ESP32-CAM returned an empty snapshot"
            )

        return Response(
            content=response.content,
            media_type="image/jpeg",
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "Content-Disposition": 'inline; filename="parkguard_snapshot.jpg"'
            }
        )

    except httpx.TimeoutException:

        raise HTTPException(
            504,
            "ESP32-CAM snapshot timed out"
        )

    except httpx.RequestError as error:

        raise HTTPException(
            503,
            f"ESP32-CAM is unreachable: {error}"
        )


@app.patch("/api/admin/camera/config")
def update_camera_config(
    data: CameraConfigRequest,
    user=Depends(admin_only)
):

    camera_url = set_camera_url(data.camera_url)

    return {
        "message": "Camera URL updated",
        "camera_url": camera_url
    }


# ==========================================================
# INITIALIZE DATABASE
# ==========================================================

initialize_database()
