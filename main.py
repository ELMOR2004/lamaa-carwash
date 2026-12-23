import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import date, datetime
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    func,
)
from sqlalchemy.orm import Session, declarative_base, relationship, sessionmaker

# ---------------------------------------------------------------------------
# Configuration & Database Setup (SQLite locally, PostgreSQL-ready via env)
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent

RAW_DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'lamaa.db'}")
if RAW_DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = RAW_DATABASE_URL.replace("postgres://", "postgresql://", 1)
else:
    DATABASE_URL = RAW_DATABASE_URL

IS_SQLITE = DATABASE_URL.startswith("sqlite")
engine_kwargs = {"connect_args": {"check_same_thread": False}} if IS_SQLITE else {"pool_pre_ping": True}

engine = create_engine(DATABASE_URL, **engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

AUTH_SECRET = os.getenv("LAMAA_AUTH_SECRET", "lamaa-in-branch-carwash-mvp-secret-2026")
DEFAULT_ADMIN_USER = os.getenv("LAMAA_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("LAMAA_ADMIN_PASSWORD", "lamaa1234")
TOKEN_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days

VALID_STATUSES = {"waiting", "washing", "ready", "delivered", "cancelled"}
ACTIVE_QUEUE_STATUSES = {"waiting", "washing"}


# ---------------------------------------------------------------------------
# SQLAlchemy Models
# ---------------------------------------------------------------------------
class Service(Base):
    __tablename__ = "services"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    description = Column(Text, default="", nullable=False)
    price = Column(Integer, nullable=False)
    duration_minutes = Column(Integer, nullable=False)
    badge = Column(String(50), default="", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    sort_order = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=datetime.now, nullable=False)

    bookings = relationship("Booking", back_populates="service")


class Booking(Base):
    __tablename__ = "bookings"

    id = Column(Integer, primary_key=True, index=True)
    ticket_code = Column(String(32), unique=True, index=True, nullable=False)
    queue_date = Column(String(10), index=True, nullable=False)  # YYYY-MM-DD
    queue_number = Column(Integer, nullable=False)

    service_id = Column(Integer, ForeignKey("services.id"), nullable=False)
    service_name = Column(String(120), nullable=False)
    service_price = Column(Integer, nullable=False)
    service_duration = Column(Integer, nullable=False)

    customer_name = Column(String(120), nullable=False)
    customer_phone = Column(String(32), index=True, nullable=False)
    car_model = Column(String(120), nullable=False)
    car_color = Column(String(60), nullable=False)
    plate_number = Column(String(40), default="", nullable=False)
    arrival_time = Column(String(60), default="الآن (حضور فوري)", nullable=False)
    notes = Column(Text, default="", nullable=False)

    status = Column(String(20), default="waiting", index=True, nullable=False)

    created_at = Column(DateTime, default=datetime.now, nullable=False)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now, nullable=False)
    started_at = Column(DateTime, nullable=True)
    ready_at = Column(DateTime, nullable=True)
    delivered_at = Column(DateTime, nullable=True)

    service = relationship("Service", back_populates="bookings")


class AdminUser(Base):
    __tablename__ = "admin_users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(60), unique=True, index=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    display_name = Column(String(120), default="مدير الفرع", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.now, nullable=False)


class BranchSetting(Base):
    __tablename__ = "branch_settings"

    id = Column(Integer, primary_key=True, index=True)
    branch_name = Column(String(120), default="فرع لمعة الرئيسي", nullable=False)
    branch_address = Column(String(200), default="شارع التسعين الشمالي — منطقة الخدمات", nullable=False)
    working_hours = Column(String(100), default="يومياً 9:00 ص – 11:00 م", nullable=False)
    active_bays = Column(Integer, default=2, nullable=False)
    currency = Column(String(20), default="ج.م", nullable=False)


# ---------------------------------------------------------------------------
# Security Helpers (Stdlib PBKDF2-SHA256 + HMAC Bearer Token)
# ---------------------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected_hex = stored_hash.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return hmac.compare_digest(dk.hex(), expected_hex)


def create_access_token(admin_id: int, username: str) -> str:
    payload = {
        "sub": admin_id,
        "username": username,
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(AUTH_SECRET.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def decode_access_token(token: str) -> Optional[dict]:
    try:
        b64, sig = token.split(".", 1)
        expected_sig = hmac.new(AUTH_SECRET.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Seed Data & Lifecycle
# ---------------------------------------------------------------------------
def seed_initial_data(db: Session) -> None:
    if db.query(BranchSetting).count() == 0:
        db.add(
            BranchSetting(
                branch_name="لمعة — الفرع الرئيسي",
                branch_address="محور التسعين — منطقة خدمات السيارات",
                working_hours="يومياً 9:00 صباحاً – 11:00 مساءً",
                active_bays=2,
                currency="ج.م",
            )
        )
        db.commit()

    if db.query(AdminUser).count() == 0:
        db.add(
            AdminUser(
                username=DEFAULT_ADMIN_USER,
                password_hash=hash_password(DEFAULT_ADMIN_PASSWORD),
                display_name="مشرف فرع لمعة",
                is_active=True,
            )
        )
        db.commit()

    if db.query(Service).count() == 0:
        initial_services = [
            Service(
                name="غسيل خارجي فوم",
                description="غسيل خارجي بالرغوة الكثيفة، تنظيف الجنوط والإطارات، تجفيف بالمايكروفايبر وتلميع الكاوتش.",
                price=150,
                duration_minutes=20,
                badge="سريع",
                is_active=True,
                sort_order=1,
            ),
            Service(
                name="غسيل كامل (خارجي + داخلي)",
                description="غسيل خارجي شامل مع شفط وتنظيف الصالون والتابلوه والزجاج وتعطير فاخر للمقصورة.",
                price=280,
                duration_minutes=35,
                badge="الأكثر طلباً",
                is_active=True,
                sort_order=2,
            ),
            Service(
                name="تلميع وتفصيل داخلي VIP",
                description="تنظيف عميق للمقاعد والأرضيات، تعقيم بالبخار، تلميع التابلوه والأبواب، وطبقة واكس حماية خارجي.",
                price=650,
                duration_minutes=75,
                badge="فاخر",
                is_active=True,
                sort_order=3,
            ),
            Service(
                name="غسيل خارجي + واكس مائي",
                description="شطف بالضغط العالي مع فوم ناعم وطبقة واكس مائي لحماية الطلاء ولمعان فوري يدوم.",
                price=210,
                duration_minutes=25,
                badge="",
                is_active=True,
                sort_order=4,
            ),
        ]
        db.add_all(initial_services)
        db.commit()

    # Seed two realistic in-branch cars for today on first run so live queue looks active immediately
    if db.query(Booking).count() == 0:
        services = db.query(Service).order_by(Service.sort_order.asc()).all()
        if len(services) >= 2:
            today = date.today().isoformat()
            now = datetime.now()
            demo_bookings = [
                Booking(
                    ticket_code="LM-1001",
                    queue_date=today,
                    queue_number=1,
                    service_id=services[1].id,
                    service_name=services[1].name,
                    service_price=services[1].price,
                    service_duration=services[1].duration_minutes,
                    customer_name="أحمد منصور",
                    customer_phone="01011223344",
                    car_model="مرسيدس C180",
                    car_color="أسود",
                    plate_number="أ ب ج 4821",
                    arrival_time="الآن (حضور فوري)",
                    status="washing",
                    created_at=now,
                    started_at=now,
                ),
                Booking(
                    ticket_code="LM-1002",
                    queue_date=today,
                    queue_number=2,
                    service_id=services[0].id,
                    service_name=services[0].name,
                    service_price=services[0].price,
                    service_duration=services[0].duration_minutes,
                    customer_name="كريم الشريف",
                    customer_phone="01122334455",
                    car_model="تويوتا كورولا 2023",
                    car_color="فضي",
                    plate_number="س ص ع 905",
                    arrival_time="الآن (حضور فوري)",
                    status="waiting",
                    created_at=now,
                ),
            ]
            db.add_all(demo_bookings)
            db.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="لمعة — منصة حجز دور غسيل السيارات في الفرع",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def require_admin(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> AdminUser:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="يرجى تسجيل الدخول للوصول إلى لوحة تحكم الفرع.",
        )
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="انتهت جلسة الدخول، يرجى تسجيل الدخول مجدداً.",
        )
    admin = db.query(AdminUser).filter(AdminUser.id == payload["sub"], AdminUser.is_active.is_(True)).first()
    if not admin:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="حساب المشرف غير مفعل.",
        )
    return admin


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------
class BookingCreate(BaseModel):
    service_id: int
    customer_name: str = Field(..., min_length=2, max_length=120)
    customer_phone: str = Field(..., min_length=7, max_length=32)
    car_model: str = Field(..., min_length=2, max_length=120)
    car_color: str = Field(..., min_length=2, max_length=60)
    plate_number: Optional[str] = Field(default="", max_length=40)
    arrival_time: Optional[str] = Field(default="الآن (حضور فوري)", max_length=60)
    notes: Optional[str] = Field(default="", max_length=400)


class StatusUpdate(BaseModel):
    status: str


class AdminLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=60)
    password: str = Field(..., min_length=1, max_length=120)


class ServiceCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: str = Field(default="", max_length=500)
    price: int = Field(..., ge=1, le=100000)
    duration_minutes: int = Field(..., ge=5, le=600)
    badge: str = Field(default="", max_length=50)
    is_active: bool = True
    sort_order: int = 0


class ServiceUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=500)
    price: Optional[int] = Field(default=None, ge=1, le=100000)
    duration_minutes: Optional[int] = Field(default=None, ge=5, le=600)
    badge: Optional[str] = Field(default=None, max_length=50)
    is_active: Optional[bool] = None
    sort_order: Optional[int] = None


class SettingsUpdate(BaseModel):
    branch_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    branch_address: Optional[str] = Field(default=None, max_length=200)
    working_hours: Optional[str] = Field(default=None, max_length=100)
    active_bays: Optional[int] = Field(default=None, ge=1, le=20)
    currency: Optional[str] = Field(default=None, min_length=1, max_length=20)


# ---------------------------------------------------------------------------
# Queue Calculation & Serialization Helpers
# ---------------------------------------------------------------------------
def get_branch_settings(db: Session) -> BranchSetting:
    setting = db.query(BranchSetting).first()
    if not setting:
        setting = BranchSetting()
        db.add(setting)
        db.commit()
        db.refresh(setting)
    return setting


def normalize_phone(phone: str) -> str:
    # Convert Arabic-Indic numerals to Western digits and strip spaces/dashes
    arabic_digits = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")
    cleaned = phone.translate(arabic_digits).strip()
    return "".join(ch for ch in cleaned if ch.isdigit() or ch == "+")


def estimate_wait_minutes(db: Session, queue_date: str, before_queue_number: Optional[int] = None) -> int:
    settings = get_branch_settings(db)
    bays = max(1, settings.active_bays)

    washing_q = db.query(Booking).filter(Booking.queue_date == queue_date, Booking.status == "washing")
    waiting_q = db.query(Booking).filter(Booking.queue_date == queue_date, Booking.status == "waiting")

    if before_queue_number is not None:
        waiting_q = waiting_q.filter(Booking.queue_number < before_queue_number)

    washing_cars = washing_q.all()
    waiting_cars = waiting_q.all()

    # If bays are currently free and nobody is waiting ahead, wait is 0 minutes
    if len(waiting_cars) == 0 and len(washing_cars) < bays:
        return 0

    # Estimate remaining time of currently washing cars (approx half duration remaining, min 5 min)
    remaining_washing = sum(max(5, int(b.service_duration * 0.5)) for b in washing_cars)
    waiting_total = sum(b.service_duration for b in waiting_cars)

    total_workload = remaining_washing + waiting_total
    return max(5, round(total_workload / bays))


def serialize_service(s: Service) -> dict:
    return {
        "id": s.id,
        "name": s.name,
        "description": s.description,
        "price": s.price,
        "duration_minutes": s.duration_minutes,
        "badge": s.badge,
        "is_active": s.is_active,
        "sort_order": s.sort_order,
    }


def serialize_booking(db: Session, b: Booking) -> dict:
    cars_ahead = 0
    estimated_wait = 0
    if b.status == "waiting":
        cars_ahead = (
            db.query(Booking)
            .filter(
                Booking.queue_date == b.queue_date,
                Booking.status == "waiting",
                Booking.queue_number < b.queue_number,
            )
            .count()
        )
        estimated_wait = estimate_wait_minutes(db, b.queue_date, before_queue_number=b.queue_number)
    elif b.status == "washing":
        cars_ahead = 0
        estimated_wait = max(5, int(b.service_duration * 0.5))

    return {
        "id": b.id,
        "ticket_code": b.ticket_code,
        "queue_date": b.queue_date,
        "queue_number": b.queue_number,
        "service_id": b.service_id,
        "service_name": b.service_name,
        "service_price": b.service_price,
        "service_duration": b.service_duration,
        "customer_name": b.customer_name,
        "customer_phone": b.customer_phone,
        "car_model": b.car_model,
        "car_color": b.car_color,
        "plate_number": b.plate_number,
        "arrival_time": b.arrival_time,
        "notes": b.notes,
        "status": b.status,
        "cars_ahead": cars_ahead,
        "estimated_wait_minutes": estimated_wait,
        "created_at": b.created_at.isoformat() if b.created_at else None,
        "updated_at": b.updated_at.isoformat() if b.updated_at else None,
        "started_at": b.started_at.isoformat() if b.started_at else None,
        "ready_at": b.ready_at.isoformat() if b.ready_at else None,
        "delivered_at": b.delivered_at.isoformat() if b.delivered_at else None,
    }


def generate_ticket_code(db: Session) -> str:
    last_id = db.query(func.max(Booking.id)).scalar() or 0
    candidate_num = 1001 + last_id
    while True:
        code = f"LM-{candidate_num}"
        if db.query(Booking).filter(Booking.ticket_code == code).first() is None:
            return code
        candidate_num += 1


# ---------------------------------------------------------------------------
# Public API Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "app": "lamaa",
        "database": "sqlite" if IS_SQLITE else "postgresql",
    }


@app.get("/api/services")
def list_public_services(db: Session = Depends(get_db)):
    services = (
        db.query(Service)
        .filter(Service.is_active.is_(True))
        .order_by(Service.sort_order.asc(), Service.id.asc())
        .all()
    )
    settings = get_branch_settings(db)
    return {
        "currency": settings.currency,
        "services": [serialize_service(s) for s in services],
    }


@app.get("/api/queue/status")
def get_queue_status(db: Session = Depends(get_db)):
    today = date.today().isoformat()
    settings = get_branch_settings(db)

    today_bookings = (
        db.query(Booking)
        .filter(Booking.queue_date == today)
        .order_by(Booking.queue_number.asc())
        .all()
    )

    waiting = [b for b in today_bookings if b.status == "waiting"]
    washing = [b for b in today_bookings if b.status == "washing"]
    ready = [b for b in today_bookings if b.status == "ready"]
    max_num = max((b.queue_number for b in today_bookings), default=0)

    estimated_wait = estimate_wait_minutes(db, today)

    return {
        "date": today,
        "waiting_count": len(waiting),
        "washing_count": len(washing),
        "ready_count": len(ready),
        "next_queue_number": max_num + 1,
        "estimated_wait_minutes": estimated_wait,
        "currently_washing": [
            {
                "queue_number": b.queue_number,
                "car_model": b.car_model,
                "service_name": b.service_name,
            }
            for b in washing
        ],
        "branch": {
            "branch_name": settings.branch_name,
            "branch_address": settings.branch_address,
            "working_hours": settings.working_hours,
            "active_bays": settings.active_bays,
            "currency": settings.currency,
        },
    }


@app.post("/api/bookings", status_code=status.HTTP_201_CREATED)
def create_booking(payload: BookingCreate, db: Session = Depends(get_db)):
    service = db.query(Service).filter(Service.id == payload.service_id, Service.is_active.is_(True)).first()
    if not service:
        raise HTTPException(status_code=404, detail="الباقة المختارة غير متاحة حالياً.")

    clean_phone = normalize_phone(payload.customer_phone)
    if len(clean_phone) < 7:
        raise HTTPException(status_code=400, detail="يرجى إدخال رقم موبايل صحيح.")

    today = date.today().isoformat()
    max_queue_num = (
        db.query(func.max(Booking.queue_number))
        .filter(Booking.queue_date == today)
        .scalar()
        or 0
    )

    booking = Booking(
        ticket_code=generate_ticket_code(db),
        queue_date=today,
        queue_number=max_queue_num + 1,
        service_id=service.id,
        service_name=service.name,
        service_price=service.price,
        service_duration=service.duration_minutes,
        customer_name=payload.customer_name.strip(),
        customer_phone=clean_phone,
        car_model=payload.car_model.strip(),
        car_color=payload.car_color.strip(),
        plate_number=(payload.plate_number or "").strip(),
        arrival_time=(payload.arrival_time or "الآن (حضور فوري)").strip(),
        notes=(payload.notes or "").strip(),
        status="waiting",
    )
    db.add(booking)
    db.commit()
    db.refresh(booking)

    settings = get_branch_settings(db)
    return {
        "message": "تم تأكيد حجز دورك بنجاح!",
        "currency": settings.currency,
        "booking": serialize_booking(db, booking),
    }


@app.get("/api/tickets/lookup")
def lookup_ticket(q: str = Query(..., min_length=2), db: Session = Depends(get_db)):
    query_str = q.strip()
    upper_code = query_str.upper()
    clean_phone = normalize_phone(query_str)

    # First try exact ticket_code match
    by_code = db.query(Booking).filter(func.upper(Booking.ticket_code) == upper_code).first()
    settings = get_branch_settings(db)

    if by_code:
        return {
            "currency": settings.currency,
            "tickets": [serialize_booking(db, by_code)],
        }

    # Otherwise search by phone number (exact or suffix match)
    if len(clean_phone) >= 6:
        matches = (
            db.query(Booking)
            .filter(Booking.customer_phone.contains(clean_phone))
            .order_by(Booking.created_at.desc())
            .limit(10)
            .all()
        )
        if matches:
            return {
                "currency": settings.currency,
                "tickets": [serialize_booking(db, b) for b in matches],
            }

    raise HTTPException(
        status_code=404,
        detail="لم يتم العثور على تذكرة بهذا الكود أو رقم الموبايل.",
    )


@app.get("/api/tickets/{ticket_code}")
def get_ticket_by_code(ticket_code: str, db: Session = Depends(get_db)):
    booking = db.query(Booking).filter(func.upper(Booking.ticket_code) == ticket_code.strip().upper()).first()
    if not booking:
        raise HTTPException(status_code=404, detail="التذكرة غير موجودة.")
    settings = get_branch_settings(db)
    return {
        "currency": settings.currency,
        "booking": serialize_booking(db, booking),
    }


# ---------------------------------------------------------------------------
# Admin API Endpoints
# ---------------------------------------------------------------------------
@app.post("/api/admin/login")
def admin_login(payload: AdminLoginRequest, db: Session = Depends(get_db)):
    admin = (
        db.query(AdminUser)
        .filter(AdminUser.username == payload.username.strip(), AdminUser.is_active.is_(True))
        .first()
    )
    if not admin or not verify_password(payload.password, admin.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="اسم المستخدم أو كلمة المرور غير صحيحة.",
        )

    token = create_access_token(admin.id, admin.username)
    return {
        "token": token,
        "admin": {
            "id": admin.id,
            "username": admin.username,
            "display_name": admin.display_name,
        },
    }


@app.get("/api/admin/me")
def admin_me(admin: AdminUser = Depends(require_admin)):
    return {
        "id": admin.id,
        "username": admin.username,
        "display_name": admin.display_name,
    }


@app.get("/api/admin/bookings")
def admin_list_bookings(
    booking_date: Optional[str] = Query(default=None, alias="date"),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    target_date = booking_date or date.today().isoformat()
    settings = get_branch_settings(db)

    all_day = (
        db.query(Booking)
        .filter(Booking.queue_date == target_date)
        .order_by(Booking.queue_number.asc())
        .all()
    )

    stats = {
        "total": len(all_day),
        "waiting": sum(1 for b in all_day if b.status == "waiting"),
        "washing": sum(1 for b in all_day if b.status == "washing"),
        "ready": sum(1 for b in all_day if b.status == "ready"),
        "delivered": sum(1 for b in all_day if b.status == "delivered"),
        "cancelled": sum(1 for b in all_day if b.status == "cancelled"),
        "revenue": sum(b.service_price for b in all_day if b.status in {"ready", "delivered"}),
    }

    if status_filter == "active":
        filtered = [b for b in all_day if b.status in {"waiting", "washing", "ready"}]
    elif status_filter and status_filter in VALID_STATUSES:
        filtered = [b for b in all_day if b.status == status_filter]
    else:
        filtered = all_day

    return {
        "date": target_date,
        "currency": settings.currency,
        "stats": stats,
        "branch": {
            "branch_name": settings.branch_name,
            "branch_address": settings.branch_address,
            "working_hours": settings.working_hours,
            "active_bays": settings.active_bays,
            "currency": settings.currency,
        },
        "bookings": [serialize_booking(db, b) for b in filtered],
    }


@app.patch("/api/admin/bookings/{booking_id}/status")
def admin_update_booking_status(
    booking_id: int,
    payload: StatusUpdate,
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    new_status = payload.status.strip().lower()
    if new_status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail="حالة الحجز غير صالحة.")

    booking = db.query(Booking).filter(Booking.id == booking_id).first()
    if not booking:
        raise HTTPException(status_code=404, detail="الحجز غير موجود.")

    now = datetime.now()
    booking.status = new_status
    booking.updated_at = now
    if new_status == "washing" and booking.started_at is None:
        booking.started_at = now
    elif new_status == "ready":
        booking.ready_at = now
    elif new_status == "delivered":
        booking.delivered_at = now

    db.commit()
    db.refresh(booking)

    return {
        "message": "تم تحديث حالة السيارة بنجاح.",
        "booking": serialize_booking(db, booking),
    }


@app.get("/api/admin/services")
def admin_list_services(
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    services = db.query(Service).order_by(Service.sort_order.asc(), Service.id.asc()).all()
    settings = get_branch_settings(db)
    return {
        "currency": settings.currency,
        "services": [serialize_service(s) for s in services],
    }


@app.post("/api/admin/services", status_code=status.HTTP_201_CREATED)
def admin_create_service(
    payload: ServiceCreate,
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    max_order = db.query(func.max(Service.sort_order)).scalar() or 0
    service = Service(
        name=payload.name.strip(),
        description=payload.description.strip(),
        price=payload.price,
        duration_minutes=payload.duration_minutes,
        badge=payload.badge.strip(),
        is_active=payload.is_active,
        sort_order=payload.sort_order if payload.sort_order > 0 else max_order + 1,
    )
    db.add(service)
    db.commit()
    db.refresh(service)
    return {"message": "تمت إضافة الباقة بنجاح.", "service": serialize_service(service)}


@app.put("/api/admin/services/{service_id}")
def admin_update_service(
    service_id: int,
    payload: ServiceUpdate,
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    service = db.query(Service).filter(Service.id == service_id).first()
    if not service:
        raise HTTPException(status_code=404, detail="الباقة غير موجودة.")

    if payload.name is not None:
        service.name = payload.name.strip()
    if payload.description is not None:
        service.description = payload.description.strip()
    if payload.price is not None:
        service.price = payload.price
    if payload.duration_minutes is not None:
        service.duration_minutes = payload.duration_minutes
    if payload.badge is not None:
        service.badge = payload.badge.strip()
    if payload.is_active is not None:
        service.is_active = payload.is_active
    if payload.sort_order is not None:
        service.sort_order = payload.sort_order

    db.commit()
    db.refresh(service)
    return {"message": "تم تحديث الباقة بنجاح.", "service": serialize_service(service)}


@app.delete("/api/admin/services/{service_id}")
def admin_delete_service(
    service_id: int,
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    service = db.query(Service).filter(Service.id == service_id).first()
    if not service:
        raise HTTPException(status_code=404, detail="الباقة غير موجودة.")

    used_count = db.query(Booking).filter(Booking.service_id == service_id).count()
    if used_count > 0:
        service.is_active = False
        db.commit()
        return {"message": "تم إخفاء الباقة لأنها مرتبطة بحجوزات سابقة.", "deactivated": True}

    db.delete(service)
    db.commit()
    return {"message": "تم حذف الباقة بنجاح.", "deleted": True}


@app.patch("/api/admin/settings")
def admin_update_settings(
    payload: SettingsUpdate,
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    settings = get_branch_settings(db)
    if payload.branch_name is not None:
        settings.branch_name = payload.branch_name.strip()
    if payload.branch_address is not None:
        settings.branch_address = payload.branch_address.strip()
    if payload.working_hours is not None:
        settings.working_hours = payload.working_hours.strip()
    if payload.active_bays is not None:
        settings.active_bays = payload.active_bays
    if payload.currency is not None:
        settings.currency = payload.currency.strip()

    db.commit()
    db.refresh(settings)
    return {
        "message": "تم حفظ إعدادات الفرع.",
        "branch": {
            "branch_name": settings.branch_name,
            "branch_address": settings.branch_address,
            "working_hours": settings.working_hours,
            "active_bays": settings.active_bays,
            "currency": settings.currency,
        },
    }


# ---------------------------------------------------------------------------
# PWA Assets & Single-Page Frontend Routes
# ---------------------------------------------------------------------------
@app.get("/manifest.json")
def serve_manifest():
    path = BASE_DIR / "manifest.json"
    if not path.exists():
        return JSONResponse({"error": "manifest not found"}, status_code=404)
    return FileResponse(path, media_type="application/manifest+json")


@app.get("/sw.js")
def serve_sw():
    path = BASE_DIR / "sw.js"
    if not path.exists():
        return JSONResponse({"error": "sw not found"}, status_code=404)
    return FileResponse(
        path,
        media_type="application/javascript",
        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
    )


@app.get("/icon.svg")
def serve_icon_svg():
    path = BASE_DIR / "icon.svg"
    if not path.exists():
        return JSONResponse({"error": "icon not found"}, status_code=404)
    return FileResponse(path, media_type="image/svg+xml")


@app.get("/icon-192.png")
def serve_icon_192():
    path = BASE_DIR / "icon-192.png"
    if not path.exists():
        return JSONResponse({"error": "icon not found"}, status_code=404)
    return FileResponse(path, media_type="image/png")


@app.get("/icon-512.png")
def serve_icon_512():
    path = BASE_DIR / "icon-512.png"
    if not path.exists():
        return JSONResponse({"error": "icon not found"}, status_code=404)
    return FileResponse(path, media_type="image/png")


def _serve_index():
    index_path = BASE_DIR / "index.html"
    if not index_path.exists():
        return HTMLResponse("<h1>index.html not found</h1>", status_code=404)
    return FileResponse(index_path, media_type="text/html; charset=utf-8")


@app.get("/", response_class=HTMLResponse)
def serve_home():
    return _serve_index()


@app.get("/admin", response_class=HTMLResponse)
def serve_admin():
    return _serve_index()


@app.get("/ticket/{ticket_code}", response_class=HTMLResponse)
def serve_ticket_page(ticket_code: str):
    return _serve_index()
