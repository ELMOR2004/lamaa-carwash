# لمعة (Lamaa) — منصة حجز دور غسيل السيارات في الفرع

تطبيق ويب متكامل (PWA) لإدارة وحجز أدوار غسيل السيارات داخل الفرع، مع تتبع لحظي لحالة الغسيل عبر تذكرة رقمية ولوحة تحكم للمشرفين.

## المميزات

- **حجز الدور وإصدار تذكرة رقمية**: يحجز العميل الباقة ويدخل بيانات السيارة ويحصل على رقم دور وكود تذكرة فريد (مثل `LM-1001`) مع رابط متابعة مباشر (`/ticket/{ticket_code}`).
- **متابعة الطابور وحالة الغسيل لحظياً**: عرض عدد السيارات في الانتظار وقيد الغسيل والوقت المتوقع للانتهاء بناءً على عدد المسارات النشطة في الفرع.
- **لوحة تحكم الفرع (`/admin`)**:
  - إدارة الحجوزات وتحديث حالة السيارة (`waiting` ← `washing` ← `ready` ← `delivered` / `cancelled`).
  - إضافة وتعديل وحذف باقات الغسيل وأسعارها ومدتها.
  - تعديل إعدادات الفرع (الاسم، العنوان، ساعات العمل، عدد المسارات النشطة، العملة).
  - تسجيل دخول آمن للمشرفين باستخدام `PBKDF2-SHA256` ورموز `HMAC Bearer`.
- **تطبيق ويب تقدمي (PWA)**: يدعم التثبيت على الهاتف وواجهة عربية كاملة (`RTL`) عبر `manifest.json` و`sw.js`.
- **جاهز للعمل محلياً أو على الإنتاج**: يستخدم `SQLite` افتراضياً محلياً، ويدعم `PostgreSQL` مباشرة عبر متغير البيئة `DATABASE_URL`.

## هيكل المشروع

```text
.
├── main.py             # FastAPI backend + SQLAlchemy models & API endpoints
├── index.html          # Single-page Arabic RTL frontend (Customer + Admin UI)
├── manifest.json       # PWA web app manifest
├── sw.js               # Service Worker for PWA caching
├── icon.svg            # App vector icon
├── icon-192.png        # PWA icon (192x192)
├── icon-512.png        # PWA icon (512x512)
├── requirements.txt    # Python dependencies
├── .env.example        # Sample environment variables
└── .gitignore
```

## التشغيل محلياً

1. **إنشاء بيئة افتراضية وتثبيت الاعتماديات**:

```bash
python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# Linux / macOS
# source .venv/bin/activate

pip install -r requirements.txt
```

2. **تشغيل السيرفر**:

```bash
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

3. **افتح التطبيق في المتصفح**:
   - واجهة العميل: `http://localhost:8000/`
   - لوحة تحكم الفرع: `http://localhost:8000/admin`
   - توثيق الـ API التفاعلي (Swagger): `http://localhost:8000/docs`

> عند أول تشغيل يتم إنشاء قاعدة البيانات المحلية `lamaa.db` تلقائياً مع باقات افتراضية وحساب مشرف مبدئي.

## متغيرات البيئة (Environment Variables)

انسخ `.env.example` إلى `.env` أو عرّف المتغيرات التالية في بيئة التشغيل (خاصة عند النشر على الإنتاج):

| المتغير | الوصف | القيمة الافتراضية |
| --- | --- | --- |
| `DATABASE_URL` | رابط قاعدة البيانات (`SQLite` أو `PostgreSQL`) | `sqlite:///./lamaa.db` |
| `LAMAA_AUTH_SECRET` | مفتاح التوقيع لتوكن تسجيل دخول المشرف | قيمة تطوير افتراضية (يُفضل تغييرها في الإنتاج) |
| `LAMAA_ADMIN_USER` | اسم المستخدم الافتراضي للمشرف | `admin` |
| `LAMAA_ADMIN_PASSWORD` | كلمة المرور الافتراضية للمشرف | `lamaa1234` (غيّرها فوراً في الإنتاج) |

## التقنيات المستخدمة

- **Backend**: Python, FastAPI, Uvicorn, SQLAlchemy, Pydantic
- **Database**: SQLite (Local) / PostgreSQL (Production)
- **Frontend**: HTML5, CSS3, Vanilla JS (RTL Arabic SPA + PWA)
