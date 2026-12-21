from fastapi import FastAPI, HTTPException, Header, Depends, UploadFile, File, Form
from pydantic import BaseModel, Field
from typing import Optional, Literal
from datetime import datetime, timezone
from contextlib import asynccontextmanager
import sqlite3, os, uuid, hashlib, json, hmac, secrets, base64, mimetypes, io, warnings
from PIL import Image, UnidentifiedImageError
Image.MAX_IMAGE_PIXELS = 20_000_000
from pathlib import Path
import httpx

DB_PATH = os.getenv('GECOL_DB', os.path.join(os.path.dirname(__file__), '..', 'gecol.sqlite3'))
@asynccontextmanager
async def lifespan(app):
    init()
    yield

app = FastAPI(title='GECOL Core API', version='0.9.0', description='GECOL independent prototype. All meter/network information is simulated unless an approved live integration is configured.', lifespan=lifespan)

@app.middleware('http')
async def add_security_headers(request, call_next):
    response=await call_next(request)
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['Referrer-Policy']='strict-origin-when-cross-origin'
    response.headers['Permissions-Policy']='geolocation=(), camera=(), microphone=()'
    path=request.url.path
    if path.startswith(('/citizens/','/reports/intake','/admin/','/incidents','/crews/')):
        response.headers['Cache-Control']='no-store'
    return response

# Authentication is opt-in for local evaluation. Enable it in hosted environments.
AUTH_ENABLED = os.getenv('GECOL_AUTH_ENABLED', 'false').lower() == 'true'
ROLE_TOKENS = {
    'admin': os.getenv('GECOL_ADMIN_TOKEN', ''),
    'dispatcher': os.getenv('GECOL_DISPATCHER_TOKEN', ''),
    'crew': os.getenv('GECOL_CREW_TOKEN', ''),
    'citizen': os.getenv('GECOL_CITIZEN_TOKEN', ''),
}
def require_roles(*allowed):
    def dependency(authorization: Optional[str] = Header(default=None)):
        if not AUTH_ENABLED: return {'role':'development_admin','subject':'local-development'}
        if not authorization or not authorization.startswith('Bearer '):
            raise HTTPException(401, 'Bearer token required')
        token=authorization[7:]
        for role, configured in ROLE_TOKENS.items():
            if configured and hmac.compare_digest(hashlib.sha256(token.encode()).digest(),hashlib.sha256(configured.encode()).digest()):
                if role not in allowed: raise HTTPException(403, 'Insufficient role')
                return {'role':role,'subject':role}
        raise HTTPException(401, 'Invalid token')
    return dependency
def audit(c, actor, action, entity_type, entity_id, details=None):
    c.execute('INSERT INTO audit_log(id,actor,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?,?)',
              (str(uuid.uuid4()), actor.get('subject','system'), action, entity_type, entity_id, json.dumps(details or {}, ensure_ascii=False), now()))

def db():
    c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; return c

def now(): return datetime.now(timezone.utc).isoformat()


def require_citizen_session(authorization: Optional[str] = Header(default=None)):
    """Validate an opaque, expiring citizen session; never trust a phone supplied by the browser."""
    if not authorization or not authorization.startswith('Bearer '):
        raise HTTPException(401, 'Citizen session required')
    token = authorization[7:].strip()
    if len(token) < 32:
        raise HTTPException(401, 'Invalid citizen session')
    c = db()
    row = c.execute('SELECT phone, expires_at FROM citizen_sessions WHERE token_hash=?',
                    (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    c.close()
    if not row or datetime.fromisoformat(row['expires_at']) <= datetime.now(timezone.utc):
        raise HTTPException(401, 'Citizen session expired; verify your phone again')
    return row['phone']


def ensure_session_phone(session_phone: str, requested_phone: str):
    if not hmac.compare_digest(session_phone, requested_phone):
        raise HTTPException(403, 'This session cannot access another citizen account')

def init():
    c=db(); c.executescript('''
    CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, region TEXT NOT NULL, category TEXT NOT NULL, description TEXT NOT NULL, lat REAL, lon REAL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, reporter_ref TEXT NOT NULL, description TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS crews(id TEXT PRIMARY KEY, name TEXT NOT NULL, region TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'available');
    CREATE TABLE IF NOT EXISTS crew_locations(id INTEGER PRIMARY KEY AUTOINCREMENT, crew_id TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL, accuracy REAL, recorded_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS assignments(id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, crew_id TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS notices(id TEXT PRIMARY KEY, region TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit_log(id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS incident_events(id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, event_type TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS phone_verifications(phone TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires_at TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, attempt_count INTEGER NOT NULL DEFAULT 0, locked_until TEXT, last_sent_at TEXT);
    CREATE TABLE IF NOT EXISTS citizen_sessions(token_hash TEXT PRIMARY KEY, phone TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS meter_links(phone TEXT NOT NULL, meter_serial TEXT NOT NULL UNIQUE, linked_at TEXT NOT NULL, PRIMARY KEY(phone,meter_serial));
    CREATE TABLE IF NOT EXISTS report_intake(id TEXT PRIMARY KEY, phone TEXT NOT NULL, meter_serial TEXT NOT NULL, region TEXT NOT NULL, description TEXT NOT NULL, photo_path TEXT, photo_mime TEXT, ai_category TEXT, ai_summary TEXT, ai_confidence REAL, ai_model TEXT, ai_analyzed_at TEXT, citizen_decision TEXT NOT NULL, review_status TEXT NOT NULL, reviewer_note TEXT, incident_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS citizen_report_trust(phone TEXT PRIMARY KEY, confirmed_false_count INTEGER NOT NULL DEFAULT 0, warning_level INTEGER NOT NULL DEFAULT 0, legal_review_required INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL);
    ''');
    cols={row['name'] for row in c.execute('PRAGMA table_info(phone_verifications)').fetchall()}
    if 'attempt_count' not in cols: c.execute('ALTER TABLE phone_verifications ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0')
    if 'locked_until' not in cols: c.execute('ALTER TABLE phone_verifications ADD COLUMN locked_until TEXT')
    if 'last_sent_at' not in cols: c.execute('ALTER TABLE phone_verifications ADD COLUMN last_sent_at TEXT')
    report_cols={row['name'] for row in c.execute('PRAGMA table_info(report_intake)').fetchall()}
    if 'ai_model' not in report_cols: c.execute('ALTER TABLE report_intake ADD COLUMN ai_model TEXT')
    if 'ai_analyzed_at' not in report_cols: c.execute('ALTER TABLE report_intake ADD COLUMN ai_analyzed_at TEXT')
    c.commit(); c.close()


class ReportIn(BaseModel):
    region: str = Field(min_length=2, max_length=100)
    category: str = Field(min_length=2, max_length=80)
    description: str = Field(min_length=3, max_length=2000)
    reporter_ref: str = Field(min_length=2, max_length=100)
    lat: Optional[float] = None
    lon: Optional[float] = None

class CrewIn(BaseModel):
    name: str
    region: str

class LocationIn(BaseModel):
    lat: float; lon: float; accuracy: Optional[float] = None

class NoticeIn(BaseModel):
    region: str
    kind: Literal['maintenance','load_warning','service_update']
    title: str
    message: str

class StatusIn(BaseModel):
    status: Literal['assigned','en_route','arrived','repairing','resolved','cancelled']


class PhoneIn(BaseModel):
    phone: str = Field(min_length=8, max_length=20)

class VerifyPhoneIn(BaseModel):
    phone: str
    code: str = Field(min_length=4, max_length=8)

class MeterLinkIn(BaseModel):
    phone: str
    meter_serial: str = Field(min_length=3, max_length=80)

class CitizenDecisionIn(BaseModel):
    decision: Literal['confirm','correct','unsure']
    corrected_category: Optional[str] = Field(default=None, max_length=80)

class ReviewIn(BaseModel):
    decision: Literal['approve','reject','need_info']
    note: Optional[str] = Field(default=None, max_length=1000)
    finding: Optional[Literal['unverified','false_intentionally','duplicate','other']] = None

OTP_PEPPER=os.getenv('GECOL_OTP_PEPPER') or secrets.token_hex(32)
def otp_digest(code: str) -> str:
    return hmac.new(OTP_PEPPER.encode(),code.encode(),hashlib.sha256).hexdigest()

@app.post('/citizens/phone/start-verification')
def start_phone_verification(x: PhoneIn):
    # A real SMS gateway is intentionally not simulated as if it had sent a message.
    c=db(); prior=c.execute('SELECT locked_until,last_sent_at FROM phone_verifications WHERE phone=?',(x.phone,)).fetchone()
    current=datetime.now(timezone.utc)
    if prior and prior['locked_until'] and datetime.fromisoformat(prior['locked_until'])>current:
        c.close(); raise HTTPException(429,'Verification temporarily locked; wait before requesting another code')
    if prior and prior['last_sent_at'] and (current-datetime.fromisoformat(prior['last_sent_at'])).total_seconds()<60:
        c.close(); raise HTTPException(429,'Please wait 60 seconds before requesting another code')
    code=f'{secrets.randbelow(1000000):06d}'
    expires=(current.timestamp()+300)
    c.execute('INSERT OR REPLACE INTO phone_verifications(phone,code_hash,expires_at,verified,attempt_count,locked_until,last_sent_at) VALUES(?,?,?,0,0,NULL,?)',
              (x.phone,otp_digest(code),datetime.fromtimestamp(expires,timezone.utc).isoformat(),current.isoformat())); c.commit(); c.close()
    if os.getenv('GECOL_SMS_PROVIDER_CONFIGURED','false').lower()!='true':
        result={'phone':x.phone,'status':'sms_provider_not_configured','message':'لم يتم إرسال رسالة فعلية. يلزم إعداد مزود رسائل SMS.'}
        if os.getenv('GECOL_EXPOSE_DEV_OTP','false').lower()=='true': result['development_code']=code
        return result
    return {'phone':x.phone,'status':'provider_adapter_required','message':'بيانات المزود موجودة لكن موصل الإرسال الفعلي لم يُفعّل بعد.'}

@app.post('/citizens/phone/verify')
def verify_phone(x: VerifyPhoneIn):
    c=db(); row=c.execute('SELECT code_hash,expires_at,attempt_count,locked_until FROM phone_verifications WHERE phone=?',(x.phone,)).fetchone()
    current=datetime.now(timezone.utc)
    if not row:
        c.close(); raise HTTPException(400,'Invalid or expired verification code')
    if row['locked_until'] and datetime.fromisoformat(row['locked_until'])>current:
        c.close(); raise HTTPException(429,'Verification temporarily locked; request a new code later')
    valid=(datetime.fromisoformat(row['expires_at'])>=current and hmac.compare_digest(row['code_hash'],otp_digest(x.code)))
    if not valid:
        attempts=row['attempt_count']+1
        from datetime import timedelta
        lock=(current.replace(microsecond=0)+timedelta(minutes=15)).isoformat() if attempts>=5 else None
        c.execute('UPDATE phone_verifications SET attempt_count=?,locked_until=? WHERE phone=?',(attempts,lock,x.phone)); c.commit(); c.close()
        raise HTTPException(429 if attempts>=5 else 400,'Too many attempts; request a new code' if attempts>=5 else 'Invalid or expired verification code')
    c.execute('UPDATE phone_verifications SET verified=1,attempt_count=0,locked_until=NULL WHERE phone=?',(x.phone,))
    c.execute('DELETE FROM citizen_sessions WHERE phone=?',(x.phone,))
    token = secrets.token_urlsafe(32)
    from datetime import timedelta
    expires = (current + timedelta(hours=12)).isoformat()
    c.execute('INSERT INTO citizen_sessions(token_hash,phone,expires_at,created_at) VALUES(?,?,?,?)',
              (hashlib.sha256(token.encode()).hexdigest(), x.phone, expires, now()))
    c.commit(); c.close()
    return {'phone_verified':True,'phone':x.phone,'session_token':token,'session_expires_at':expires}

@app.post('/citizens/meters/link')
def link_meter(x: MeterLinkIn, session_phone: str = Depends(require_citizen_session)):
    ensure_session_phone(session_phone, x.phone)
    c=db(); v=c.execute('SELECT verified FROM phone_verifications WHERE phone=?',(x.phone,)).fetchone()
    if not v or not v['verified']:
        c.close(); raise HTTPException(403,'Verify phone number before linking a meter')
    try:
        c.execute('INSERT INTO meter_links(phone,meter_serial,linked_at) VALUES(?,?,?)',(x.phone,x.meter_serial,now())); c.commit()
    except sqlite3.IntegrityError:
        c.close(); raise HTTPException(409,'Meter is already linked to an account')
    c.close(); return {'linked':True,'meter_serial':x.meter_serial,'phone':x.phone}

async def analyze_photo_with_provider(photo_bytes: bytes, mime: str, description: str):
    key=os.getenv('OPENAI_API_KEY','').strip()
    if not key: return {'status':'provider_not_configured','category':None,'summary':'لم يُنفذ تحليل آلي؛ مفتاح مزود الذكاء الاصطناعي غير مضبوط.','confidence':None,'model':None,'analyzed_at':None}
    data_url=f'data:{mime};base64,{base64.b64encode(photo_bytes).decode()}'
    payload={'model':os.getenv('GECOL_VISION_MODEL','gpt-4.1-mini'),'input':[{'role':'user','content':[{'type':'input_text','text':'حلل الصورة لغرض فرز بلاغ كهرباء فقط. لا تجزم بسبب غير ظاهر. أعد JSON موجزًا بمفاتيح category وsummary وconfidence وsafety_warning. وصف المواطن: '+description},{'type':'input_image','image_url':data_url}]}]}
    try:
        async with httpx.AsyncClient(timeout=45) as client:
            r=await client.post('https://api.openai.com/v1/responses',headers={'Authorization':f'Bearer {key}','Content-Type':'application/json'},json=payload)
        r.raise_for_status(); body=r.json()
        text_out=' '.join(part.get('text','') for item in body.get('output',[]) for part in item.get('content',[]) if part.get('type')=='output_text')
        parsed=json.loads(text_out[text_out.find('{'):text_out.rfind('}')+1])
        conf=parsed.get('confidence')
        if conf is not None: conf=max(0,min(1,float(conf)))
        return {'status':'analyzed','category':str(parsed.get('category','needs_review'))[:80],'summary':str(parsed.get('summary',''))[:1200],'confidence':conf,'safety_warning':str(parsed.get('safety_warning',''))[:500],'model':os.getenv('GECOL_VISION_MODEL','gpt-4.1-mini'),'analyzed_at':now()}
    except Exception:
        return {'status':'analysis_failed','category':None,'summary':'تعذر إكمال التحليل. سيبقى البلاغ للمراجعة البشرية دون استنتاج آلي.','confidence':None,'model':os.getenv('GECOL_VISION_MODEL','gpt-4.1-mini'),'analyzed_at':now()}


@app.get('/citizens/{phone}/meters')
def citizen_meters(phone: str, session_phone: str = Depends(require_citizen_session)):
    ensure_session_phone(session_phone, phone)
    c=db()
    v=c.execute('SELECT verified FROM phone_verifications WHERE phone=?',(phone,)).fetchone()
    if not v or not v['verified']:
        c.close(); raise HTTPException(403,'Phone verification required')
    rows=c.execute('SELECT meter_serial,linked_at FROM meter_links WHERE phone=? ORDER BY linked_at DESC',(phone,)).fetchall()
    c.close()
    return {'phone':phone,'meters':[dict(r) for r in rows],'live_data_connected':False,
            'message':'بيانات العدادات الفعلية غير متصلة في بيئة الاختبار.'}

@app.get('/citizens/{phone}/reports')
def citizen_reports(phone: str, session_phone: str = Depends(require_citizen_session)):
    ensure_session_phone(session_phone, phone)
    c=db()
    v=c.execute('SELECT verified FROM phone_verifications WHERE phone=?',(phone,)).fetchone()
    if not v or not v['verified']:
        c.close(); raise HTTPException(403,'Phone verification required')
    rows=c.execute('''SELECT id,region,description,ai_category,review_status,reviewer_note,incident_id,created_at,updated_at
                      FROM report_intake WHERE phone=? ORDER BY created_at DESC''',(phone,)).fetchall()
    c.close()
    return {'reports':[dict(r) for r in rows]}


@app.get('/citizens/{phone}/consumption')
def citizen_consumption(phone: str, meter_serial: str, session_phone: str = Depends(require_citizen_session)):
    """Return clearly identified independent demo readings; no live meter connector exists."""
    ensure_session_phone(session_phone, phone)
    c=db()
    linked=c.execute('SELECT 1 FROM meter_links WHERE phone=? AND meter_serial=?',(phone,meter_serial)).fetchone()
    c.close()
    if not linked:
        raise HTTPException(404,'Meter is not linked to this citizen account')
    # Deterministic fixtures make demos repeatable without implying telemetry from a GECOL meter.
    offset=sum(meter_serial.encode('utf-8')) % 13
    values=[18,21,17,24,20,22,19]
    days=['السبت','الأحد','الإثنين','الثلاثاء','الأربعاء','الخميس','الجمعة']
    readings=[{'day':day,'kwh':value + offset} for day,value in zip(days,values)]
    total=sum(point['kwh'] for point in readings)
    return {'meter_serial':meter_serial,'data_mode':'independent_demo','is_demo':True,
            'source':'GECOL National Platform independent demo fixture','unit':'kWh',
            'period':'آخر 7 أيام (قيم عرض ثابتة وليست قراءات عداد)',
            'total_kwh':total,'average_daily_kwh':round(total/7,1),'readings':readings,
            'live_meter_connected':False,'device_level_analysis_available':False,
            'notice':'قيم تجريبية ثابتة للعرض والاختبار فقط؛ لا تمثل استهلاك هذا المنزل ولا تأتي من عداد حقيقي.'}


@app.post('/citizens/session/revoke')
def revoke_citizen_session(session_phone: str = Depends(require_citizen_session), authorization: Optional[str] = Header(default=None)):
    token=authorization[7:].strip()
    c=db(); c.execute('DELETE FROM citizen_sessions WHERE token_hash=?',(hashlib.sha256(token.encode()).hexdigest(),)); c.commit(); c.close()
    return {'revoked':True,'phone':session_phone}


@app.post('/reports/intake')
async def submit_report_intake(phone: str = Form(...), meter_serial: str = Form(...), region: str = Form(...), description: str = Form(...), photo: Optional[UploadFile] = File(default=None), session_phone: str = Depends(require_citizen_session)):
    ensure_session_phone(session_phone, phone)
    c=db(); verified=c.execute('SELECT verified FROM phone_verifications WHERE phone=?',(phone,)).fetchone(); linked=c.execute('SELECT 1 FROM meter_links WHERE phone=? AND meter_serial=?',(phone,meter_serial)).fetchone()
    if not verified or not verified['verified']:
        c.close(); raise HTTPException(403,'Phone verification required')
    if not linked:
        c.close(); raise HTTPException(403,'Meter must be linked to this verified phone')
    photo_path=None; mime=None; ai={'status':'not_run','category':None,'summary':'لم تُرفق صورة.','confidence':None,'model':None,'analyzed_at':None}
    if photo:
        mime=photo.content_type or ''
        if mime not in ('image/jpeg','image/png','image/webp'):
            c.close(); raise HTTPException(415,'Only JPEG, PNG, and WebP images are accepted')
        data=await photo.read()
        if not data:
            c.close(); raise HTTPException(400,'Uploaded image is empty')
        if len(data)>8*1024*1024:
            c.close(); raise HTTPException(413,'Image exceeds 8 MB limit')
        valid_signature=((mime=='image/jpeg' and data.startswith(bytes.fromhex('FFD8FF'))) or (mime=='image/png' and data.startswith(bytes.fromhex('89504E470D0A1A0A'))) or (mime=='image/webp' and len(data)>=12 and data[:4]==b'RIFF' and data[8:12]==b'WEBP'))
        if not valid_signature:
            c.close(); raise HTTPException(415,'Image content does not match its declared format')
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', Image.DecompressionBombWarning)
                with Image.open(io.BytesIO(data)) as image:
                    expected={'image/jpeg':'JPEG','image/png':'PNG','image/webp':'WEBP'}[mime]
                    if image.format != expected: raise ValueError('Image format mismatch')
                    image.verify()
        except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError, Image.DecompressionBombWarning):
            c.close(); raise HTTPException(415,'Image is malformed, unsafe, or does not match its declared format')
        upload_dir=Path(__file__).resolve().parent.parent/'uploads'; upload_dir.mkdir(parents=True,exist_ok=True)
        ext={'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp'}[mime]
        photo_path=str(upload_dir/(str(uuid.uuid4())+ext)); Path(photo_path).write_bytes(data)
        ai=await analyze_photo_with_provider(data,mime,description)
    rid=str(uuid.uuid4()); ts=now()
    c.execute('INSERT INTO report_intake(id,phone,meter_serial,region,description,photo_path,photo_mime,ai_category,ai_summary,ai_confidence,ai_model,ai_analyzed_at,citizen_decision,review_status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(rid,phone,meter_serial,region,description,photo_path,mime,ai.get('category'),ai.get('summary'),ai.get('confidence'),ai.get('model'),ai.get('analyzed_at'),'awaiting_citizen','pending_review',ts,ts))
    audit(c,{'subject':phone},'report_intake_created','report_intake',rid,{'meter_serial':meter_serial,'photo_attached':bool(photo_path),'ai_status':ai['status']}); c.commit(); c.close()
    return {'report_id':rid,'status':'pending_review','ai_analysis':ai,'citizen_confirmation_required':bool(photo_path),'dispatch':'not_sent_until_dispatcher_approval','message':'تم استلام البلاغ للمراجعة. لا يتم إرسال فرقة قبل اعتماد لوحة التحكم.'}

@app.post('/reports/intake/{report_id}/citizen-decision')
def citizen_decision(report_id:str,x:CitizenDecisionIn, session_phone: str = Depends(require_citizen_session)):
    c=db(); row=c.execute('SELECT id FROM report_intake WHERE id=? AND phone=?',(report_id,session_phone)).fetchone()
    if not row: c.close(); raise HTTPException(404,'Report not found')
    c.execute('UPDATE report_intake SET citizen_decision=?,ai_category=COALESCE(?,ai_category),updated_at=? WHERE id=?',(x.decision,x.corrected_category if x.decision=='correct' else None,now(),report_id)); c.commit(); c.close()
    return {'report_id':report_id,'citizen_decision':x.decision,'status':'pending_review','message':'تم حفظ رد المواطن. قرار المواطن لا يغني عن المراجعة الفنية.'}

@app.get('/admin/reports/pending')
def pending_intake(actor=Depends(require_roles('admin','dispatcher'))):
    c=db(); rows=c.execute("SELECT id,phone,meter_serial,region,description,photo_mime,ai_category,ai_summary,ai_confidence,ai_model,ai_analyzed_at,citizen_decision,review_status,created_at FROM report_intake WHERE review_status='pending_review' ORDER BY created_at").fetchall(); c.close(); return [dict(r) for r in rows]

@app.get('/admin/reports/{report_id}/photo')
def review_report_photo(report_id:str, actor=Depends(require_roles('admin','dispatcher'))):
    from fastapi.responses import FileResponse
    c=db(); row=c.execute('SELECT photo_path,photo_mime FROM report_intake WHERE id=?',(report_id,)).fetchone(); c.close()
    if not row or not row['photo_path'] or not row['photo_mime']:
        raise HTTPException(404,'Report image not found')
    upload_root=(Path(__file__).resolve().parent.parent/'uploads').resolve()
    photo=Path(row['photo_path']).resolve()
    if not photo.is_relative_to(upload_root) or not photo.is_file():
        raise HTTPException(404,'Report image not found')
    return FileResponse(photo,media_type=row['photo_mime'],filename='report-image',content_disposition_type='inline',headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})

@app.post('/admin/reports/{report_id}/review')
def review_intake(report_id:str,x:ReviewIn,actor=Depends(require_roles('admin','dispatcher'))):
    c=db(); r=c.execute('SELECT * FROM report_intake WHERE id=?',(report_id,)).fetchone()
    if not r: c.close(); raise HTTPException(404,'Report not found')
    if r['review_status']!='pending_review': c.close(); raise HTTPException(409,'Report has already been reviewed')
    ts=now()
    if x.decision=='approve':
        # Merge only into an active incident with matching region/category; dispatch remains a separate explicit action.
        category=r['ai_category'] or 'needs_review'
        active=c.execute("SELECT * FROM incidents WHERE region=? AND category=? AND status NOT IN ('resolved','cancelled') ORDER BY created_at DESC LIMIT 1",(r['region'],category)).fetchone()
        if active: iid=active['id']
        else:
            iid=str(uuid.uuid4()); c.execute('INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?)',(iid,r['region'],category,r['description'],None,None,'open',ts,ts))
        c.execute('INSERT INTO reports VALUES(?,?,?,?,?)',(report_id,iid,r['phone'],r['description'],ts))
        c.execute("UPDATE report_intake SET review_status='approved',reviewer_note=?,incident_id=?,updated_at=? WHERE id=?",(x.note,iid,ts,report_id))
        c.execute('INSERT INTO incident_events VALUES(?,?,?,?,?)',(str(uuid.uuid4()),iid,'report_approved','اعتمدت لوحة التحكم البلاغ؛ لم تُكلّف فرقة بعد.',ts))
        audit(c,actor,'report_intake_approved','report_intake',report_id,{'incident_id':iid})
    else:
        state='rejected' if x.decision=='reject' else 'need_info'
        c.execute('UPDATE report_intake SET review_status=?,reviewer_note=?,updated_at=? WHERE id=?',(state,x.note,ts,report_id)); audit(c,actor,'report_intake_'+state,'report_intake',report_id,{'note':x.note,'finding':x.finding})
        iid=None
        if x.decision=='reject' and x.finding=='false_intentionally':
            prior=c.execute('SELECT confirmed_false_count FROM citizen_report_trust WHERE phone=?',(r['phone'],)).fetchone()
            count=(prior['confirmed_false_count'] if prior else 0)+1
            level=1 if count==1 else (2 if count==2 else 3)
            legal_review=1 if count>=3 else 0
            c.execute('INSERT INTO citizen_report_trust(phone,confirmed_false_count,warning_level,legal_review_required,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(phone) DO UPDATE SET confirmed_false_count=excluded.confirmed_false_count,warning_level=excluded.warning_level,legal_review_required=excluded.legal_review_required,updated_at=excluded.updated_at',(r['phone'],count,level,legal_review,ts))
            audit(c,actor,'citizen_false_report_finding','citizen',r['phone'],{'confirmed_false_count':count,'legal_review_required':bool(legal_review)})
    c.commit()
    trust=c.execute('SELECT confirmed_false_count,warning_level,legal_review_required FROM citizen_report_trust WHERE phone=?',(r['phone'],)).fetchone()
    c.close()
    warning=None
    if trust and x.decision=='reject' and x.finding=='false_intentionally':
        warning={'confirmed_false_count':trust['confirmed_false_count'],'level':trust['warning_level'],'legal_review_required':bool(trust['legal_review_required']),'message':'تم توثيق البلاغ كبلاغ كاذب متعمد بعد مراجعة بشرية. تكرار ذلك يستوجب مراجعة إدارية وقانونية؛ لا تتم إحالة آلية للجهات القانونية.'}
    return {'report_id':report_id,'review_status':('approved' if x.decision=='approve' else ('rejected' if x.decision=='reject' else 'need_info')),'incident_id':iid,'dispatch':'requires_separate_assignment_after_approval' if iid else 'not_dispatched','citizen_warning':warning}


@app.get('/health')
def health(): return {'status':'ok','mode':'development','data':'simulated','time':now()}

@app.post('/reports')
def create_report(x: ReportIn, actor=Depends(require_roles('citizen','admin'))):
    c=db(); ts=now()
    # Conservative duplicate matching: same region/category and nearby coordinates within ~300m.
    rows=c.execute("SELECT * FROM incidents WHERE region=? AND category=? AND status NOT IN ('resolved','cancelled') ORDER BY created_at DESC",(x.region,x.category)).fetchall()
    match=None
    for r in rows:
        if x.lat is not None and x.lon is not None and r['lat'] is not None and r['lon'] is not None:
            if ((x.lat-r['lat'])**2+(x.lon-r['lon'])**2)**0.5 <= 0.003: match=r; break
        elif x.lat is None and r['lat'] is None:
            match=r; break
    if match: incident_id=match['id']; merged=True
    else:
        incident_id=str(uuid.uuid4()); merged=False
        c.execute('INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?)',(incident_id,x.region,x.category,x.description,x.lat,x.lon,'open',ts,ts))
    report_id=str(uuid.uuid4()); c.execute('INSERT INTO reports VALUES(?,?,?,?,?)',(report_id,incident_id,x.reporter_ref,x.description,ts));
    c.execute('INSERT INTO incident_events VALUES(?,?,?,?,?)',(str(uuid.uuid4()),incident_id,'report_received','تم استلام بلاغ جديد وربطه بالحادثة',ts)); audit(c,actor,'report_created','report',report_id,{'incident_id':incident_id,'merged':merged}); c.commit()
    count=c.execute('SELECT COUNT(*) n FROM reports WHERE incident_id=?',(incident_id,)).fetchone()['n']; c.close()
    return {'report_id':report_id,'incident_id':incident_id,'merged_into_existing_incident':merged,'linked_reports':count,'status':'open','data':'simulated'}

@app.get('/incidents')
def incidents(region: Optional[str]=None, actor=Depends(require_roles('admin','dispatcher','crew'))):
    c=db(); q='SELECT i.*, (SELECT COUNT(*) FROM reports r WHERE r.incident_id=i.id) linked_reports FROM incidents i'; args=()
    if region: q+=' WHERE region=?'; args=(region,)
    q+=' ORDER BY updated_at DESC'; out=[dict(r) for r in c.execute(q,args).fetchall()]; c.close(); return out

@app.post('/crews')
def create_crew(x:CrewIn, actor=Depends(require_roles('admin','dispatcher'))):
    c=db(); cid=str(uuid.uuid4()); c.execute('INSERT INTO crews(id,name,region,status) VALUES(?,?,?,?)',(cid,x.name,x.region,'available')); audit(c,actor,'crew_created','crew',cid,{'region':x.region}); c.commit(); c.close(); return {'crew_id':cid,'status':'available'}

@app.post('/crews/{crew_id}/location')
def update_location(crew_id:str,x:LocationIn, actor=Depends(require_roles('crew','admin'))):
    c=db(); crew=c.execute('SELECT id FROM crews WHERE id=?',(crew_id,)).fetchone()
    if not crew: c.close(); raise HTTPException(404,'Crew not found')
    c.execute('INSERT INTO crew_locations(crew_id,lat,lon,accuracy,recorded_at) VALUES(?,?,?,?,?)',(crew_id,x.lat,x.lon,x.accuracy,now())); audit(c,actor,'crew_location_received','crew',crew_id,{'accuracy':x.accuracy}); c.commit(); c.close()
    return {'crew_id':crew_id,'location_received':True,'privacy':'development simulation; production requires authenticated device and work-shift consent'}

@app.get('/crews/{crew_id}/latest-location')
def latest_location(crew_id:str, actor=Depends(require_roles('admin','dispatcher'))):
    c=db(); r=c.execute('SELECT lat,lon,accuracy,recorded_at FROM crew_locations WHERE crew_id=? ORDER BY id DESC LIMIT 1',(crew_id,)).fetchone(); c.close()
    if not r: raise HTTPException(404,'No location recorded')
    return dict(r)

@app.post('/incidents/{incident_id}/assign/{crew_id}')
def assign(incident_id:str,crew_id:str, actor=Depends(require_roles('admin','dispatcher'))):
    c=db(); i=c.execute('SELECT id FROM incidents WHERE id=?',(incident_id,)).fetchone(); crew=c.execute('SELECT id FROM crews WHERE id=?',(crew_id,)).fetchone()
    if not i or not crew: c.close(); raise HTTPException(404,'Incident or crew not found')
    if i['id'] is None or crew['id'] is None: c.close(); raise HTTPException(404,'Incident or crew not found')
    incident=c.execute('SELECT region FROM incidents WHERE id=?',(incident_id,)).fetchone(); team=c.execute('SELECT region,status FROM crews WHERE id=?',(crew_id,)).fetchone()
    if incident['region'] != team['region']: c.close(); raise HTTPException(409,'Crew and incident must belong to the same region')
    if team['status']=='busy': c.close(); raise HTTPException(409,'Crew is already assigned to active work')
    active_assignment=c.execute("SELECT 1 FROM assignments WHERE incident_id=? AND status IN ('assigned','en_route','arrived','repairing') LIMIT 1",(incident_id,)).fetchone()
    if active_assignment: c.close(); raise HTTPException(409,'Incident already has an active assignment')
    ts=now(); aid=str(uuid.uuid4()); c.execute('INSERT INTO assignments VALUES(?,?,?,?,?,?)',(aid,incident_id,crew_id,'assigned',ts,ts)); c.execute("UPDATE incidents SET status='assigned',updated_at=? WHERE id=?",(ts,incident_id)); c.execute("UPDATE crews SET status='busy' WHERE id=?",(crew_id,)); c.execute('INSERT INTO incident_events VALUES(?,?,?,?,?)',(str(uuid.uuid4()),incident_id,'crew_assigned','تم تكليف فرقة صيانة بالحادثة',ts)); audit(c,actor,'incident_assigned','incident',incident_id,{'crew_id':crew_id}); c.commit(); c.close(); return {'assignment_id':aid,'status':'assigned'}

@app.patch('/incidents/{incident_id}/status')
def set_status(incident_id:str,x:StatusIn, actor=Depends(require_roles('admin','dispatcher'))):
    c=db(); ts=now(); cur=c.execute('UPDATE incidents SET status=?,updated_at=? WHERE id=?',(x.status,ts,incident_id));
    if cur.rowcount: c.execute('INSERT INTO incident_events VALUES(?,?,?,?,?)',(str(uuid.uuid4()),incident_id,'status_changed',f'تغيرت حالة الحادثة إلى {x.status}',ts)); audit(c,actor,'incident_status_changed','incident',incident_id,{'status':x.status})
    if x.status in ('resolved','cancelled'): c.execute("UPDATE crews SET status='available' WHERE id IN (SELECT crew_id FROM assignments WHERE incident_id=?)",(incident_id,)); c.execute("UPDATE assignments SET status=?,updated_at=? WHERE incident_id=? AND status='assigned'",(x.status,ts,incident_id))
    c.commit(); c.close()
    if cur.rowcount==0: raise HTTPException(404,'Incident not found')
    return {'incident_id':incident_id,'status':x.status,'citizen_update_event':'ready_for_notification'}

@app.post('/notices')
def create_notice(x:NoticeIn, actor=Depends(require_roles('admin','dispatcher'))):
    c=db(); nid=str(uuid.uuid4()); c.execute('INSERT INTO notices VALUES(?,?,?,?,?,?)',(nid,x.region,x.kind,x.title,x.message,now())); audit(c,actor,'notice_created','notice',nid,{'region':x.region,'kind':x.kind}); c.commit(); c.close(); return {'notice_id':nid,'region':x.region,'delivery':'simulated; push provider not connected'}

@app.get('/citizens/notices')
def citizen_notices(region: str = ''):
    c=db(); q='SELECT id,region,kind,title,message,created_at FROM notices'; args=()
    if region: q+=' WHERE region=?'; args=(region,)
    q+=' ORDER BY created_at DESC LIMIT 100'
    out=[dict(row) for row in c.execute(q,args).fetchall()]; c.close()
    return {'notices':out,'data_mode':'independent_demo','delivery':'in_app_only_no_push_provider'}

@app.get('/notices')
def notices(region:Optional[str]=None, actor=Depends(require_roles('admin','dispatcher','crew','citizen'))):
    c=db(); q='SELECT * FROM notices'; args=()
    if region: q+=' WHERE region=?'; args=(region,)
    q+=' ORDER BY created_at DESC'; out=[dict(r) for r in c.execute(q,args).fetchall()]; c.close(); return out

@app.get('/assistant/outage-answer')
def outage_answer(region:str):
    c=db(); r=c.execute("SELECT * FROM incidents WHERE region=? AND status NOT IN ('resolved','cancelled') ORDER BY updated_at DESC LIMIT 1",(region,)).fetchone(); c.close()
    if not r: return {'region':region,'answer':'لا توجد لدينا حاليًا حادثة مسجلة مفتوحة لهذه المنطقة. قد يكون الانقطاع محليًا أو لم يصلنا بلاغ بعد.','source':'development incident database','certainty':'no recorded incident'}
    status_text={'open':'تم تسجيل البلاغ وجارٍ التحقق منه','assigned':'تم تكليف فرقة صيانة','en_route':'فرقة الصيانة في طريقها','arrived':'وصلت الفرقة إلى الموقع','repairing':'أعمال الإصلاح جارية','resolved':'تم إغلاق الحادثة'}
    return {'region':region,'incident_id':r['id'],'status':r['status'],'answer':f"توجد حادثة مسجلة في منطقتك: {r['category']}. الحالة الحالية: {status_text.get(r['status'],r['status'])}. لا تتوفر لدينا معلومة موثقة عن موعد عودة الخدمة.",'source':'development incident database','certainty':'based on simulated record; not a live GECOL feed'}

class AssistantChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=1200)
    region: Optional[str] = Field(default=None, max_length=100)
    dialect: Literal['standard','libyan'] = 'libyan'


@app.post('/assistant/chat')
async def assistant_chat(x: AssistantChatIn):
    """Optional real model adapter. Never falls back to pretending deterministic text is AI."""
    key=os.getenv('GECOL_AI_API_KEY', os.getenv('OPENAI_API_KEY','')).strip()
    if not key:
        raise HTTPException(503, detail={'code':'ai_provider_not_configured',
            'message':'المساعد الذكي غير مفعّل بعد؛ لم يُضبط مزوّد نموذج على الخادم. لا توجد إجابة آلية الآن.'})
    incident_context='لا توجد معلومات حادثة متاحة في قاعدة بيانات العرض.'
    if x.region:
        c=db()
        rows=c.execute("SELECT category,status,updated_at FROM incidents WHERE region=? AND status NOT IN ('resolved','cancelled') ORDER BY updated_at DESC LIMIT 5",(x.region,)).fetchall()
        c.close()
        allowed_categories={'outage','voltage','cable','transformer','other','needs_review'}
        allowed_statuses={'open','assigned','en_route','arrived','repairing'}
        safe_records=[{'category':row['category'] if row['category'] in allowed_categories else 'needs_review',
                       'status':row['status'] if row['status'] in allowed_statuses else 'open',
                       'updated_at':row['updated_at']} for row in rows]
        incident_context=json.dumps(safe_records,ensure_ascii=False) if safe_records else 'لا توجد حادثة مفتوحة مسجلة في قاعدة بيانات العرض لهذه المنطقة. هذا لا يثبت عدم وجود انقطاع.'
    dialect='استخدم عربية ليبية طبيعية ومحترمة عند الإمكان.' if x.dialect=='libyan' else 'أجب بالعربية الفصحى المبسطة.'
    system=("أنت مساعد معلومات لمواطنين في ليبيا. "+dialect+
      " أجب فقط عن إجراءات عامة واضحة أو الحقائق الواردة في سياق الحوادث. لا تخترع رصيدًا أو قراءة أو سياسة أو موعد عودة خدمة. "
      "بيانات الحوادث المعروضة تجريبية وليست بثًا حيًا؛ اذكر ذلك عند الحديث عنها. إن لم تتوفر معلومة فقل ذلك بوضوح. "
      "لا تقدم تشخيصًا كهربائيًا أو إرشادات عمل قرب المعدات. عند خطر كهربائي، اطلب الابتعاد وعدم لمس الأسلاك/المعدات والتواصل مع الجهات المختصة. "
      "لا تنفذ أي إجراء أو دفع نيابة عن المستخدم.")
    base=os.getenv('GECOL_AI_BASE_URL','https://api.openai.com/v1').rstrip('/')
    model=os.getenv('GECOL_AI_MODEL','gpt-4.1-mini')
    payload={'model':model,'input':[{'role':'system','content':[{'type':'input_text','text':system+'\\nحقائق مسموح بها من قاعدة البيانات المحلية: '+incident_context}]},
             {'role':'user','content':[{'type':'input_text','text':x.message}]}]}
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response=await client.post(base+'/responses',headers={'Authorization':f'Bearer {key}','Content-Type':'application/json'},json=payload)
        response.raise_for_status(); body=response.json()
        answer=' '.join(part.get('text','') for item in body.get('output',[]) for part in item.get('content',[]) if part.get('type')=='output_text').strip()
        if not answer: raise ValueError('Empty model response')
    except Exception as exc:
        # Do not leak provider responses or credentials to callers.
        raise HTTPException(502, detail={'code':'ai_provider_error','message':'تعذر الوصول إلى مزود المساعد. حاول لاحقًا أو استخدم قناة المتابعة الرسمية.'}) from exc
    return {'answer':answer,'mode':'provider_ai','provider':'configured_server_adapter','model':model,
            'region_context':'local_demo_incidents' if x.region else 'none',
            'notice':'الإجابة مولدة بمزود خارجي مُعد على الخادم، وبيانات الحوادث تجريبية؛ تحقق من المعلومات التشغيلية عبر القنوات الرسمية.'}


@app.get('/incidents/{incident_id}/events')
def incident_events(incident_id:str, actor=Depends(require_roles('admin','dispatcher','crew'))):
    c=db(); exists=c.execute('SELECT id FROM incidents WHERE id=?',(incident_id,)).fetchone()
    if not exists: c.close(); raise HTTPException(404,'Incident not found')
    rows=c.execute('SELECT event_type,message,created_at FROM incident_events WHERE incident_id=? ORDER BY created_at',(incident_id,)).fetchall(); c.close(); return [dict(r) for r in rows]

@app.get('/admin/audit')
def audit_records(limit:int=100, actor=Depends(require_roles('admin'))):
    if limit<1 or limit>500: raise HTTPException(422,'limit must be between 1 and 500')
    c=db(); rows=c.execute('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?',(limit,)).fetchall(); c.close(); return [dict(r) for r in rows]

# Local demonstration portal. It is intentionally served by the same origin as the API.
from fastapi.staticfiles import StaticFiles
app.mount('/lab-assets', StaticFiles(directory=str(Path(__file__).resolve().parent / 'static')), name='lab-assets')

@app.get('/')
def root():
    from fastapi.responses import FileResponse
    return FileResponse(str(Path(__file__).resolve().parents[2] / 'frontend' / 'GECOL-Preview-0.5.html'))

@app.get('/lab')
def lab():
    from fastapi.responses import FileResponse
    return FileResponse(str(Path(__file__).resolve().parent / 'static' / 'lab.html'))


@app.get('/manifest.webmanifest')
def citizen_manifest():
    from fastapi.responses import FileResponse
    return FileResponse(str(Path(__file__).resolve().parent / 'static' / 'manifest.webmanifest'), media_type='application/manifest+json')

@app.get('/sw.js')
def citizen_service_worker():
    from fastapi.responses import FileResponse
    return FileResponse(str(Path(__file__).resolve().parent / 'static' / 'sw.js'), media_type='application/javascript', headers={'Service-Worker-Allowed':'/'})

@app.get('/citizen')
def citizen_portal():
    from fastapi.responses import FileResponse
    return FileResponse(str(Path(__file__).resolve().parent / 'static' / 'citizen.html'))

@app.get('/console')
def admin_console():
    from fastapi.responses import FileResponse
    return FileResponse(str(Path(__file__).resolve().parent / 'static' / 'console.html'))

@app.get('/download/GECOL-National-Platform-Final.zip')
def download_project_archive():
    from fastapi.responses import FileResponse
    archive = Path(__file__).resolve().parents[2] / 'GECOL-National-Platform-Final.zip'
    if not archive.is_file():
        raise HTTPException(404, 'Project archive is unavailable')
    return FileResponse(archive, media_type='application/zip', filename=archive.name)

@app.get('/crews')
def list_crews(actor=Depends(require_roles('admin','dispatcher'))):
    c=db(); rows=c.execute('SELECT id,name,region,status FROM crews ORDER BY region,name').fetchall(); c.close()
    return [dict(r) for r in rows]
