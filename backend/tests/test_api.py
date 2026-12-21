import os, tempfile, io, json
from PIL import Image
fd,path=tempfile.mkstemp(); os.close(fd)
def tiny_png():
    image=Image.new('RGB',(2,2),(30,80,140)); output=io.BytesIO(); image.save(output,format='PNG'); return output.getvalue()
import app.main as m
m.DB_PATH=path
from fastapi.testclient import TestClient

def citizen_auth(client, phone, code):
    response=client.post('/citizens/phone/verify',json={'phone':phone,'code':code})
    assert response.status_code==200
    return {'Authorization':'Bearer '+response.json()['session_token']}

def test_legacy_sqlite_schema_migrates_otp_and_ai_metadata(tmp_path,monkeypatch):
    legacy=tmp_path/'legacy.sqlite3'
    import sqlite3
    c=sqlite3.connect(legacy)
    c.execute('CREATE TABLE phone_verifications(phone TEXT PRIMARY KEY,code_hash TEXT NOT NULL,expires_at TEXT NOT NULL,verified INTEGER NOT NULL DEFAULT 0)')
    c.execute('CREATE TABLE report_intake(id TEXT PRIMARY KEY,phone TEXT NOT NULL,meter_serial TEXT NOT NULL,region TEXT NOT NULL,description TEXT NOT NULL,photo_path TEXT,photo_mime TEXT,ai_category TEXT,ai_summary TEXT,ai_confidence REAL,citizen_decision TEXT NOT NULL,review_status TEXT NOT NULL,reviewer_note TEXT,incident_id TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)')
    c.commit();c.close();monkeypatch.setattr(m,'DB_PATH',str(legacy))
    m.init();c=sqlite3.connect(legacy)
    phone_cols={row[1] for row in c.execute('PRAGMA table_info(phone_verifications)')}
    report_cols={row[1] for row in c.execute('PRAGMA table_info(report_intake)')};c.close()
    assert {'attempt_count','locked_until','last_sent_at'} <= phone_cols
    assert {'ai_model','ai_analyzed_at'} <= report_cols

def test_incident_crew_notice_flow():
    with TestClient(m.app) as client:
        first=client.post('/reports',json={'region':'Tripoli-Test','category':'outage','description':'Power outage near test street','reporter_ref':'citizen-1','lat':32.8,'lon':13.1}).json()
        second=client.post('/reports',json={'region':'Tripoli-Test','category':'outage','description':'Same outage reported','reporter_ref':'citizen-2','lat':32.8005,'lon':13.1005}).json()
        assert second['incident_id']==first['incident_id']
        assert second['merged_into_existing_incident'] is True
        crew=client.post('/crews',json={'name':'Crew Alpha','region':'Tripoli-Test'}).json()['crew_id']
        assert client.post(f"/incidents/{first['incident_id']}/assign/{crew}").status_code==200
        assert client.post(f'/crews/{crew}/location',json={'lat':32.81,'lon':13.11,'accuracy':8}).status_code==200
        assert client.get(f'/crews/{crew}/latest-location').status_code==200
        assert client.get('/assistant/outage-answer?region=Tripoli-Test').json()['status']=='assigned'
        assert client.post('/notices',json={'region':'Tripoli-Test','kind':'load_warning','title':'Load warning','message':'Reduce nonessential use'}).status_code==200
        assert client.patch(f"/incidents/{first['incident_id']}/status",json={'status':'resolved'}).status_code==200
    os.remove(path)

def test_region_guard_events_and_audit():
    with TestClient(m.app) as client:
        report=client.post('/reports',json={'region':'West-Test','category':'outage','description':'Outage in west','reporter_ref':'citizen-3'}).json()
        crew=client.post('/crews',json={'name':'East Crew','region':'East-Test'}).json()['crew_id']
        mismatch=client.post(f"/incidents/{report['incident_id']}/assign/{crew}")
        assert mismatch.status_code==409
        events=client.get(f"/incidents/{report['incident_id']}/events")
        assert events.status_code==200 and len(events.json())==1
        audit=client.get('/admin/audit')
        assert audit.status_code==200
        assert any(row['action']=='report_created' for row in audit.json())


def test_authentication_and_role_enforcement(monkeypatch):
    monkeypatch.setattr(m,'AUTH_ENABLED',True)
    monkeypatch.setattr(m,'ROLE_TOKENS',{'admin':'admin-secret','dispatcher':'dispatch-secret','crew':'crew-secret','citizen':'citizen-secret'})
    with TestClient(m.app) as client:
        assert client.post('/crews',json={'name':'X','region':'R'}).status_code==401
        denied=client.post('/crews',json={'name':'X','region':'R'},headers={'Authorization':'Bearer citizen-secret'})
        assert denied.status_code==403
        allowed=client.post('/crews',json={'name':'X','region':'R'},headers={'Authorization':'Bearer dispatch-secret'})
        assert allowed.status_code==200

def test_moderated_report_intake_and_verified_meter(monkeypatch):
    monkeypatch.setenv('GECOL_EXPOSE_DEV_OTP','true')
    with TestClient(m.app) as client:
        started=client.post('/citizens/phone/start-verification',json={'phone':'+218910000001'}).json()
        assert started['status']=='sms_provider_not_configured'
        code=started['development_code']
        assert client.post('/citizens/meters/link',json={'phone':'+218910000001','meter_serial':'MTR-001'}).status_code==401
        auth=citizen_auth(client,'+218910000001',code)
        assert client.post('/citizens/meters/link',json={'phone':'+218910000001','meter_serial':'MTR-001'},headers=auth).status_code==200
        intake=client.post('/reports/intake',data={'phone':'+218910000001','meter_serial':'MTR-001','region':'North-Test','description':'There is a visible electrical fault'},headers=auth).json()
        rid=intake['report_id']
        assert intake['dispatch']=='not_sent_until_dispatcher_approval'
        assert client.post(f'/reports/intake/{rid}/citizen-decision',json={'decision':'unsure'},headers=auth).status_code==200
        pending=client.get('/admin/reports/pending').json()
        assert any(x['id']==rid for x in pending)
        approved=client.post(f'/admin/reports/{rid}/review',json={'decision':'approve','note':'Reviewed by dispatcher'}).json()
        assert approved['incident_id'] and approved['dispatch']=='requires_separate_assignment_after_approval'
        crew=client.post('/crews',json={'name':'North Team','region':'North-Test'}).json()['crew_id']
        assert client.post(f"/incidents/{approved['incident_id']}/assign/{crew}").status_code==200


def test_meter_cannot_be_linked_to_two_phones(monkeypatch):
    monkeypatch.setenv('GECOL_EXPOSE_DEV_OTP','true')
    with TestClient(m.app) as client:
        auths={}
        for phone in ['+218910000002','+218910000003']:
            start=client.post('/citizens/phone/start-verification',json={'phone':phone}).json()
            auths[phone]=citizen_auth(client,phone,start['development_code'])
        auth_a=auths['+218910000002']; auth_b=auths['+218910000003']
        assert client.post('/citizens/meters/link',json={'phone':'+218910000002','meter_serial':'MTR-LOCK'},headers=auth_a).status_code==200
        assert client.post('/citizens/meters/link',json={'phone':'+218910000003','meter_serial':'MTR-LOCK'},headers=auth_b).status_code==409

def test_intentional_false_report_requires_human_finding_and_escalates_review(monkeypatch):
    monkeypatch.setenv('GECOL_EXPOSE_DEV_OTP','true')
    with TestClient(m.app) as client:
        start=client.post('/citizens/phone/start-verification',json={'phone':'+218910000004'}).json()
        auth=citizen_auth(client,'+218910000004',start['development_code'])
        client.post('/citizens/meters/link',json={'phone':'+218910000004','meter_serial':'MTR-FALSE'},headers=auth)
        for index in range(3):
            intake=client.post('/reports/intake',data={'phone':'+218910000004','meter_serial':'MTR-FALSE','region':'South-Test','description':f'Claim {index}'},headers=auth).json()
            result=client.post(f"/admin/reports/{intake['report_id']}/review",json={'decision':'reject','finding':'false_intentionally','note':'ثبت بعد التحقق الميداني'}).json()
        assert result['citizen_warning']['confirmed_false_count']==3
        assert result['citizen_warning']['legal_review_required'] is True

def test_photo_intake_keeps_report_pending_without_ai_key(monkeypatch):
    monkeypatch.delenv('OPENAI_API_KEY',raising=False)
    monkeypatch.setenv('GECOL_EXPOSE_DEV_OTP','true')
    with TestClient(m.app) as client:
        start=client.post('/citizens/phone/start-verification',json={'phone':'+218910000005'}).json()
        auth=citizen_auth(client,'+218910000005',start['development_code'])
        client.post('/citizens/meters/link',json={'phone':'+218910000005','meter_serial':'MTR-PHOTO'},headers=auth)
        response=client.post('/reports/intake',data={'phone':'+218910000005','meter_serial':'MTR-PHOTO','region':'Photo-Test','description':'صورة لمشكلة كهربائية'},files={'photo':('fault.png',tiny_png(),'image/png')},headers=auth)
        assert response.status_code==200
        assert response.json()['ai_analysis']['status']=='provider_not_configured'
        assert response.json()['status']=='pending_review'
        photo=client.get(f"/admin/reports/{response.json()['report_id']}/photo")
        assert photo.status_code==200 and photo.headers['content-type']=='image/png'
        assert photo.headers['Cache-Control']=='no-store'
        assert photo.content==tiny_png()

def test_experiment_lab_is_served_by_same_backend():
    with TestClient(m.app) as client:
        response=client.get('/lab')
        assert response.status_code==200
        assert 'مختبر مستقل للتجربة' in response.text
        assert 'تصنيف توضيحي ثابت (ليس ذكاءً اصطناعيًا)' in response.text
        assert 'function esc(v)' in response.text
        assert client.get('/').status_code==200
        health_response=client.get('/health')
        health=health_response.json()
        assert health['status']=='ok'
        assert health_response.headers['X-Content-Type-Options']=='nosniff'
        worker=client.get('/sw.js')
        assert worker.headers['Service-Worker-Allowed']=='/'


def test_otp_attempt_limit_and_lockout(monkeypatch):
    monkeypatch.setenv('GECOL_EXPOSE_DEV_OTP','true')
    with TestClient(m.app) as client:
        started=client.post('/citizens/phone/start-verification',json={'phone':'+218910000099'}).json()
        correct=started['development_code']
        assert client.post('/citizens/phone/start-verification',json={'phone':'+218910000099'}).status_code==429
        for _ in range(4):
            assert client.post('/citizens/phone/verify',json={'phone':'+218910000099','code':'000000'}).status_code==400
        fifth=client.post('/citizens/phone/verify',json={'phone':'+218910000099','code':'000000'})
        assert fifth.status_code==429
        locked=client.post('/citizens/phone/verify',json={'phone':'+218910000099','code':correct})
        assert locked.status_code==429
        assert client.post('/citizens/phone/start-verification',json={'phone':'+218910000099'}).status_code==429


def test_rejects_fake_image_signature(monkeypatch):
    monkeypatch.setenv('GECOL_EXPOSE_DEV_OTP','true')
    with TestClient(m.app) as client:
        phone='+218910000098'
        started=client.post('/citizens/phone/start-verification',json={'phone':phone}).json()
        auth=citizen_auth(client,phone,started['development_code'])
        client.post('/citizens/meters/link',json={'phone':phone,'meter_serial':'MTR-FAKE'},headers=auth)
        res=client.post('/reports/intake',data={'phone':phone,'meter_serial':'MTR-FAKE','region':'Test','description':'fake file'},files={'photo':('fake.jpg',b'not-an-image','image/jpeg')},headers=auth)
        assert res.status_code==415


def test_citizen_and_console_portals_are_served():
    with TestClient(m.app) as client:
        assert client.get('/citizen').status_code==200
        assert 'بوابة المواطن' in client.get('/citizen').text
        console=client.get('/console')
        assert console.status_code==200
        assert 'مركز التحكم' in console.text
        home=client.get('/').text
        assert "fetch('/assistant/chat'" in home
        assert 'جارٍ الاتصال بالمساعد' in home
        assert 'في النسخة التجريبية الحالية، المعلومات مبنية على بيانات محاكاة' not in home

def test_verified_citizen_can_list_linked_meters_and_reports(monkeypatch):
    monkeypatch.setenv('GECOL_EXPOSE_DEV_OTP','true')
    phone='+218910000077'
    with TestClient(m.app) as client:
        start=client.post('/citizens/phone/start-verification',json={'phone':phone}).json()
        auth=citizen_auth(client,phone,start['development_code'])
        assert client.post('/citizens/meters/link',json={'phone':phone,'meter_serial':'MTR-PORTAL'},headers=auth).status_code==200
        meters=client.get(f'/citizens/{phone}/meters',headers=auth)
        assert meters.status_code==200 and meters.json()['meters'][0]['meter_serial']=='MTR-PORTAL'
        reports=client.get(f'/citizens/{phone}/reports',headers=auth)
        assert reports.status_code==200 and reports.json()['reports']==[]
        consumption=client.get(f'/citizens/{phone}/consumption?meter_serial=MTR-PORTAL',headers=auth)
        assert consumption.status_code==200 and consumption.json()['is_demo'] is True
        assert consumption.headers['Cache-Control']=='no-store'
        assert consumption.json()['live_meter_connected'] is False
        assert len(consumption.json()['readings'])==7
        assert client.get(f'/citizens/{phone}/consumption?meter_serial=NOT-LINKED',headers=auth).status_code==404
        other=client.get('/citizens/+218910000078/meters',headers=auth)
        assert other.status_code==403
        assert client.post('/citizens/session/revoke',headers=auth).json()['revoked'] is True
        assert client.get(f'/citizens/{phone}/meters',headers=auth).status_code==401

def test_assistant_is_explicitly_disabled_without_provider(monkeypatch):
    monkeypatch.delenv('GECOL_AI_API_KEY',raising=False)
    monkeypatch.delenv('OPENAI_API_KEY',raising=False)
    with TestClient(m.app) as client:
        response=client.post('/assistant/chat',json={'message':'متى يرجع التيار؟','dialect':'libyan'})
        assert response.status_code==503
        assert response.json()['detail']['code']=='ai_provider_not_configured'

def test_assistant_provider_adapter_sends_arabic_request_and_returns_model_response(monkeypatch):
    monkeypatch.setenv('GECOL_AI_API_KEY','server-side-test-key')
    monkeypatch.setenv('GECOL_AI_BASE_URL','https://ai.example.test/v1')
    monkeypatch.setenv('GECOL_AI_MODEL','test-arabic-model')
    calls={}
    class FakeResponse:
        def raise_for_status(self): pass
        def json(self):
            return {'output':[{'content':[{'type':'output_text','text':'نقدر نساعدك، لكن ما عنديش موعد رجوع موثوق.'}]}]}
    class FakeClient:
        def __init__(self,**kwargs): calls['timeout']=kwargs.get('timeout')
        async def __aenter__(self): return self
        async def __aexit__(self,*args): pass
        async def post(self,url,**kwargs): calls.update(url=url,kwargs=kwargs); return FakeResponse()
    monkeypatch.setattr(m.httpx,'AsyncClient',FakeClient)
    with TestClient(m.app) as client:
        secret_text='PROMPT_INJECTION_SHOULD_NOT_LEAVE_DATABASE'
        client.post('/reports',json={'region':'AI-Test','category':'untrusted-category','description':secret_text,'reporter_ref':'test-citizen'})
        response=client.post('/assistant/chat',json={'message':'شن وضع الكهرباء؟','region':'AI-Test','dialect':'libyan'})
        assert response.status_code==200
        assert response.json()['mode']=='provider_ai'
        assert response.json()['answer'].startswith('نقدر')
        assert calls['url']=='https://ai.example.test/v1/responses'
        assert calls['kwargs']['headers']['Authorization']=='Bearer server-side-test-key'
        assert calls['kwargs']['json']['model']=='test-arabic-model'
        assert 'لا تخترع' in calls['kwargs']['json']['input'][0]['content'][0]['text']
        assert secret_text not in json.dumps(calls['kwargs']['json'],ensure_ascii=False)
        assert 'untrusted-category' not in json.dumps(calls['kwargs']['json'],ensure_ascii=False)

def test_console_can_list_crews():
    with TestClient(m.app) as client:
        assert client.get('/crews').status_code==200
        created=client.post('/crews',json={'name':'Portal Crew','region':'Portal-Test'})
        assert created.status_code==200
        assert any(x['name']=='Portal Crew' for x in client.get('/crews').json())

def test_archive_download_is_a_real_zip():
    with TestClient(m.app) as client:
        response=client.get('/download/GECOL-National-Platform-Final.zip')
        assert response.status_code==200
        assert response.headers['content-type']=='application/zip'
        assert 'attachment' in response.headers['content-disposition']
        assert response.content.startswith(b'PK')
