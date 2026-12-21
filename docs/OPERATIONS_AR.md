# تشغيل GECOL المستقل — تطوير فقط

التفاصيل خطوة بخطوة وطرق اختبار iPhone في `INSTALL_AR.md`.

## تشغيل سريع
- Docker: `cp .env.example .env && docker compose up --build`
- Python: إنشاء venv وتثبيت `backend/requirements.txt` ثم من backend: `PYTHONPATH=. uvicorn app.main:app --host 0.0.0.0 --port 8000`
- `/` المعاينة، `/citizen` المواطن، `/console` الإدارة، `/lab` المختبر، `/docs` OpenAPI، `/health` الصحة.

## تحذير أمني
إعداد Compose الافتراضي محلي غير محمي: `GECOL_AUTH_ENABLED=false` و`GECOL_EXPOSE_DEV_OTP=true`. لا تضعه على الإنترنت. لا تستخدم رقم هاتف أو بيانات عداد أو وصف حادثة حقيقي. SQLite محلية. لا يوجد SMS/Push/AI حي/عداد/دفع. لا توجد migrations أو backup/restore موثقة. إعداد AI اختياري من متغيرات الخادم فقط.

راجع `SECURITY_REPORT_AR.md` قبل أي تجربة مشتركة. لا يساوي إعداد Bearer tokens أو إخفاء OTP جاهزية إنتاج؛ يلزم SSO/MFA، عزل صلاحيات، TLS، مدير أسرار، تدقيق أمني وموافقات رسمية.
