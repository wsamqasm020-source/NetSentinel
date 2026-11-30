# 🔧 إعداد NetSentinel Agent على جهاز العميل

## 📋 المتطلبات:
- Python 3.8+ مثبت
- نفس حزم requirements.txt مثبتة

---

## 🚀 الخطوات:

### 1️⃣ تثبيت المكتبات:
```bash
cd netsentinel
pip install -r requirements.txt
```

### 2️⃣ تعديل إعدادات الاتصال:

افتح ملف `run_agent.bat` وعدّل هذا السطر:

```batch
set NS_SERVER=http://192.168.1.100:8001
```

**استبدل `192.168.1.100` بعنوان IP للسيرفر المركزي!**

لمعرفة IP السيرفر:
- على جهاز السيرفر، شغّل: `ipconfig`
- ابحث عن: IPv4 Address مثل `192.168.1.100`

---

### 3️⃣ تشغيل الـ Agent:

**مهم:** لازم تشغله بصلاحيات Administrator!

```
كليك يمين على run_agent.bat → Run as Administrator
```

أو من PowerShell:

```powershell
# تفعيل البيئة الافتراضية
.\.venv\Scripts\Activate.ps1

# تعيين المتغيرات
$env:NS_SERVER = "http://192.168.1.100:8001"
$env:NS_AGENT_KEY = "netsentinel_secure_key_12345678901234567890"
$env:NS_AGENT_ID = $env:COMPUTERNAME

# تشغيل Agent
python agent\agent.py
```

---

## ✅ التحقق من الاتصال:

بعد تشغيل الـ Agent، لازم تشوف رسائل مثل:

```
[14:30:15] state -> Initializing
[14:30:16] state -> Monitoring
NetSentinel agent 'LAPTOP-ABC' -> http://192.168.1.100:8001
```

إذا شفت `Error/Connection Lost`، تحقق من:
- ✅ السيرفر شغال على الجهاز المركزي
- ✅ Firewall مافتوح منفذ 8001
- ✅ IP صحيح في `run_agent.bat`

---

## 🔥 فتح Firewall على Windows:

إذا ما اتصل، شغّل هذا على جهاز **السيرفر** بـ PowerShell (Admin):

```powershell
New-NetFirewallRule -DisplayName "NetSentinel Server" -Direction Inbound -LocalPort 8001 -Protocol TCP -Action Allow
```

---

## 📊 عرض البيانات:

افتح Dashboard على السيرفر:
```
http://localhost:8001
```

راح تشوف:
- أجهزة من شبكتك
- أجهزة من شبكة صاحبك
- كل الاتصالات من الجهازين

---

## 🛑 إيقاف الـ Agent:

اضغط `Ctrl+C` في نافذة الـ Agent

---

## 🆘 استكشاف الأخطاء:

### مشكلة: "unauthorized agent"
**الحل:** تأكد من `NS_AGENT_KEY` نفسه على السيرفر والـ Agent

### مشكلة: "Connection refused"
**الحل:** 
1. تحقق من السيرفر شغال: `netstat -an | findstr 8001`
2. تحقق من Firewall
3. تحقق من IP صحيح

### مشكلة: "Access denied: run as Administrator"
**الحل:** شغل الـ Agent بصلاحيات Administrator

---

## 📝 ملاحظات مهمة:

- 🔒 **الأمان:** لا تشغل السيرفر على الإنترنت العام! فقط داخل الشبكة المحلية
- 🌐 **الشبكة:** السيرفر والـ Agents لازم يكونون على نفس الشبكة المحلية
- 🔑 **المفتاح:** `NS_AGENT_KEY` لازم يكون سري ومتطابق على كل الأجهزة
- 💾 **البيانات:** كل البيانات تُخزن على السيرفر المركزي فقط

---

## 🎯 معلومات إضافية:

**Agent ID:** اسم الجهاز تلقائياً (يمكن تغييره بـ `set NS_AGENT_ID=اسم_مخصص`)

**التحديث:** Agent يرسل بيانات كل 5 ثواني (يمكن تغييره بـ `set NS_INTERVAL=10`)

**مسح الشبكة:** يفحص الشبكة كل 5 دقائق (يمكن تغييره بـ `set NS_NETWORK_SCAN_INTERVAL=300`)

---

✅ **جاهز للاستخدام!**
