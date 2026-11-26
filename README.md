# 🕵️‍♂️ ShadowInspect (Static File Triage & Artifact Extractor)

أداة بايثون سريعة للتحليل الساكن للملفات (Static Triage) واستخراج البصمات الرقمية والآثار الخفية دون تشغيل الملف أو التعرض لخطر التنفيذ.

## 🚀 المميزات
- **Cryptographic Hashing:** توليد بصمتي `MD5` و `SHA-256` للتحقق من سلامة الملف أو فحصه في قواعد بيانات التهديدات.
- **Artifact Extraction:** استخراج الروابط (`URLs`) وعناوين البريد الإلكتروني المخفية داخل بنية الملف الثنائية (`Binary Strings`).
- **Heuristic Keyword Detection:** البحث عن الأوامر التنفيذية الشائعة في البرمجيات الخبيثة (`powershell`, `cmd.exe`, `base64`, `eval`).
- **Automated Risk Scoring:** حساب تقييم خطورة مبدئي وتوليد تقرير Markdown منسق.

## 🛠️ طريقة التشغيل
لا يتطلب المشروع أي مكتبات خارجية (يعتمد على مكتبات بايثون القياسية فقط):
```bash
python inspector.py
```

## ⚠️ إخلاء مسؤولية (Disclaimer)
الأداة مخصصة لأغراض التحليل التعليمي وفحص الملفات الآمن (Static Analysis).
