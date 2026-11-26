import hashlib
import re
import os
from datetime import datetime

def get_hashes(filepath):
    md5_hash = hashlib.md5()
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            md5_hash.update(chunk)
            sha256_hash.update(chunk)
    return md5_hash.hexdigest(), sha256_hash.hexdigest()

def extract_artifacts(filepath):
    with open(filepath, "rb") as f:
        content = f.read().decode("latin-1", errors="ignore")
    
    # استخراج الروابط والإيميلات والكلمات التنفيذية المشبوهة
    urls = set(re.findall(r'https?://[^\s\'"<>]+', content))
    emails = set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', content))
    
    suspicious_keywords = ["powershell", "cmd.exe", "eval(", "exec(", "base64", "wget", "curl"]
    found_keywords = [kw for kw in suspicious_keywords if kw in content.lower()]
    
    return list(urls)[:10], list(emails)[:10], found_keywords

def analyze_file(filepath):
    if not os.path.isfile(filepath):
        print("[-] الملف غير موجود! تأكدي من صحة المسار.")
        return

    filename = os.path.basename(filepath)
    filesize = os.path.getsize(filepath)
    md5, sha256 = get_hashes(filepath)
    urls, emails, keywords = extract_artifacts(filepath)

    # حساب درجة الخطورة المبدئية
    risk_score = len(urls) * 10 + len(keywords) * 25
    risk_level = "منخفض (Low)" if risk_score < 25 else ("متوسط (Medium)" if risk_score < 60 else "مرتفع (High)")

    report = [
        f"# تقرير تشريح الملف (Static Triage Report) - {filename}",
        f"- **تاريخ الفحص:** {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"- **حجم الملف:** `{filesize} Bytes`",
        f"- **تقييم الخطورة المبدئي:** `{risk_level}` (النقاط: {risk_score})\n",
        "## 1. البصمات الرقمية (Cryptographic Hashes)",
        f"- **MD5:** `{md5}`",
        f"- **SHA-256:** `{sha256}`\n",
        "## 2. الروابط المستخرجة من داخل الملف (Embedded URLs)",
        *( [f"- `{u}`" for u in urls] if urls else ["- لا توجد روابط مخفية."] ),
        "\n## 3. الإيميلات المكتشفة (Extracted Emails)",
        *( [f"- `{e}`" for e in emails] if emails else ["- لا توجد إيميلات."] ),
        "\n## 4. مؤشرات تنفيذية مشبوهة (Suspicious Strings)",
        *( [f"- تحذير: تم العثور على الكلمة المفتاحية `{k}`" for k in keywords] if keywords else ["- لم يتم رصد أوامر مشبوهة."] )
    ]

    output = "\n".join(report)
    print("\n" + output)

    report_name = f"{filename}_triage_report.md"
    with open(report_name, "w", encoding="utf-8") as f:
        f.write(output)
    print(f"\n[+] تم حفظ تقرير الفحص في: {report_name}")

if __name__ == "__main__":
    target_file = input("أدخل مسار أو اسم الملف المراد فحصه: ").strip().strip('"')
    analyze_file(target_file)