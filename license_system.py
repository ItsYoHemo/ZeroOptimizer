import os
import sys
import json
import hashlib
import subprocess
import datetime
from keyauth import api
import keyauth_config

# حفظ ملف التفعيل في AppData عشان ما يضيع لو المستخدم حذف ملف .exe وحمله من جديد
APP_DATA_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "ZeroOptimizer")
os.makedirs(APP_DATA_DIR, exist_ok=True)
LICENSE_FILE = os.path.join(APP_DATA_DIR, "license.json")


def get_checksum():
    """حساب بصمة بسيطة للتحقق عند KeyAuth"""
    try:
        target = sys.executable if getattr(sys, "frozen", False) else __file__
        md5_hash = hashlib.md5()
        with open(target, "rb") as f:
            md5_hash.update(f.read())
        return md5_hash.hexdigest()
    except Exception:
        return ""


# الاتصال بـ KeyAuth باستخدام بياناتك من keyauth_config.py
keyauthapp = api(
    name=keyauth_config.KEYAUTH_NAME,
    ownerid=keyauth_config.KEYAUTH_OWNERID,
    version=keyauth_config.KEYAUTH_VERSION,
    hash_to_check=get_checksum()
)


def get_hwid() -> str:
    """جلب بصمة المذربورد (UUID) - ما تتغير مع الفورمات أو تغيير الـ IP"""
    try:
        out = subprocess.check_output(
            'powershell -Command "(Get-CimInstance Win32_ComputerSystemProduct).UUID"',
            shell=True,
            text=True
        ).strip()
        if not out:
            out = os.environ.get("COMPUTERNAME", "UNKNOWN-PC")
    except Exception:
        out = os.environ.get("COMPUTERNAME", "UNKNOWN-PC")
    return hashlib.sha256(out.encode()).hexdigest()[:16].upper()


def _detect_plan_from_subs(subs) -> str:
    """تحديد الباقة من قائمة اشتراكات KeyAuth (ULTRA أو PRO أو FREE)"""
    try:
        names = [s.get("subscription", "").upper() for s in subs]
        if any("ULTRA" in n for n in names):
            return "ULTRA"
        if any("PRO" in n for n in names):
            return "PRO"
    except Exception:
        pass
    return "PRO"


def _save_local_license(plan: str, code: str, expires: str):
    data = {
        "plan": plan,
        "code": code,
        "hwid": get_hwid(),
        "expires": expires,
    }
    with open(LICENSE_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def load_license() -> dict:
    """قراءة حالة التفعيل الحالية للجهاز من AppData"""
    if not os.path.exists(LICENSE_FILE):
        return {"plan": "FREE", "hwid": get_hwid(), "expires": None}
    try:
        with open(LICENSE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("hwid") != get_hwid():
            return {"plan": "FREE", "hwid": get_hwid(), "expires": None}
        exp = data.get("expires")
        if exp and exp not in ("LIFETIME", "EXPIRED"):
            exp_date = datetime.date.fromisoformat(exp)
            if datetime.date.today() > exp_date:
                return {"plan": "FREE", "hwid": get_hwid(), "expires": "EXPIRED"}
        return data
    except Exception:
        return {"plan": "FREE", "hwid": get_hwid(), "expires": None}


def auto_check_hwid() -> dict:
    """
    قراءة حالة التفعيل الحالية للجهاز عند تشغيل البرنامج
    بدون استدعاء login() التلقائي الذي يسبب خطأ Invalid username.
    """
    return load_license()


def redeem_code(code: str) -> tuple[bool, str]:
    """تفعيل الكود أونلاين عبر KeyAuth وربطه بالـ HWID"""
    clean_code = code.strip()
    if not clean_code:
        return False, "الرجاء إدخال كود التفعيل."

    try:
        keyauthapp.license(clean_code)
        subs = getattr(keyauthapp.user_data, "subscriptions", []) or []
        plan = _detect_plan_from_subs(subs)

        expires = "LIFETIME"
        if subs and subs[0].get("expiry"):
            try:
                ts = int(subs[0]["expiry"])
                expires = datetime.datetime.fromtimestamp(ts).date().isoformat()
            except Exception:
                pass

        _save_local_license(plan, clean_code, expires)
        return True, f"تم التفعيل بنجاح! باقة {plan} (تنتهي في: {expires})."

    except (SystemExit, Exception):
        return False, "الكود غير صحيح أو منتهي أو مرتبط بجهاز آخر."