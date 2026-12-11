from flask import Flask, request, jsonify
import time
import hmac
import hashlib
import base64
import os
from waitress import serve

app = Flask(__name__)
# مفتاح التشفير السري (لا تشاركه مع أحد)
SECRET_KEY = b"SOFAINEROBOT_KING_SECRET_2024"

# دالة توليد مفتاح صالح لمدة 24 ساعة
def generate_signed_key(expiry_seconds=86400): # 86400 ثانية = 24 ساعة
    # حساب وقت الانتهاء (الوقت الحالي + 24 ساعة)
    expiry_time = int(time.time()) + expiry_seconds
    
    # صنع توقيع رقمي لا يمكن تزويره
    payload = f"{expiry_time}".encode('utf-8')
    signature = hmac.new(SECRET_KEY, payload, hashlib.sha256).hexdigest()[:16]
    
    # دمج وقت الانتهاء مع التوقيع
    key_raw = f"{expiry_time}.{signature}"
    
    # ترميز المفتاح ليصبح نصاً مقروءاً
    return base64.urlsafe_b64encode(key_raw.encode('utf-8')).decode('utf-8')

# دالة التحقق من المفتاح
def verify_signed_key(key):
    try:
        # فك ترميز المفتاح
        decoded = base64.urlsafe_b64decode(key.encode('utf-8')).decode('utf-8')
        expiry_str, signature = decoded.split('.')
        expiry_time = int(expiry_str)

        # إعادة حساب التوقيع للتأكد أن المفتاح لم يتم تزويره
        payload = f"{expiry_time}".encode('utf-8')
        expected_sig = hmac.new(SECRET_KEY, payload, hashlib.sha256).hexdigest()[:16]

        if not hmac.compare_digest(signature, expected_sig):
            return False, "Invalid key signature"

        # التحقق من الوقت (هل انتهت الـ 24 ساعة؟)
        if time.time() > expiry_time:
            return False, "Key expired (24 hours passed)"

        return True, "Key is valid"
    except Exception:
        return False, "Invalid key format"

@app.route('/generate', methods=['GET'])
def generate():
    key = generate_signed_key()
    return jsonify({"status": "success", "key": key})

@app.route('/verify', methods=['GET'])
def verify():
    user_key = request.args.get('key')
    if not user_key:
        return jsonify({"status": "error", "message": "No key provided"}), 400

    is_valid, message = verify_signed_key(user_key)
    if is_valid:
        return jsonify({"status": "success", "message": message})
    else:
        return jsonify({"status": "error", "message": message}), 403

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    print(f"Server running on port {port}")
    serve(app, host='0.0.0.0', port=port)
