from flask import Flask, request, jsonify
import sqlite3
import uuid
import os
from waitress import serve

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect('keys.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS keys (key TEXT PRIMARY KEY, is_active BOOLEAN)''')
    conn.commit()
    conn.close()

@app.route('/generate', methods=['GET'])
def generate_key():
    new_key = str(uuid.uuid4())[:12].upper()
    conn = sqlite3.connect('keys.db')
    c = conn.cursor()
    c.execute("INSERT INTO keys (key, is_active) VALUES (?, ?)", (new_key, True))
    conn.commit()
    conn.close()
    return jsonify({"status": "success", "key": new_key})

@app.route('/verify', methods=['GET'])
def verify_key():
    user_key = request.args.get('key')
    if not user_key:
        return jsonify({"status": "error", "message": "No key provided"}), 400
    
    conn = sqlite3.connect('keys.db')
    c = conn.cursor()
    c.execute("SELECT is_active FROM keys WHERE key = ?", (user_key,))
    result = c.fetchone()
    conn.close()

    if result and result[0]:
        return jsonify({"status": "success", "message": "Key is valid"})
    else:
        return jsonify({"status": "error", "message": "Invalid or expired key"}), 403

if __name__ == '__main__':
    init_db()
    port = int(os.environ.get("PORT", 5000))
    print(f"Server running on port {port}")
    serve(app, host='0.0.0.0', port=port)
