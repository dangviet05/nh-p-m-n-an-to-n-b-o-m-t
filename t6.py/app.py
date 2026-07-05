import os
import sys
import sqlite3
import time
import base64
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from flask import Flask, request, jsonify, render_template
# Initialize Flask app
app = Flask(__name__, template_folder='templates', static_folder='static')
DB_FILE = 'auth_system.db'
# Try importing bcrypt and argon2
try:
    import bcrypt
    HAS_BCRYPT = True
except ImportError:
    HAS_BCRYPT = False
try:
    import argon2
    from argon2 import PasswordHasher
    HAS_ARGON2 = True
except ImportError:
    HAS_ARGON2 = False
# ==========================================
# DATABASE HELPER & INITIALIZATION
# ==========================================
def get_db_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn
def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    # Users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            algo TEXT NOT NULL,
            salt TEXT NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    # Login logs table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            status TEXT NOT NULL,
            reason TEXT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT
        )
    ''')
    conn.commit()
    conn.close()
# ==========================================
# CRYPTOGRAPHIC HELPERS (Bcrypt, Argon2id, PBKDF2)
# ==========================================
# 1. PBKDF2 with HMAC-SHA256
def hash_pbkdf2(password: str, salt: bytes = None, iterations: int = 100000) -> tuple:
    if salt is None:
        salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode('utf-8')
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
    hash_b64 = base64.b64encode(dk).decode('utf-8')
    # Format: pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>
    formatted_hash = f"pbkdf2_sha256${iterations}${salt_b64}${hash_b64}"
    return formatted_hash, salt_b64
def verify_pbkdf2(password: str, stored_hash: str) -> bool:
    try:
        parts = stored_hash.split('$')
        if len(parts) != 4 or parts[0] != 'pbkdf2_sha256':
            return False
        iterations = int(parts[1])
        salt = base64.b64decode(parts[2])
        original_hash = base64.b64decode(parts[3])
        
        dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
        return hmac.compare_digest(dk, original_hash)
    except Exception:
        return False
# 2. bcrypt (with custom fallback if lib not present)
def hash_bcrypt(password: str) -> tuple:
    if HAS_BCRYPT:
        salt_bytes = bcrypt.gensalt(rounds=12)
        salt_b64 = base64.b64encode(salt_bytes).decode('utf-8')
        hash_bytes = bcrypt.hashpw(password.encode('utf-8'), salt_bytes)
        return hash_bytes.decode('utf-8'), salt_b64
    else:
        # Fallback to PBKDF2 with high iterations if bcrypt is missing
        salt = os.urandom(16)
        salt_b64 = base64.b64encode(salt).decode('utf-8')
        formatted_hash, _ = hash_pbkdf2(password, salt, iterations=120000)
        return f"fallback_bcrypt${formatted_hash}", salt_b64
def verify_bcrypt(password: str, stored_hash: str) -> bool:
    if HAS_BCRYPT and not stored_hash.startswith("fallback_bcrypt$"):
        try:
            return bcrypt.checkpw(password.encode('utf-8'), stored_hash.encode('utf-8'))
        except Exception:
            return False
    else:
        # Resolve fallback
        if stored_hash.startswith("fallback_bcrypt$"):
            real_hash = stored_hash.replace("fallback_bcrypt$", "", 1)
            return verify_pbkdf2(password, real_hash)
        return False
# 3. Argon2id (with custom fallback if lib not present)
def hash_argon2(password: str) -> tuple:
    if HAS_ARGON2:
        ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
        hash_str = ph.hash(password)
        # Extract salt from argon2 hash: $argon2id$v=19$m=65536,t=3,p=4$salt$hash
        parts = hash_str.split('$')
        salt_b64 = parts[4] if len(parts) > 4 else "argon2_internal"
        return hash_str, salt_b64
    else:
        # Fallback to PBKDF2 with high iterations if argon2 is missing
        salt = os.urandom(16)
        salt_b64 = base64.b64encode(salt).decode('utf-8')
        formatted_hash, _ = hash_pbkdf2(password, salt, iterations=150000)
        return f"fallback_argon2${formatted_hash}", salt_b64
def verify_argon2(password: str, stored_hash: str) -> bool:
    if HAS_ARGON2 and not stored_hash.startswith("fallback_argon2$"):
        try:
            ph = PasswordHasher()
            return ph.verify(stored_hash, password)
        except Exception:
            return False
    else:
        if stored_hash.startswith("fallback_argon2$"):
            real_hash = stored_hash.replace("fallback_argon2$", "", 1)
            return verify_pbkdf2(password, real_hash)
        return False
# ==========================================
# BUSINESS LOGIC API ENDPOINTS
# ==========================================
@app.route('/')
def index():
    return render_template('index.html', has_bcrypt=HAS_BCRYPT, has_argon2=HAS_ARGON2)
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')
    algo = data.get('algo', 'bcrypt').lower()
    
    if not username or not password:
        return jsonify({'error': 'Tên đăng nhập và mật khẩu không được để trống'}), 400
        
    if len(password) < 8:
        return jsonify({'error': 'Mật khẩu phải dài tối thiểu 8 ký tự'}), 400
        
    if algo not in ['bcrypt', 'argon2id', 'pbkdf2']:
        return jsonify({'error': 'Thuật toán băm được chọn không hợp lệ'}), 400
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Check if user exists
    cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
    if cursor.fetchone():
        conn.close()
        return jsonify({'error': 'Tên đăng nhập đã tồn tại'}), 409
    # Hash the password based on selected algorithm
    try:
        if algo == 'bcrypt':
            pwd_hash, salt = hash_bcrypt(password)
        elif algo == 'argon2id':
            pwd_hash, salt = hash_argon2(password)
        else: # pbkdf2
            pwd_hash, salt = hash_pbkdf2(password)
            
        cursor.execute(
            'INSERT INTO users (username, password_hash, algo, salt) VALUES (?, ?, ?, ?)',
            (username, pwd_hash, algo, salt)
        )
        conn.commit()
        success = True
    except Exception as e:
        success = False
        err_msg = str(e)
    finally:
        conn.close()
        
    if success:
        return jsonify({'message': f'Đăng ký tài khoản thành công sử dụng {algo}!'})
    else:
        return jsonify({'error': f'Đăng ký thất bại: {err_msg}'}), 500
@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')
    ip_addr = request.remote_addr
    if not username or not password:
        return jsonify({'error': 'Tên đăng nhập và mật khẩu không được để trống'}), 400
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    
    now_str = datetime.now(timezone.utc).isoformat()
    
    # User not found helper
    def log_attempt_and_respond(status, reason, attempts=None, locked_until=None):
        cursor.execute(
            'INSERT INTO login_logs (username, status, reason, ip_address) VALUES (?, ?, ?, ?)',
            (username, status, reason, ip_addr)
        )
        conn.commit()
        conn.close()
        response = {'status': status, 'reason': reason}
        if attempts is not None:
            response['failed_attempts'] = attempts
        if locked_until is not None:
            response['locked_until'] = locked_until
        return jsonify(response), 200 if status == 'SUCCESS' else 401
    if not user:
        # Slow down to prevent enumeration timing attacks
        time.sleep(0.3)
        return log_attempt_and_respond('FAILURE', 'Tên đăng nhập không tồn tại')
        
    # Check if account is locked
    locked_until = user['locked_until']
    if locked_until:
        locked_time = datetime.fromisoformat(locked_until)
        if datetime.now(timezone.utc) < locked_time:
            # Still locked
            seconds_left = int((locked_time - datetime.now(timezone.utc)).total_seconds())
            return log_attempt_and_respond('FAILURE', 'Tài khoản đang bị khóa tạm thời', user['failed_attempts'], locked_until)
        else:
            # Lock has expired, reset attempts
            cursor.execute('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', (user['id'],))
            conn.commit()
            
    # Verify password based on the algorithm of the user
    stored_hash = user['password_hash']
    algo = user['algo']
    
    is_valid = False
    try:
        if algo == 'bcrypt':
            is_valid = verify_bcrypt(password, stored_hash)
        elif algo == 'argon2id':
            is_valid = verify_argon2(password, stored_hash)
        elif algo == 'pbkdf2':
            is_valid = verify_pbkdf2(password, stored_hash)
    except Exception as e:
        is_valid = False
    if is_valid:
        # Reset failed attempts on success
        cursor.execute('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', (user['id'],))
        return log_attempt_and_respond('SUCCESS', 'Xác thực đăng nhập thành công')
    else:
        # Increment failed attempts
        new_attempts = user['failed_attempts'] + 1
        new_lock = None
        
        if new_attempts >= 5:
            # Lock for 60 seconds
            lock_duration = datetime.now(timezone.utc) + timedelta(seconds=60)
            new_lock = lock_duration.isoformat()
            cursor.execute('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?', 
                           (new_attempts, new_lock, user['id']))
            reason = 'Tài khoản bị khóa do nhập sai 5 lần liên tiếp'
        else:
            cursor.execute('UPDATE users SET failed_attempts = ? WHERE id = ?', 
                           (new_attempts, user['id']))
            reason = 'Mật khẩu không chính xác'
            
        return log_attempt_and_respond('FAILURE', reason, new_attempts, new_lock)
@app.route('/api/change-password', methods=['POST'])
def change_password():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    new_algo = data.get('new_algo', 'bcrypt').lower()
    if not username or not current_password or not new_password:
        return jsonify({'error': 'Tên đăng nhập, mật khẩu hiện tại và mật khẩu mới không được để trống'}), 400
        
    if len(new_password) < 8:
        return jsonify({'error': 'Mật khẩu mới phải dài tối thiểu 8 ký tự'}), 400
        
    if new_algo not in ['bcrypt', 'argon2id', 'pbkdf2']:
        return jsonify({'error': 'Thuật toán băm được chọn không hợp lệ'}), 400
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    
    if not user:
        conn.close()
        return jsonify({'error': 'Không tìm thấy tài khoản người dùng'}), 404
        
    # Verify current password
    stored_hash = user['password_hash']
    algo = user['algo']
    
    is_valid = False
    try:
        if algo == 'bcrypt':
            is_valid = verify_bcrypt(current_password, stored_hash)
        elif algo == 'argon2id':
            is_valid = verify_argon2(current_password, stored_hash)
        elif algo == 'pbkdf2':
            is_valid = verify_pbkdf2(current_password, stored_hash)
    except Exception:
        is_valid = False
        
    if not is_valid:
        # Add to logs
        cursor.execute(
            'INSERT INTO login_logs (username, status, reason) VALUES (?, ?, ?)',
            (username, 'FAILURE', 'Password change rejected - incorrect old password')
        )
        conn.commit()
        conn.close()
        return jsonify({'error': 'Mật khẩu hiện tại không chính xác'}), 401
    # Hash new password
    try:
        if new_algo == 'bcrypt':
            new_hash, salt = hash_bcrypt(new_password)
        elif new_algo == 'argon2id':
            new_hash, salt = hash_argon2(new_password)
        else: # pbkdf2
            new_hash, salt = hash_pbkdf2(new_password)
            
        cursor.execute(
            'UPDATE users SET password_hash = ?, algo = ?, salt = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?',
            (new_hash, new_algo, salt, user['id'])
        )
        # Log successful password change
        cursor.execute(
            'INSERT INTO login_logs (username, status, reason) VALUES (?, ?, ?)',
            (username, 'SUCCESS', 'Password changed successfully')
        )
        conn.commit()
        success = True
    except Exception as e:
        success = False
        err_msg = str(e)
    finally:
        conn.close()
        
    if success:
        return jsonify({'message': f'Đổi mật khẩu thành công sử dụng {new_algo}!'})
    else:
        return jsonify({'error': f'Đổi mật khẩu thất bại: {err_msg}'}), 500
# ==========================================
# ADMIN INSPECTOR & UTILITY ENDPOINTS
# ==========================================
@app.route('/api/db-state', methods=['GET'])
def db_state():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Get all users (masking is done in JS, but let's send data safely)
    cursor.execute('SELECT id, username, password_hash, algo, salt, failed_attempts, locked_until, created_at FROM users')
    users = [dict(row) for row in cursor.fetchall()]
    
    # Get last 50 logs
    cursor.execute('SELECT * FROM login_logs ORDER BY id DESC LIMIT 50')
    logs = [dict(row) for row in cursor.fetchall()]
    
    conn.close()
    return jsonify({
        'users': users,
        'logs': logs,
        'has_bcrypt': HAS_BCRYPT,
        'has_argon2': HAS_ARGON2
    })
@app.route('/api/reset-db', methods=['POST'])
def reset_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM users')
    cursor.execute('DELETE FROM login_logs')
    conn.commit()
    conn.close()
    return jsonify({'message': 'Xóa sạch cơ sở dữ liệu thành công'})
@app.route('/api/unlock-user', methods=['POST'])
def unlock_user():
    data = request.get_json() or {}
    username = data.get('username', '')
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?', (username,))
    conn.commit()
    conn.close()
    return jsonify({'message': f'Đã mở khóa tài khoản {username} thành công'})
# ==========================================
# BENCHMARK ENDPOINT (empirical comparison)
# ==========================================
@app.route('/api/benchmark', methods=['GET'])
def run_benchmark():
    test_password = "SecurePassword123!"
    results = {}
    # 1. SHA-256 (naive hash)
    t0 = time.perf_counter()
    for _ in range(100):
        hashlib.sha256(test_password.encode('utf-8')).hexdigest()
    t1 = time.perf_counter()
    results['sha256'] = ((t1 - t0) / 100) * 1000.0  # ms per hash
    # 2. PBKDF2 (100k iterations)
    t0 = time.perf_counter()
    salt = os.urandom(16)
    for _ in range(5):
        hashlib.pbkdf2_hmac('sha256', test_password.encode('utf-8'), salt, 100000)
    t1 = time.perf_counter()
    results['pbkdf2'] = ((t1 - t0) / 5) * 1000.0  # ms per hash
    # 3. bcrypt
    if HAS_BCRYPT:
        t0 = time.perf_counter()
        # run 2 times because it's slow
        for _ in range(2):
            salt_b = bcrypt.gensalt(rounds=12)
            bcrypt.hashpw(test_password.encode('utf-8'), salt_b)
        t1 = time.perf_counter()
        results['bcrypt'] = ((t1 - t0) / 2) * 1000.0
    else:
        results['bcrypt'] = -1.0 # unavailable
    # 4. argon2id
    if HAS_ARGON2:
        t0 = time.perf_counter()
        # run 2 times
        ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
        for _ in range(2):
            ph.hash(test_password)
        t1 = time.perf_counter()
        results['argon2id'] = ((t1 - t0) / 2) * 1000.0
    else:
        results['argon2id'] = -1.0 # unavailable
    return jsonify(results)
if __name__ == '__main__':
    init_db()
    # Run the server on port 5000
    app.run(host='0.0.0.0', port=5000, debug=True)