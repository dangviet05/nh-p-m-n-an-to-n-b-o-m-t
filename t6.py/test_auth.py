import os
import unittest
import json
import sqlite3
from datetime import datetime, timedelta
import app as my_app
class AuthSystemTestCase(unittest.TestCase):
    def setUp(self):
        # Configure application for testing
        my_app.app.config['TESTING'] = True
        my_app.DB_FILE = 'auth_system_test.db'
        
        # Initialize a fresh database schema for testing
        conn = sqlite3.connect(my_app.DB_FILE)
        cursor = conn.cursor()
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
        self.client = my_app.app.test_client()
    def tearDown(self):
        # Clean up testing database
        if os.path.exists('auth_system_test.db'):
            os.remove('auth_system_test.db')
    def test_registration_and_unique_salts(self):
        # 1. Register users with different algorithms
        response_bcrypt = self.client.post('/api/register', json={
            'username': 'user_bcrypt',
            'password': 'Password123!',
            'algo': 'bcrypt'
        })
        self.assertEqual(response_bcrypt.status_code, 200)
        data_bcrypt = json.loads(response_bcrypt.data)
        self.assertIn('Đăng ký tài khoản thành công', data_bcrypt.get('message', ''))
        response_argon = self.client.post('/api/register', json={
            'username': 'user_argon2',
            'password': 'Password123!',
            'algo': 'argon2id'
        })
        self.assertEqual(response_argon.status_code, 200)
        response_pbkdf2 = self.client.post('/api/register', json={
            'username': 'user_pbkdf2',
            'password': 'Password123!',
            'algo': 'pbkdf2'
        })
        self.assertEqual(response_pbkdf2.status_code, 200)
        # 2. Inspect database directly to assert safety rules
        conn = sqlite3.connect(my_app.DB_FILE)
        cursor = conn.cursor()
        cursor.execute('SELECT username, password_hash, algo, salt FROM users')
        users = cursor.fetchall()
        conn.close()
        self.assertEqual(len(users), 3)
        salts = []
        for username, password_hash, algo, salt in users:
            # Rule 1: Passwords MUST NOT be stored in plain text
            self.assertNotEqual(password_hash, 'Password123!')
            # Rule 2: Passwords MUST NOT start with a simple SHA-256 length or be in plain format
            self.assertFalse(len(password_hash) == 64 and not password_hash.startswith("pbkdf2"))
            
            # Record the salt to verify uniqueness
            salts.append(salt)
            
            # Print for verification output
            print(f"Verified user '{username}': algo={algo}, salt={salt[:15]}..., hash={password_hash[:20]}...")
        # Rule 3: Each user must have a different unique salt
        self.assertEqual(len(set(salts)), 3, "Salts are not unique per user!")
        print("PASS: Verified that passwords are not plaintext and each user has a unique salt.")
    def test_login_success_and_failure_flow(self):
        # Register a test user
        self.client.post('/api/register', json={
            'username': 'test_login_user',
            'password': 'SecurePassword123!',
            'algo': 'pbkdf2'
        })
        # Test correct login
        response = self.client.post('/api/login', json={
            'username': 'test_login_user',
            'password': 'SecurePassword123!'
        })
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertEqual(data['status'], 'SUCCESS')
        # Test incorrect password login
        response_fail = self.client.post('/api/login', json={
            'username': 'test_login_user',
            'password': 'WrongPassword123'
        })
        self.assertEqual(response_fail.status_code, 401)
        data_fail = json.loads(response_fail.data)
        self.assertEqual(data_fail['status'], 'FAILURE')
        self.assertEqual(data_fail['failed_attempts'], 1)
        print("PASS: Verified correct login succeeds and incorrect login fails.")
    def test_account_lockout_mechanism(self):
        # Register user
        self.client.post('/api/register', json={
            'username': 'lock_me_out',
            'password': 'MySecurePassword123!',
            'algo': 'bcrypt'
        })
        # Fail logins 5 times
        for i in range(1, 6):
            response = self.client.post('/api/login', json={
                'username': 'lock_me_out',
                'password': 'IncorrectPassword'
            })
            self.assertEqual(response.status_code, 401)
            data = json.loads(response.data)
            self.assertEqual(data['failed_attempts'], i)
            
            if i == 5:
                # 5th attempt triggers lockout
                self.assertIsNotNone(data.get('locked_until'))
                self.assertIn('khóa', data['reason'])
                print("5th failed login correctly triggered account lock.")
        # 6th attempt should immediately return locked error
        response_6 = self.client.post('/api/login', json={
            'username': 'lock_me_out',
            'password': 'MySecurePassword123!'  # correct password, but account is locked
        })
        self.assertEqual(response_6.status_code, 401)
        data_6 = json.loads(response_6.data)
        self.assertIn('khóa', data_6['reason'])
        print("PASS: Verified account lockout triggers after 5 failures and rejects authentications.")
    def test_password_change_flow(self):
        # Register
        self.client.post('/api/register', json={
            'username': 'change_pwd_user',
            'password': 'OldPassword123!',
            'algo': 'argon2id'
        })
        # Test incorrect current password change
        response_fail = self.client.post('/api/change-password', json={
            'username': 'change_pwd_user',
            'current_password': 'IncorrectOldPassword',
            'new_password': 'NewPassword123!',
            'new_algo': 'pbkdf2'
        })
        self.assertEqual(response_fail.status_code, 401)
        # Test successful password change to PBKDF2
        response_success = self.client.post('/api/change-password', json={
            'username': 'change_pwd_user',
            'current_password': 'OldPassword123!',
            'new_password': 'NewPassword123!',
            'new_algo': 'pbkdf2'
        })
        self.assertEqual(response_success.status_code, 200)
        # Try logging in with the old password (should fail)
        login_old = self.client.post('/api/login', json={
            'username': 'change_pwd_user',
            'password': 'OldPassword123!'
        })
        self.assertEqual(login_old.status_code, 401)
        # Try logging in with the new password (should succeed)
        login_new = self.client.post('/api/login', json={
            'username': 'change_pwd_user',
            'password': 'NewPassword123!'
        })
        self.assertEqual(login_new.status_code, 200)
        data_login = json.loads(login_new.data)
        self.assertEqual(data_login['status'], 'SUCCESS')
        print("PASS: Verified secure password change flow and re-authentication with new password.")
if __name__ == '__main__':
    unittest.main()