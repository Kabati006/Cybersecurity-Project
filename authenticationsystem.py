import hashlib
import re

class User:
    def __init__(self, username, hashed_password):
        self.username = username
        self.hashed_password = hashed_password


class PasswordSecurity:
    
    @staticmethod
    def validate_strength(password):
        """Check password strength rules"""
        if len(password) < 8:
            return False, "Your password must be at least 8 characters long."
        if not re.search(r"[A-Z]", password):
            return False, "Your password must contain an uppercase letter."
        if not re.search(r"[a-z]", password):
            return False, "Your password must contain a lowercase letter."
        if not re.search(r"[0-9]", password):
            return False, "Your password must contain a number."
        
        return True, "Strong password."

    @staticmethod
    def hash_password(password):
        """Hash password using SHA-256"""
        return hashlib.sha256(password.encode()).hexdigest()


class AuthenticationSystem:
    def __init__(self):
        # Secure storage (hashed passwords only)
        self.users = {}

    def register_user(self, username, password):
        # Input validation
        if username in self.users:
            print("❌ Username already exists.")
            return
        
        valid, message = PasswordSecurity.validate_strength(password)
        if not valid:
            print(f"❌ Weak Password: {message}")
            return
        
        hashed = PasswordSecurity.hash_password(password)
        self.users[username] = User(username, hashed)
        print("✅ User registered securely!")

    def authenticate(self, username, password):
        # Access control logic
        if username not in self.users:
            print("❌ User not found.")
            return False
        
        hashed = PasswordSecurity.hash_password(password)
        stored_hash = self.users[username].hashed_password
        
        if hashed == stored_hash:
            print("🔓 Authentication successful! Access granted.")
            return True
        else:
            print("❌ Authentication failed. Incorrect password.")
            return False


# ===== Demo =====
auth_system = AuthenticationSystem()

# Registration
username = input("Enter your username: ")
password = input("Enter your password: ")
auth_system.register_user(username, password)

# Login
print("\n--- Login ---")
login_user = input("Username: ")
login_pass = input("Password: ")
auth_system.authenticate(login_user, login_pass)
