import os
import sys

# Add repo /sdk directory to Python import path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk")))

from legitauth import LegitAuthApp

# Initialize LegitAuth v3 (Ed25519 Cryptographic Edition)
app = LegitAuthApp(
    name="YourAppName",
    ownerid="YourOwnerId",
    secret="YourAppSecret",
    version="1.0"
)
app.init()

# Test license verification
license_key = input("Enter License Key: ").strip()
if app.license(license_key):
    print("Authorized! Welcome,", app.user_data.username)
    print("Expires at:", app.user_data.expires_at)
else:
    print("Verification failed:", app.response.message)
