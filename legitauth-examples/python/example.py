from sdk.legitauth import LegitAuth

# Initialize LegitAuth client
app = LegitAuth(
    name="YourAppName",
    owner_id="YourOwnerId",
    secret="YourAppSecret",
    version="1.0"
)

# Test license verification
license_key = input("Enter License Key: ").strip()
if app.license(license_key):
    print("Login successful! Welcome,", app.user_data.get("username"))
else:
    print("Verification failed:", app.response.get("message"))
