import app

print("=== CREDENTIALS ===")
for username, info in app.USERS.items():
    print("  " + username + " / " + info["password"] + "  [" + info["role"] + "]")

print()
print("=== ROUTE PROTECTION ===")
protected_paths = ["/api/upload", "/api/search", "/upload", "/search"]
for r in sorted(app.app.url_map.iter_rules(), key=str):
    mark = "[PROTECTED]" if str(r) in protected_paths else "           "
    print("  " + mark + "  " + str(r))

print()
print("=== Templates ===")
import os
for t in ["login.html", "upload.html", "search.html"]:
    exists = os.path.exists("templates/" + t)
    print("  " + t + ": " + ("OK" if exists else "MISSING"))
