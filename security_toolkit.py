
import os
import sys
import ssl
import stat
import time
import json
import hmac
import shutil
import socket
import sqlite3
import hashlib
import tempfile
import zipfile
import getpass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qs

import requests


# ======================================================================
# helpers
# ======================================================================
def banner(title):
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)


def ask(prompt):
    return input(prompt).strip()


def normalize_url(url):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def hash_file(path):
    """SHA-256 of a file, read in chunks so large files are fine."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ======================================================================
# 1. WEBSITE SECURITY CHECK
# ======================================================================
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def check_ssl(hostname, port=443):
    banner("SSL CERTIFICATE CHECK")
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        print("SSL certificate found")
        issuer = dict(item[0] for item in cert["issuer"])
        print("Issuer:", issuer.get("organizationName", "unknown"), "/", issuer.get("commonName", ""))

        expiry = datetime.strptime(" ".join(cert["notAfter"].split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (expiry - datetime.now(timezone.utc)).days
        print("Expires:", expiry.strftime("%d-%m-%Y"), f"({days_left} days left)")
        if days_left < 0:
            print("WARNING: certificate has expired")
        elif days_left < 30:
            print("WARNING: certificate expires soon")
    except Exception as e:
        print("SSL certificate info not available:", e)


def check_website():
    banner("WEBSITE SECURITY CHECK")
    url = normalize_url(ask("Enter website URL (e.g. https://www.example.com): "))
    parsed = urlparse(url)
    hostname = parsed.hostname

    # ---- response time ----
    try:
        start = time.time()
        response = requests.get(url, timeout=10)
        response_time = round(time.time() - start, 3)
    except requests.RequestException as e:
        print("Unable to connect to website:", e)
        return

    print("Website reachable")
    print("Final URL:", response.url)
    print("Status code:", response.status_code)
    print("Response time:", response_time, "seconds")

    # ---- HTTPS ----
    if response.url.startswith("https://"):
        print("HTTPS enabled")
    else:
        print("HTTPS NOT enabled")

    # ---- security headers ----
    banner("SECURITY HEADERS")
    score = 0
    for header in SECURITY_HEADERS:
        if header in response.headers:          # response.headers is case-insensitive
            score += 1
            print("Header found:", header)
        else:
            print("Missing:", header)
    print(f"Score: {score}/{len(SECURITY_HEADERS)}")

    # ---- cookies ----
    banner("COOKIES")
    if len(response.cookies) == 0:
        print("No cookies set")
    for cookie in response.cookies:
        print("Cookie:", cookie.name)
        print("  Secure flag:", "enabled" if cookie.secure else "missing")
        httponly = cookie.has_nonstandard_attr("HttpOnly")
        print("  HttpOnly flag:", "enabled" if httponly else "missing")

    # ---- robots.txt ----
    banner("ROBOTS.TXT")
    final = urlparse(response.url)
    robots_url = f"{final.scheme}://{final.netloc}/robots.txt"
    try:
        res = requests.get(robots_url, timeout=5)
        if res.status_code == 200:
            print("robots.txt found:", robots_url)
            lines = [line for line in res.text.splitlines() if line.strip()][:10]
            print("First lines:")
            for line in lines:
                print("   ", line)
        else:
            print("robots.txt not found (status", res.status_code, ")")
    except requests.RequestException as e:
        print("Could not fetch robots.txt:", e)

    # ---- SSL ----
    if hostname:
        check_ssl(hostname)


# ======================================================================
# 2. PASSWORD LEAK CHECKER (k-anonymity)
# ======================================================================
def password_leak_check():
    banner("PASSWORD LEAK CHECKER")
    password = getpass.getpass("Enter password (hidden): ")
    if not password:
        print("No password entered")
        return

    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    print("SHA1:", sha1)
    print("Prefix sent to API:", prefix)
    print("Only the 5-character prefix leaves this machine; the rest is compared locally.")

    try:
        res = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true"},
            timeout=5,
        )
        res.raise_for_status()
    except requests.RequestException as e:
        print("Could not reach the breach API:", e)
        return

    count = 0
    for line in res.text.splitlines():
        hash_suffix, _, times = line.partition(":")
        if hash_suffix.strip() == suffix:
            count = int(times.strip() or 0)
            break

    if count:
        print(f"FOUND in known breaches {count:,} times - change this password everywhere it is used.")
    else:
        print("Not found in known breaches")


# ======================================================================
# 3 & 4. HASH TOOLS
# ======================================================================
HASH_TYPES = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}

# Mock user database (username -> SHA-256 of password)
MOCK_USERS = {
    "amit": hashlib.sha256("Hello@123".encode()).hexdigest(),
    "raj": hashlib.sha256("Python@123".encode()).hexdigest(),
    "Darshan": hashlib.sha256("Admin@123".encode()).hexdigest(),
}


def identify_hash():
    banner("HASH IDENTIFIER")
    h = ask("Enter a hash: ")
    is_hex = bool(h) and all(c in "0123456789abcdefABCDEF" for c in h)
    if not is_hex:
        print("Input is not a valid hexadecimal string")
        return
    algo = HASH_TYPES.get(len(h))
    if algo:
        print("Possible algorithm:", algo)
    else:
        print("Unknown hash (length", len(h), ")")


def verify_login():
    banner("HASH VERIFICATION (mock database)")
    print("Users in mock DB:", ", ".join(MOCK_USERS))
    username = ask("Username: ")
    password = getpass.getpass("Password: ")

    stored = MOCK_USERS.get(username)
    if stored is None:
        print("User not found")
        return

    supplied = hashlib.sha256(password.encode()).hexdigest()
    if hmac.compare_digest(stored, supplied):
        print("Login OK - password hash matches")
    else:
        print("Invalid password")


# ======================================================================
# 5. NETWORK SECURITY SCANNER
# ======================================================================
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "Remote Desktop",
}

RISK_TABLE = {
    21: "HIGH - credentials sent in cleartext",
    22: "MEDIUM - make sure password login is disabled, use keys",
    25: "MEDIUM - check for open relay / spam abuse",
    53: "MEDIUM - check it is not an open resolver",
    80: "LOW - unencrypted HTTP, redirect to HTTPS",
    110: "HIGH - mail credentials may be cleartext",
    143: "MEDIUM - ensure IMAP is only offered over TLS",
    443: "LOW - expected for web services",
    3306: "HIGH - database should not be exposed publicly",
    3389: "HIGH - common ransomware entry point, restrict access",
}


def network_scan():
    banner("NETWORK SECURITY SCANNER")
    target = ask("Enter domain name or IP: ")
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("Unable to resolve target")
        return

    print("Target:", target)
    print("IP address:", ip)
    print("\nChecking common ports...\n")

    open_ports = []
    start = time.time()
    for port, service in COMMON_PORTS.items():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            if s.connect_ex((ip, port)) == 0:
                print(f"Port {port:<5} OPEN    {service}")
                open_ports.append((port, service))
            else:
                print(f"Port {port:<5} closed  {service}")
    elapsed = round(time.time() - start, 2)

    banner("NETWORK SECURITY REPORT")
    print("Target:", target)
    print("IP address:", ip)
    print("Ports checked:", len(COMMON_PORTS))
    print("Open ports:", len(open_ports))
    print("Scan time:", elapsed, "seconds")
    print()
    if not open_ports:
        print("No common ports are open")
    else:
        for port, service in open_ports:
            print(f"{port} ({service}): {RISK_TABLE.get(port, 'review manually')}")
    print("\nScan completed.")


# ======================================================================
# 6. FILE INTEGRITY CHECKER
# ======================================================================
BASELINE_NAME = ".integrity_baseline.json"


def scan_folder(folder):
    """Return {relative_path: sha256} for every file under folder."""
    result = {}
    for root, _, files in os.walk(folder):
        for name in files:
            if name == BASELINE_NAME:
                continue
            full = os.path.join(root, name)
            rel = os.path.relpath(full, folder)
            try:
                result[rel] = hash_file(full)
            except OSError as e:
                print("Skipped:", rel, "-", e)
    return result


def file_integrity():
    banner("FILE INTEGRITY CHECKER")
    folder = ask("Enter folder path: ")
    if not os.path.isdir(folder):
        print("Folder not found")
        return

    print("1. Create baseline (snapshot the folder now)")
    print("2. Check folder against baseline")
    mode = ask("Choose 1 or 2: ")
    baseline_path = os.path.join(folder, BASELINE_NAME)

    if mode == "1":
        files = scan_folder(folder)
        with open(baseline_path, "w", encoding="utf-8") as f:
            json.dump({"created": datetime.now().isoformat(), "files": files}, f, indent=2)
        print(f"Baseline saved with {len(files)} files -> {baseline_path}")

    elif mode == "2":
        if not os.path.exists(baseline_path):
            print("No baseline found - create one first (option 1).")
            return
        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline = json.load(f)["files"]

        current = scan_folder(folder)
        safe = modified = new = missing = 0

        for rel, digest in current.items():
            if rel not in baseline:
                print(rel, "--> NEW")
                new += 1
            elif baseline[rel] != digest:
                print(rel, "--> MODIFIED")
                modified += 1
            else:
                print(rel, "--> safe")
                safe += 1

        for rel in baseline:
            if rel not in current:
                print(rel, "--> MISSING (deleted or moved)")
                missing += 1

        banner("FILE INTEGRITY SUMMARY")
        print("Safe:", safe, "| Modified:", modified, "| New:", new, "| Missing:", missing)
    else:
        print("Invalid choice")


# ======================================================================
# 7. DIGITAL EVIDENCE ANALYZER
# ======================================================================
ZIP_NAME = "ZIP Archive"
PE_NAME = "Windows Executable (PE)"

MAGIC_BYTES = [
    (b"%PDF", "PDF Document"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"PK\x03\x04", ZIP_NAME),
    (b"MZ", PE_NAME),
    (b"\x7fELF", "Linux Executable (ELF)"),
]

# Which detected content types are consistent with each extension
EXT_EXPECTED = {
    ".pdf": {"PDF Document"},
    ".jpg": {"JPEG Image"},
    ".jpeg": {"JPEG Image"},
    ".png": {"PNG Image"},
    ".zip": {ZIP_NAME},
    ".docx": {ZIP_NAME},
    ".xlsx": {ZIP_NAME},
    ".pptx": {ZIP_NAME},
    ".exe": {PE_NAME},
    ".dll": {PE_NAME},
}


def detect_magic(header):
    for signature, name in MAGIC_BYTES:
        if header.startswith(signature):
            return name
    return "Unknown"


def analyze_file():
    banner("DIGITAL EVIDENCE ANALYZER")
    path = ask("Enter file path: ")
    if not os.path.isfile(path):
        print("File not found")
        return

    ext = os.path.splitext(path)[1].lower()
    name = os.path.basename(path)

    # ---- basic info ----
    banner("BASIC INFO")
    print("Name:", name)
    print("Extension:", ext or "(none)")
    print("Size:", os.path.getsize(path), "bytes")
    print("SHA256:", hash_file(path))

    # ---- timeline ----
    banner("TIMELINE ANALYSIS")
    fmt = "%d-%m-%Y %I:%M:%S %p"
    print("Created :", datetime.fromtimestamp(os.path.getctime(path)).strftime(fmt))
    print("Modified:", datetime.fromtimestamp(os.path.getmtime(path)).strftime(fmt))
    print("Accessed:", datetime.fromtimestamp(os.path.getatime(path)).strftime(fmt))
    print("Note: on Windows ctime is the creation time; on Linux/macOS it is the last metadata change.")

    # ---- signature (magic bytes) ----
    banner("FILE SIGNATURE ANALYSIS")
    with open(path, "rb") as f:
        header = f.read(16)
    print("Header (hex):", " ".join(f"{b:02X}" for b in header[:8]))
    detected = detect_magic(header)
    print("Detected content type:", detected)

    expected = EXT_EXPECTED.get(ext)
    if expected is None:
        print("Extension not in known list - nothing to compare")
    elif detected in expected:
        print("Extension matches content")
    else:
        print(f"WARNING: extension '{ext}' does not match the content ({detected}) - possible disguised file")

    # ---- ZIP analysis ----
    if zipfile.is_zipfile(path):
        banner("ZIP ANALYSIS")
        try:
            with zipfile.ZipFile(path, "r") as zf:
                entries = zf.infolist()
                print("Total entries:", len(entries))
                encrypted_any = False
                for info in entries:
                    is_enc = bool(info.flag_bits & 0x1)
                    encrypted_any = encrypted_any or is_enc
                    tag = "  [ENCRYPTED]" if is_enc else ""
                    print(f"  {info.filename}  ({info.file_size} bytes){tag}")
                print("Contains encrypted entries:", "YES" if encrypted_any else "NO")
        except zipfile.BadZipFile as e:
            print("Could not read archive:", e)

    # ---- hidden file check ----
    banner("HIDDEN FILE CHECK")
    print("Dot-file (hidden on Linux/macOS):", "YES" if name.startswith(".") else "NO")
    if sys.platform.startswith("win"):
        attrs = getattr(os.stat(path), "st_file_attributes", 0)
        print("Hidden attribute (Windows):", "YES" if attrs & stat.FILE_ATTRIBUTE_HIDDEN else "NO")

    # ---- image metadata ----
    if ext in (".jpg", ".jpeg", ".png") or detected in ("JPEG Image", "PNG Image"):
        banner("IMAGE ANALYSIS")
        try:
            from PIL import Image, ExifTags
            with Image.open(path) as img:
                print("Width:", img.width)
                print("Height:", img.height)
                print("Format:", img.format)
                print("Color mode:", img.mode)
                print("\nMetadata (EXIF):")
                exif = img.getexif()
                if not exif:
                    print("  none found")
                for tag_id, value in exif.items():
                    tag = ExifTags.TAGS.get(tag_id, tag_id)
                    print(f"  {tag}: {value}")
        except ImportError:
            print("Pillow is not installed - run: pip install pillow")
        except Exception as e:
            print("Could not read image:", e)


# ======================================================================
# 8. BROWSER HISTORY ANALYZER (Chrome)
# ======================================================================
def chrome_history_path(profile):
    if sys.platform.startswith("win"):
        base = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "User Data")
    elif sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support/Google/Chrome")
    else:
        base = os.path.expanduser("~/.config/google-chrome")
    return os.path.join(base, profile, "History")


def chrome_time_to_datetime(value):
    """Chrome stores timestamps as microseconds since 1601-01-01 UTC."""
    if not value:
        return None
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)


def browser_history_analyzer():
    banner("BROWSER HISTORY ANALYZER (Chrome)")
    profile = ask("Chrome profile folder [Default]: ") or "Default"
    src = chrome_history_path(profile)
    if not os.path.exists(src):
        print("History file not found:", src)
        return

    # Chrome locks the live database, so work on a temporary copy
    tmp_dir = tempfile.mkdtemp()
    tmp_db = os.path.join(tmp_dir, "History_copy.db")
    try:
        shutil.copy2(src, tmp_db)
        conn = sqlite3.connect(tmp_db)
        try:
            rows = conn.execute(
                "SELECT url, title, visit_count, last_visit_time "
                "FROM urls ORDER BY last_visit_time DESC"
            ).fetchall()
        finally:
            conn.close()
    except (OSError, sqlite3.Error) as e:
        print("Could not read history (close Chrome and try again):", e)
        return
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    domain_stats = {}
    total_visits = 0
    searches = []

    # Calculate total visits for each domain
    for url, title, visits, ctime in rows:

        if not url:
            continue

        # extract domain name from url
        d = urlparse(url).netloc.replace("www.", "")

        if not d:
            continue

        visits = visits or 0
        total_visits += visits

        # add visits if domain already exists
        domain_stats[d] = domain_stats.get(d, 0) + visits

        # collect Google searches
        parsed = urlparse(url)
        if "google." in d and parsed.path.startswith("/search"):
            query = parse_qs(parsed.query).get("q", [""])[0]
            if query:
                searches.append((chrome_time_to_datetime(ctime), query))

    # sort domains by highest visit count
    sorted_domains = sorted(domain_stats.items(), key=lambda x: x[1], reverse=True)

    banner("SUMMARY")
    print("Total history records:", len(rows))
    print("Unique domains:", len(domain_stats))
    print("Total website visits:", total_visits)
    if sorted_domains:
        top_domain, top_count = sorted_domains[0]
        print(f"Most visited website: {top_domain} ({top_count} visits)")

    banner("TOP 10 DOMAINS")
    for domain, count in sorted_domains[:10]:
        print(f"{count:>6}  {domain}")

    banner("GOOGLE SEARCHES (most recent first)")
    if not searches:
        print("No Google searches found")
    for when, query in searches[:20]:
        ts = when.astimezone().strftime("%d-%m-%Y %I:%M %p") if when else "unknown time"
        print(f"{ts}  |  {query}")
    print("Total Google searches found:", len(searches))

    print("\nInvestigation completed successfully")


# ======================================================================
# MENU
# ======================================================================
MENU = {
    "1": ("Website security check", check_website),
    "2": ("Password leak checker", password_leak_check),
    "3": ("Hash identifier", identify_hash),
    "4": ("Hash verification (mock DB)", verify_login),
    "5": ("Network security scanner", network_scan),
    "6": ("File integrity checker", file_integrity),
    "7": ("Digital evidence analyzer", analyze_file),
    "8": ("Browser history analyzer (Chrome)", browser_history_analyzer),
}


def main():
    while True:
        print("\n" + "=" * 60)
        print("SECURITY TOOLKIT")
        print("=" * 60)
        for key, (label, _) in MENU.items():
            print(f"  {key}. {label}")
        print("  0. Exit")

        choice = ask("\nSelect an option: ")
        if choice == "0":
            print("Goodbye")
            break

        action = MENU.get(choice)
        if action is None:
            print("Invalid option")
            continue

        try:
            action[1]()
        except KeyboardInterrupt:
            print("\nCancelled")
        except Exception as e:
            print("Unexpected error:", e)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExiting")
