---
source: CodeGuardian remediation patterns (before and after examples)
url: internal://remediation/python-v1
topic: remediation
language: python
---

# Remediation patterns — before and after

## Fix SQL injection with a parameterised query
<!-- cwe_id: CWE-89; owasp_id: A03:2021 -->
Before (vulnerable):
    query = "SELECT * FROM users WHERE name = '%s'" % name
    cursor.execute(query)
After (fixed):
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))   # sqlite3
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))  # psycopg / MySQL
For dynamic ORDER BY, map the user value through an allow-list:
    column = {"name": "name", "created": "created_at"}.get(order_by, "id")

## Fix command injection by removing the shell
<!-- cwe_id: CWE-78; owasp_id: A03:2021 -->
Before (vulnerable):
    os.system("ping -c 1 " + host)
    subprocess.run(f"tar -czf /tmp/logs.tar.gz {directory}", shell=True)
After (fixed):
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
        raise ValueError("invalid host")
    subprocess.run(["ping", "-c", "1", host], check=True, timeout=10)
    subprocess.run(["tar", "-czf", "/tmp/logs.tar.gz", "--", directory], check=True, timeout=60)

## Fix insecure deserialisation
<!-- cwe_id: CWE-502; owasp_id: A08:2021 -->
Before (vulnerable):
    session = pickle.loads(base64.b64decode(cookie_value))
    settings = yaml.load(text)
After (fixed):
    session = json.loads(base64.b64decode(cookie_value))   # or a signed session library
    settings = yaml.safe_load(text)

## Fix hard-coded credentials
<!-- cwe_id: CWE-798, CWE-259; owasp_id: A07:2021 -->
Before (vulnerable):
    GITHUB_TOKEN = "ghp_..."
    DB_PASSWORD = "..."
After (fixed):
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.secrets import SecretClient
    secrets = SecretClient(vault_url=os.environ["KEYVAULT_URL"], credential=DefaultAzureCredential())
    DB_PASSWORD = secrets.get_secret("db-password").value
Then rotate the leaked credential; it remains in git history.

## Fix weak password hashing
<!-- cwe_id: CWE-327, CWE-916; owasp_id: A02:2021 -->
Before (vulnerable):
    return hashlib.md5(password.encode()).hexdigest()
After (fixed):
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    # verify: bcrypt.checkpw(candidate.encode(), stored.encode())

## Fix predictable tokens
<!-- cwe_id: CWE-330, CWE-338; owasp_id: A02:2021 -->
Before (vulnerable):
    return str(random.randint(100000, 999999))
After (fixed):
    import secrets
    return f"{secrets.randbelow(10**6):06d}"     # numeric code
    return secrets.token_urlsafe(32)             # URL token

## Fix resource leaks with context managers
<!-- cwe_id: CWE-772, CWE-775 -->
Before (leaks on every call or on error):
    f = open(path)
    data = f.read()
    conn = sqlite3.connect(db); conn.execute(sql, params); conn.commit()
After (fixed):
    with open(path, encoding="utf-8") as f:
        data = f.read()
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(sql, params)

## Fix None dereference on lookups
<!-- cwe_id: CWE-476 -->
Before (crashes when the user does not exist):
    row = cursor.fetchone()
    return row[0].lower()
After (fixed):
    row = cursor.fetchone()
    if row is None:
        raise UserNotFound(user_id)
    return row[0].lower()

## Fix off-by-one in pagination
<!-- cwe_id: CWE-193 -->
Before (returns PAGE_SIZE + 1 rows):
    start = page * PAGE_SIZE
    end = start + PAGE_SIZE + 1
After (fixed, half-open range):
    start = page * PAGE_SIZE
    end = start + PAGE_SIZE
Better: push pagination into SQL with LIMIT and OFFSET parameters.

## Fix swallowed exceptions
<!-- cwe_id: CWE-396, CWE-390 -->
Before (hides every error):
    try:
        data = json.load(fh)
    except Exception:
        return {}
After (fixed):
    try:
        data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        logger.exception("could not load order file %s", path)
        raise

## Fix mutable default arguments
<!-- cwe_id: CWE-1188 -->
Before (list shared across calls):
    def add_item(order_id, item, items=[]):
After (fixed):
    def add_item(order_id, item, items=None):
        items = [] if items is None else items
