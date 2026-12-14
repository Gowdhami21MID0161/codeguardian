---
source: CodeGuardian sample organisation coding standard v1.0
url: internal://standards/python-v1
topic: org-standard
language: python
---

# Organisation coding standards (sample — replace with the trainer's version)

Rules marked mandatory are enforced by the PR gate; recommended rules are reported as code smells.

## CG-STD-001 Parameterised database access
<!-- rule_id: CG-STD-001; mandatory: true; cwe_id: CWE-89 -->
All database access must use parameterised queries or the ORM query API. Building SQL with string
formatting, concatenation or f-strings is forbidden, including for "internal" values. Dynamic identifiers
must come from an allow-list defined in code.

## CG-STD-002 No secrets in source
<!-- rule_id: CG-STD-002; mandatory: true; cwe_id: CWE-798, CWE-259 -->
Credentials, tokens, keys and connection strings must never appear in source code, configuration files,
tests or container images. Services authenticate to Azure with managed identity; other secrets are read
from Azure Key Vault. A leaked secret must be rotated within 24 hours.

## CG-STD-003 No shell execution with external input
<!-- rule_id: CG-STD-003; mandatory: true; cwe_id: CWE-78 -->
`os.system`, `os.popen` and `subprocess` with `shell=True` are forbidden. Use `subprocess.run` with an
argument list, `check=True` and a timeout.

## CG-STD-004 Safe deserialisation
<!-- rule_id: CG-STD-004; mandatory: true; cwe_id: CWE-502 -->
`pickle`, `marshal`, `shelve` and unsafe YAML loading must not be used on data that crosses a trust
boundary. Use JSON or `yaml.safe_load`.

## CG-STD-005 Approved cryptography
<!-- rule_id: CG-STD-005; mandatory: true; cwe_id: CWE-327, CWE-916, CWE-330 -->
Passwords are hashed with Argon2id or bcrypt. MD5 and SHA-1 are allowed only for non-security checksums
with `usedforsecurity=False`. Security tokens are generated with the `secrets` module.

## CG-STD-006 Exception handling
<!-- rule_id: CG-STD-006; mandatory: true; cwe_id: CWE-396, CWE-390 -->
Bare `except:` is forbidden. `except Exception` is allowed only at service boundaries where the error is
logged with `logger.exception` and converted to an error response. Exceptions must never be silently ignored.

## CG-STD-007 Resource management
<!-- rule_id: CG-STD-007; mandatory: true; cwe_id: CWE-772, CWE-775 -->
Files, network connections, database connections and locks must be managed with `with` statements or
`try/finally` so they are released on every path.

## CG-STD-008 Logging
<!-- rule_id: CG-STD-008; mandatory: true; cwe_id: CWE-532 -->
Use the standard `logging` module with structured fields, never `print` in services. Passwords, tokens,
keys and personal data must not be logged; mask them first. Every request log carries a correlation id.

## CG-STD-009 Dependency policy
<!-- rule_id: CG-STD-009; mandatory: true; cwe_id: CWE-1395, CWE-1104 -->
Dependencies are pinned to exact versions in `requirements.txt` and audited with pip-audit in CI. A
dependency with a known vulnerability and an available fix blocks the merge until upgraded.

## CG-STD-010 Function size and complexity
<!-- rule_id: CG-STD-010; mandatory: false -->
Functions should be under 50 lines with cyclomatic complexity of 10 or less and at most 5 parameters.
Nesting deeper than 3 levels should be refactored with early returns or helper functions.

## CG-STD-011 Naming
<!-- rule_id: CG-STD-011; mandatory: false -->
Use descriptive `snake_case` names for functions and variables and `PascalCase` for classes. Single-letter
names are allowed only for loop indices and short lambdas. Numeric constants with business meaning (tax
rates, limits, prices) must be named constants, not magic numbers.

## CG-STD-012 Dead and duplicated code
<!-- rule_id: CG-STD-012; mandatory: false -->
Remove commented-out code, unreachable statements and unused imports or variables; version control keeps
history. Logic duplicated in more than one place should be extracted into a shared function.

## CG-STD-013 Mutable defaults and global state
<!-- rule_id: CG-STD-013; mandatory: false; cwe_id: CWE-1188 -->
Never use mutable default arguments (`def f(items=[])`); use `None` and create the object inside the
function. Avoid module-level mutable state such as caches shared between requests; inject dependencies instead.
