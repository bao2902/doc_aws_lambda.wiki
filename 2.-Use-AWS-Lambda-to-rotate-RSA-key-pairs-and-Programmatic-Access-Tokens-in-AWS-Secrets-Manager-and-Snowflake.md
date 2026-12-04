
# Architecture

<img alt="image" src="https://github.com/user-attachments/assets/d0401f1b-5eb7-4bc4-83c0-cc6af1754636" />

# Concepts

## RSA key pair

RSA key pair is a pair of cryptographically linked numbers used in asymmetric cryptography (also known as public-key cryptography). The pair consists of a Public Key and a Private Key.
* Unlike symmetric key encryption—where the same secret key is used to both encrypt and decrypt data—RSA uses two distinct keys that perform complementary operations: mathematically, what one key encrypts, only the other key can decrypt.

## Programmatic Access Token

Programmatic Access Token (PAT) is a security credential used by automated scripts, applications, data pipelines, and third-party tools (such as PowerBI or Tableau) to authenticate to a system or API without using an interactive user password.
* In modern enterprise architectures (including cloud platforms like Snowflake, GitHub, and GitLab), PATs serve as safer, app-specific replacements for traditional passwords when establishing non-interactive connections.

## SQL Injection (SQLi)

**SQL Injection (SQLi)** is a cybersecurity vulnerability that occurs when untrusted user input is directly concatenated or combined into a database query string without proper sanitization or parameterization. This allows an attacker to manipulate the structure of the database query and execute arbitrary SQL commands.

---

### 1. How SQL Injection Works

When an application communicates with a database, it constructs SQL statements. If the application builds these statements by dynamically inserting user input (such as form inputs, URL parameters, or headers), an attacker can input database syntax (like single quotes `'`, comments `--`, or dynamic SQL keywords like `OR 1=1`) to break out of the intended query context.

**Example Scenario: Vulnerable Login Form**

Consider a backend query intended to authenticate users:

```sql
SELECT * FROM users WHERE username = 'USER_INPUT' AND password = 'USER_INPUT';

```

If a user enters standard input:

* **Username:** `admin`
* **Password:** `secret123`

The executed query becomes:

```sql
SELECT * FROM users WHERE username = 'admin' AND password = 'secret123';

```

**The Attack**

If an attacker enters the following payload into the username field:

* **Username:** `admin' --`
* **Password:** *(anything)*

The query expands to:

```sql
SELECT * FROM users WHERE username = 'admin' --' AND password = '...';

```

Because `--` denotes a comment in SQL, everything after `admin'` is ignored. The database executes only `SELECT * FROM users WHERE username = 'admin'`, logging the attacker in as the admin user without verifying the password.

# Use AWS Lambda to rotate RSA key pairs and Programmatic Access Tokens in AWS Secrets Manager and Snowflake

## Function Structure

```text
AWS Lambda Snowflake Rotation Handler
│
├── [Global Configuration & Initialization]
│   ├── logger setup (logging.INFO) — Configures Lambda execution logging level.
│   ├── secrets_client = boto3.client('secretsmanager') — Initializes AWS Secrets Manager client.
│   ├── _SAFE_UNQUOTED_ID_RE — Regex validating unquoted identifiers (PAT names) against SQL injection.
│   ├── _SAFE_QUOTED_ID_RE — Regex validating double-quoted identifiers (usernames) against SQL injection.
│   ├── _MAX_CONNECT_RETRIES = 3 — Max connection attempts to Snowflake.
│   └── _VALIDATION_MIN_REMAINING_MS = 60000 — Min execution time required to run post-rotation tests.
│
├── [Entry Point]
│   └── lambda_handler(event, context) — Lambda entry point; parses rotation step and routes execution.
│
├── [Rotation Step Handlers]
│   ├── create_secret(secret_arn, token) — Step 1: Validates that the secret exists in AWS.
│   ├── set_secret(secret_arn, token, context) — Step 2: Main logic; generates key pair, updates Snowflake & AWS, rotates PAT.
│   ├── test_secret(secret_arn, token) — Step 3: Verifies secret string can be read from Secrets Manager post-rotation.
│   └── finish_secret(secret_arn, token) — Step 4: Finalizes rotation lifecycle in AWS Secrets Manager.
│
├── [Snowflake Connection & Auth Infrastructure]
│   ├── _load_snowflake_config(existing_secret) — Extracts Snowflake connection settings from env vars.
│   └── _connect_snowflake(user_name, private_key_der, sf_cfg) — Establishes Snowflake connection with retries/exponential backoff.
│
├── [Cryptographic & Formatting Helpers]
│   ├── _extract_public_key_b64(private_key_rsa) — Extracts raw base64 string from an RSA public key (no headers).
│   ├── _pem_to_der(private_key_pem, field_name) — Converts a PEM private key string into DER byte format.
│   ├── looks_like_private_key(value) — Checks if a string contains RSA PEM markers.
│   └── normalize_private_key_pem(raw_key) — Fixes newline escaping (`\n`) and strips extra quotes from PEM keys.
│
├── [Secret Schema & Configuration Resolution]
│   ├── _load_field_config() — Reads target key name mappings from Lambda environment variables.
│   ├── _resolve_private_key_field(existing_secret, field_cfg) — Determines which secret field holds the RSA private key.
│   ├── _validate_private_key_pem(...) — Asserts private key presence and valid PEM format.
│   ├── resolve_required_secret_key(secret, configured_key, fallback_keys, label) — Resolves required payload key using fallbacks.
│   ├── resolve_optional_secret_key(secret, configured_key, fallback_keys) — Resolves optional payload key or returns None.
│   └── _parse_key_slot(value) — Parses active RSA slot index (1 or 2) to toggle dual-key rotation.
│
├── [SQL Injection & Identifier Security]
│   ├── _validate_identifier(value, label) — Validates strict unquoted identifier rules before DDL injection.
│   └── _validate_quoted_identifier(value, label) — Prevents double-quote escapes inside quoted DDL context.
│
├── [PAT (Programmatic Access Token) Helpers]
│   ├── _cleanup_stale_tokens(cur, user_name) — Removes expired or inactive PATs from the Snowflake user account.
│   ├── _add_or_rotate_pat(cur, user_name, pat_token_name, days_to_expiry) — Creates a new PAT or rotates existing token with a 4-hour grace period.
│   └── _is_stale(token_dict, snowflake_now) — Determines if a token is inactive or expired relative to Snowflake time.
│
└── [Post-Rotation Validation]
    ├── _validate_post_rotation(...) — Runs test suite attempting connections with old/new RSA and PAT credentials.
    └── _try_snowflake_connect(...) — Issues a test `SELECT 1` query to verify credentials non-blockingly.
```

## AWS Secrets Manager

AWS Secrets Manager > Secrets > /dev/product_1/sub_product_1/snowflake_secrets_shared > Rotation

Rotation configuration
* Rotation status: Enabled
* Rotation schedule: 45 days
* Last rotated date (UTC): Fri, October 9, 2026 at 01:12:59 UTC
* Next rotation date (UTC): Mon, November 23, 2026 at 02:59:59 UTC
* Lambda rotation function: snowflake-credentials-rotator-nonprod-lambda

## AWS Lambda function

Lambda > Event Functions > snowflake-credentials-rotator-nonprod-lambda > Code > lambda_function.py

```py
import json
import os
import logging
import re
import time
from datetime import datetime, timezone

import boto3
import snowflake.connector
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from snowflake.connector import ProgrammingError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Module-level client is safe: boto3 client construction makes no network calls.
# AWS_REGION is always set in the Lambda runtime environment.
secrets_client = boto3.client(
    'secretsmanager',
    region_name=os.environ.get('AWS_REGION', 'us-east-1'),
)

# Unquoted identifier regex — used for values injected directly into DDL without quotes
# (PAT token names). Snowflake rule: [A-Za-z_][A-Za-z0-9_$]* max 255 chars.
_SAFE_UNQUOTED_ID_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_$]{0,254}$')

# Quoted identifier pattern — used inside double-quoted DDL (usernames, warehouse names).
# The only injection vector is a closing double-quote; control characters are also rejected.
# Intentionally permissive to support SSO/email-format usernames (e.g. user@domain.com).
_SAFE_QUOTED_ID_RE = re.compile(r'^[^\x00-\x1f"]{1,255}$')

# Retry / timeout constants
_MAX_CONNECT_RETRIES = 3
_VALIDATION_MIN_REMAINING_MS = 60_000


def lambda_handler(event, context):
    for field in ('SecretId', 'Step', 'ClientRequestToken'):
        if field not in event:
            raise ValueError(f'Missing required field in rotation event: {field}')

    secret_arn = event['SecretId']
    step = event['Step']
    token = event['ClientRequestToken']

    logger.info('[START] Rotation triggered | Step: %s | ClientRequestToken: %s', step, token)

    if step == 'createSecret':
        create_secret(secret_arn, token)
    elif step == 'setSecret':
        set_secret(secret_arn, token, context)
    elif step == 'testSecret':
        test_secret(secret_arn, token)
    elif step == 'finishSecret':
        finish_secret(secret_arn, token)
    else:
        raise ValueError(f'Invalid rotation step: {step}')

    logger.info('[COMPLETE] Step completed | Step: %s', step)
    return {'statusCode': 200, 'body': f'Step {step} completed'}


# ── Rotation steps ────────────────────────────────────────────────────────────

def create_secret(secret_arn, token):
    logger.info('[CREATE_SECRET] Validating secret exists | Token: %s', token)
    try:
        metadata = secrets_client.describe_secret(SecretId=secret_arn)
        logger.info('[CREATE_SECRET] Secret found | Name: %s', metadata.get('Name', 'unknown'))
    except secrets_client.exceptions.ResourceNotFoundException:
        raise ValueError(f'Secret not found: {secret_arn}')


def set_secret(secret_arn, token, context):
    logger.info('[SET_SECRET] Starting credential rotation | Token: %s', token)

    # ── 1. Generate new RSA key pair (inside handler — never at module level) ──
    private_key_rsa = rsa.generate_private_key(
        public_exponent=65537, key_size=2048,
    )
    new_private_pem = private_key_rsa.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    new_private_der = private_key_rsa.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key_b64 = _extract_public_key_b64(private_key_rsa)
    logger.info('[KEY] New RSA key pair generated')

    # ── 2. Resolve configurable field names from environment ───────────────────
    field_cfg = _load_field_config()

    # ── 3. Load credentials from Secrets Manager ───────────────────────────────
    existing_secret = json.loads(
        secrets_client.get_secret_value(SecretId=secret_arn)['SecretString']
    )

    active_key_slot = _parse_key_slot(existing_secret.get('active_key_slot'))
    next_slot = 2 if active_key_slot == 1 else 1
    old_pat_value = existing_secret.get(field_cfg['pat_token_value']) or None
    logger.info('[KEY SLOT] active_key_slot: %d | next_slot: %d', active_key_slot, next_slot)

    # Resolve actual key names with fallback logic
    resolved_username_key = resolve_required_secret_key(
        existing_secret, field_cfg['username'],
        ['USER', 'username', 'snowflake_user', 'user_name', '.username', 'snowflake.username'],
        'username',
    )
    effective_private_key_key = _resolve_private_key_field(existing_secret, field_cfg)

    private_key_pem_raw = existing_secret.get(effective_private_key_key)
    # Detect how the key was stored: literal \n delimiters vs real newlines.
    # The new key will be written back in the same format so all consumers keep working.
    private_key_singleline = bool(private_key_pem_raw and '\\n' in private_key_pem_raw)
    private_key_pem = normalize_private_key_pem(private_key_pem_raw)
    _validate_private_key_pem(private_key_pem, field_cfg['private_key'], effective_private_key_key, existing_secret)

    user_name = existing_secret[resolved_username_key].upper()
    pat_token_name = existing_secret.get(field_cfg['pat_token_name']) or 'edps_rotation_pat'
    logger.info('[SECRET] Credentials loaded | user: [REDACTED] | pat_token_name: %s', pat_token_name)

    # ── 4. Validate identifiers before any DDL (SQL injection prevention) ──────
    # user_name and warehouse are double-quoted in DDL — hyphens allowed.
    # pat_token_name is unquoted in DDL — strict identifier rules apply.
    _validate_quoted_identifier(user_name, 'user_name')
    _validate_identifier(pat_token_name, 'pat_token_name')

    # ── 5. Derive PAT expiry from the secret's rotation schedule ───────────────
    secret_metadata = secrets_client.describe_secret(SecretId=secret_arn)
    rotation_rules = secret_metadata.get('RotationRules', {})
    rotation_days = int(rotation_rules.get('AutomaticallyAfterDays', 90))
    days_to_expiry = min(rotation_days + 3, 93)
    logger.info('[CONFIG] rotation_days: %d | PAT days_to_expiry: %d', rotation_days, days_to_expiry)

    # Parse existing private key for Snowflake connection
    existing_der = _pem_to_der(private_key_pem, effective_private_key_key)

    # ── 6. Connect to Snowflake (3 retries, exponential backoff) ───────────────
    sf_cfg = _load_snowflake_config(existing_secret)
    sfconn = _connect_snowflake(user_name, existing_der, sf_cfg)

    cur = sfconn.cursor()
    try:
        # ── 7. Write new public key to the NEXT RSA slot ─────────────────────────
        slot_attr = 'RSA_PUBLIC_KEY_2' if next_slot == 2 else 'RSA_PUBLIC_KEY'
        cur.execute(f'ALTER USER "{user_name}" SET {slot_attr} = \'{public_key_b64}\'')
        logger.info('[KEY ROTATION] Set %s | next_slot: %d', slot_attr, next_slot)

        # ── 8. Persist new private key immediately (before PAT rotation) ─────────
        # Written as soon as Snowflake accepts the new public key so the secret
        # stays consistent even if PAT rotation below fails.
        updated = json.loads(secrets_client.get_secret_value(SecretId=secret_arn)['SecretString'])
        secrets_client.update_secret(
            SecretId=secret_arn,
            SecretString=json.dumps({
                **updated,
                effective_private_key_key: new_private_pem.decode().replace('\n', '\\n') if private_key_singleline else new_private_pem.decode(),
                'active_key_slot': next_slot,
            }),
        )
        logger.info('[SECRET] New private key persisted | field: %s | active_key_slot: %d',
                    effective_private_key_key, next_slot)

        # ── 9. Clean up expired / inactive PAT tokens ────────────────────────────
        _cleanup_stale_tokens(cur, user_name)

        # ── 10. ADD or ROTATE PAT token ──────────────────────────────────────────
        new_pat_name, new_pat_value, rotated_name = _add_or_rotate_pat(
            cur, user_name, pat_token_name, days_to_expiry,
        )

    except ProgrammingError as e:
        logger.error('[ERROR] Snowflake ProgrammingError: %s', e)
        raise RuntimeError(f'Snowflake ProgrammingError: {e}') from e
    finally:
        cur.close()
        sfconn.close()
        logger.info('[SNOWFLAKE] Connection closed')

    # ── 11. Persist PAT token value to Secrets Manager ─────────────────────────
    updated = json.loads(secrets_client.get_secret_value(SecretId=secret_arn)['SecretString'])
    pat_update = {
        field_cfg['pat_token_name']: new_pat_name,
        field_cfg['pat_token_value']: new_pat_value,
        'rotation_date': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    }
    if rotated_name:
        pat_update[field_cfg['pat_rotated_token_name']] = rotated_name

    secrets_client.update_secret(
        SecretId=secret_arn,
        SecretString=json.dumps({**updated, **pat_update}),
    )
    logger.info('[SECRET] PAT persisted | token_name: %s | rotated_token_name: %s',
                new_pat_name, rotated_name)
    logger.info('[COMPLETE] Rotation finished | time: %s',
                datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))

    # ── 12. Post-rotation validation (non-blocking, timeout-aware) ─────────────
    remaining_ms = context.get_remaining_time_in_millis() if context else _VALIDATION_MIN_REMAINING_MS + 1
    if remaining_ms < _VALIDATION_MIN_REMAINING_MS:
        logger.warning('[VALIDATION] Skipped — only %d ms remaining (need %d ms)',
                       remaining_ms, _VALIDATION_MIN_REMAINING_MS)
    else:
        try:
            _validate_post_rotation(
                user_name=user_name,
                snowflake_account=sf_cfg['account'],
                snowflake_role=sf_cfg['role'],
                snowflake_database=sf_cfg['database'],
                snowflake_schema=sf_cfg['schema'],
                old_private_key_der=existing_der,
                new_private_key_der=new_private_der,
                old_pat_value=old_pat_value,
                new_pat_value=new_pat_value,
                old_slot=active_key_slot,
                new_slot=next_slot,
            )
        except Exception as e:
            # Validation must never fail the rotation — rotation already succeeded.
            logger.warning('[VALIDATION] Non-blocking error: %s', e)


def test_secret(secret_arn, token):
    logger.info('[TEST_SECRET] Verifying secret is accessible | Token: %s', token)
    try:
        secrets_client.get_secret_value(SecretId=secret_arn)
        logger.info('[TEST_SECRET] Secret is accessible')
    except Exception as e:
        raise RuntimeError(f'Failed to read secret after rotation: {e}') from e


def finish_secret(secret_arn, token):
    logger.info('[FINISH_SECRET] Rotation complete | Token: %s', token)
    try:
        metadata = secrets_client.describe_secret(SecretId=secret_arn)
        logger.info('[FINISH_SECRET] Finalized | Name: %s', metadata.get('Name', 'unknown'))
    except Exception as e:
        logger.warning('[FINISH_SECRET] Non-critical verify error: %s', e)


# ── Snowflake connection ─────────────────────────────────────────────────────

def _load_snowflake_config(existing_secret):
    account = os.environ.get('SNOWFLAKE_ACCOUNT')
    if not account:
        raise ValueError(
            'SNOWFLAKE_ACCOUNT environment variable is required but not set. '
            'Configure it in the Lambda function environment.'
        )
    return {
        'account': account,
        'role': os.environ.get('SNOWFLAKE_ROLE', 'SELF_ADMINISTRATION'),
        'database': os.environ.get('SNOWFLAKE_DATABASE', 'DATASET_ONBOARDING_DB'),
        'schema': os.environ.get('SNOWFLAKE_SCHEMA', 'USER_ADMIN'),
    }


def _connect_snowflake(user_name, private_key_der, sf_cfg):
    """Connect with retries. Catches the Snowflake base Error class so that
    DatabaseError / InterfaceError / etc. don't leave sfconn as None."""
    conn_kwargs = {
        'user': user_name,
        'account': sf_cfg['account'],
        'role': sf_cfg['role'],
        'private_key': private_key_der,
    }
    logger.info('[CONFIG] Snowflake | account: %s | role: %s', sf_cfg['account'], sf_cfg['role'])

    last_error = None
    for attempt in range(1, _MAX_CONNECT_RETRIES + 1):
        try:
            logger.info('[SNOWFLAKE] Connection attempt %d/%d', attempt, _MAX_CONNECT_RETRIES)
            conn = snowflake.connector.connect(**conn_kwargs)
            logger.info('[SNOWFLAKE] Connected | attempt: %d', attempt)
            return conn
        except snowflake.connector.errors.Error as e:
            last_error = e
            logger.warning('[SNOWFLAKE] Attempt %d failed | error: %s', attempt, e)
            if attempt < _MAX_CONNECT_RETRIES:
                wait = 2 ** attempt  # 2s, 4s, 8s
                logger.info('[SNOWFLAKE] Retrying in %ds', wait)
                time.sleep(wait)

    raise RuntimeError(
        f'Failed to connect to Snowflake after {_MAX_CONNECT_RETRIES} attempts: {last_error}'
    )


# ── Key helpers ──────────────────────────────────────────────────────────────

def _extract_public_key_b64(private_key_rsa):
    """Return the bare base-64 public key (no PEM headers/footers)."""
    pem_pub = private_key_rsa.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return re.sub(
        r'-*(BEGIN|END) PUBLIC KEY-*\n', '', pem_pub.decode('UTF-8'),
    ).replace('\n', '')


def _pem_to_der(private_key_pem, field_name):
    """Parse a PEM private key string into DER bytes."""
    try:
        key_obj = serialization.load_pem_private_key(
            private_key_pem.encode(), password=None,
        )
    except ValueError as e:
        raise ValueError(
            f"Cannot parse private key from field '{field_name}'. "
            'Verify it is a valid unencrypted PEM private key.'
        ) from e
    return key_obj.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


# ── Field resolution helpers ─────────────────────────────────────────────────

def _load_field_config():
    return {
        'username': os.environ.get('SECRET_USERNAME_KEY', 'USER'),
        'private_key': os.environ.get('SECRET_PRIVATE_KEY_KEY', 'PRIVATE_KEY'),
        'pat_token_name': os.environ.get('SECRET_PAT_TOKEN_NAME_KEY', 'PAT_TOKEN_NAME'),
        'pat_token_value': os.environ.get('SECRET_PAT_TOKEN_VALUE_KEY', 'PAT_TOKEN_VALUE'),
        'pat_rotated_token_name': os.environ.get('SECRET_PAT_ROTATED_TOKEN_NAME_KEY', 'pat_rotated_token_name'),
        'password_field': os.environ.get('SNOWFLAKE_PASSWORD_KEY', 'snowflake.password'),
    }


def _resolve_private_key_field(existing_secret, field_cfg):
    """Resolve the actual secret key that holds the PEM private key."""
    resolved = resolve_optional_secret_key(
        existing_secret, field_cfg['private_key'],
        ['PRIVATE_KEY', 'private_key', 'rsa_private_key', 'snowflake.private_key',
         'snowflake.password', 'password', 'snowflake_password'],
    )

    resolved_password_key = resolve_optional_secret_key(
        existing_secret, field_cfg['password_field'],
        ['snowflake.password', 'password', 'snowflake_password'],
    )

    # If SNOWFLAKE_PASSWORD_KEY was explicitly set and points to a PEM key, use it.
    password_key_explicitly_configured = os.environ.get('SNOWFLAKE_PASSWORD_KEY') is not None
    if (
        password_key_explicitly_configured
        and resolved_password_key
        and looks_like_private_key(existing_secret.get(resolved_password_key))
    ):
        if resolved != resolved_password_key:
            logger.warning('[SECRET] Using SNOWFLAKE_PASSWORD_KEY field as private key source/target')
        return resolved_password_key

    return resolved


def _validate_private_key_pem(private_key_pem, configured_field, resolved_field, secret):
    if not private_key_pem:
        available = ', '.join(sorted(secret.keys()))
        raise KeyError(
            f'No usable Snowflake private key found. configured={configured_field}, '
            f'resolved={resolved_field}, available=[{available}]'
        )
    if 'BEGIN PRIVATE KEY' not in private_key_pem or 'END PRIVATE KEY' not in private_key_pem:
        raise ValueError(
            f"Invalid private key format in field '{resolved_field}'. "
            'Expected PEM with BEGIN/END PRIVATE KEY markers.'
        )


def resolve_required_secret_key(secret, configured_key, fallback_keys, label):
    if configured_key in secret:
        return configured_key
    for key in fallback_keys:
        if key in secret:
            logger.warning('[SECRET] Key %s not found, falling back to: %s', configured_key, key)
            return key
    available = ', '.join(sorted(secret.keys()))
    raise KeyError(
        f'Required {label} key not found. configured={configured_key}, '
        f'fallbacks={fallback_keys}, available=[{available}]'
    )


def _parse_key_slot(value):
    """Parse active_key_slot from a secret field.

    Fresh secrets have the field absent, empty string, or null — all treated as
    slot 1 (first rotation). Accepts int or numeric string for subsequent runs.
    """
    try:
        slot = int(value)
        if slot in (1, 2):
            return slot
        logger.warning('[KEY SLOT] Unexpected active_key_slot value %r, defaulting to 1', value)
        return 1
    except (ValueError, TypeError):
        if value not in (None, '', 'null'):
            logger.warning('[KEY SLOT] Unparseable active_key_slot %r, defaulting to 1', value)
        return 1


def resolve_optional_secret_key(secret, configured_key, fallback_keys):
    if configured_key in secret:
        return configured_key
    for key in fallback_keys:
        if key in secret:
            return key
    return None


def looks_like_private_key(value):
    if not isinstance(value, str):
        return False
    return 'BEGIN PRIVATE KEY' in value and 'END PRIVATE KEY' in value


def normalize_private_key_pem(raw_key):
    if raw_key is None:
        return None
    key = raw_key.strip()
    if '\\n' in key:
        key = key.replace('\\n', '\n')
    if len(key) >= 2 and key[0] in ('"', "'") and key[-1] == key[0]:
        key = key[1:-1]
    return key


# ── SQL injection prevention ─────────────────────────────────────────────────

def _validate_identifier(value, label):
    """Validate a Snowflake unquoted identifier (used directly in DDL without quotes).
    Allows [A-Za-z_][A-Za-z0-9_$] only — no hyphens, spaces, or special chars."""
    if not value or not _SAFE_UNQUOTED_ID_RE.match(value):
        raise ValueError(
            f"Invalid Snowflake unquoted identifier for '{label}': '{value}'. "
            'Must match [A-Za-z_][A-Za-z0-9_$]{0,254}.'
        )


def _validate_quoted_identifier(value, label):
    """Validate a Snowflake identifier used inside double-quoted DDL context.
    Rejects double-quotes (the only injection vector) and control characters.
    Allows @, ., -, + and other characters present in SSO/email-format usernames."""
    if not value or not _SAFE_QUOTED_ID_RE.match(value):
        raise ValueError(
            f"Invalid Snowflake quoted identifier for '{label}': '{value}'. "
            'Must not contain double-quotes or control characters.'
        )


# ── PAT token helpers ────────────────────────────────────────────────────────

def _cleanup_stale_tokens(cur, user_name):
    cur.execute('SELECT CURRENT_TIMESTAMP()')
    snowflake_now = cur.fetchone()[0]

    cur.execute(f'SHOW USER PROGRAMMATIC ACCESS TOKENS FOR USER "{user_name}"')
    all_pat_rows = cur.fetchall()
    all_pat_cols = [col[0].lower() for col in cur.description]

    all_tokens = [dict(zip(all_pat_cols, row)) for row in all_pat_rows]
    stale_tokens = [t for t in all_tokens if _is_stale(t, snowflake_now)]
    logger.info('[PAT CLEANUP] Found %d stale token(s) to remove', len(stale_tokens))

    for token_info in stale_tokens:
        token_name = token_info['name']
        _validate_identifier(token_name, 'stale_token_name')
        try:
            cur.execute(
                f'ALTER USER "{user_name}" REMOVE PROGRAMMATIC ACCESS TOKEN {token_name}'
            )
            logger.info(
                '[PAT CLEANUP] Removed | name: %s | status: %s | expires_at: %s',
                token_name, token_info.get('status'), token_info.get('expires_at'),
            )
        except ProgrammingError as e:
            logger.warning('[PAT CLEANUP] Failed to remove %s | detail: %s', token_name, e)


def _add_or_rotate_pat(cur, user_name, pat_token_name, days_to_expiry):
    try:
        cur.execute(
            f'ALTER USER "{user_name}" ADD PROGRAMMATIC ACCESS TOKEN {pat_token_name}'
            f' DAYS_TO_EXPIRY = {int(days_to_expiry)}'
        )
        logger.info('[PAT] Token created | name: %s | days_to_expiry: %d', pat_token_name, days_to_expiry)
    except ProgrammingError as e:
        logger.warning('[PAT] Token exists, rotating | name: %s | detail: %s', pat_token_name, e)
        cur.execute(
            f'ALTER USER "{user_name}" ROTATE PROGRAMMATIC ACCESS TOKEN {pat_token_name}'
            f' EXPIRE_ROTATED_TOKEN_AFTER_HOURS = 4'
        )
        logger.info('[PAT] Token rotated | name: %s', pat_token_name)

    pat_row = cur.fetchone()
    col_names = [col[0].lower() for col in cur.description]
    pat_result = dict(zip(col_names, pat_row))

    new_pat_name = pat_result['token_name']
    new_pat_value = pat_result['token_secret']
    rotated_name = pat_result.get('rotated_token_name')
    logger.info('[PAT] Token retrieved | name: %s | rotated_token_name: %s', new_pat_name, rotated_name)

    return new_pat_name, new_pat_value, rotated_name


def _is_stale(token_dict, snowflake_now):
    if token_dict.get('status', 'ACTIVE') != 'ACTIVE':
        return True
    expires_at = token_dict.get('expires_at')
    return expires_at is not None and expires_at < snowflake_now


# ── Post-rotation validation (non-blocking) ──────────────────────────────────

def _try_snowflake_connect(user_name, account, role, label, *,
                           private_key_der=None, pat_value=None,
                           database=None, schema=None):
    try:
        # warehouse=None causes the connector to subscript a None response internally;
        # only pass it when a value is actually configured.
        base_kwargs = {'user': user_name, 'account': account, 'role': role}

        if private_key_der is not None:
            conn = snowflake.connector.connect(**base_kwargs, private_key=private_key_der)
        else:
            # PAT auth: standard password= field, no special authenticator.
            # database and schema are required by the connector for PAT connections.
            if database:
                base_kwargs['database'] = database
            if schema:
                base_kwargs['schema'] = schema
            conn = snowflake.connector.connect(**base_kwargs, password=pat_value)
        cur = conn.cursor()
        cur.execute('SELECT 1')
        cur.close()
        conn.close()
        logger.info('[VALIDATION] %s: PASS', label)
        return True
    except Exception as e:
        if 'no active warehouse' in str(e).lower() or '090106' in str(e):
            logger.warning(
                '[VALIDATION] %s: SKIPPED — no default warehouse assigned to role %s. '
                'Assign a default warehouse to the Snowflake role to enable validation.',
                label, role,
            )
        else:
            logger.warning('[VALIDATION] %s: FAIL | %s', label, e)
        return False


def _validate_post_rotation(
    user_name, snowflake_account, snowflake_role,
    snowflake_database, snowflake_schema,
    old_private_key_der, new_private_key_der, old_pat_value, new_pat_value,
    old_slot, new_slot,
):
    logger.info('[VALIDATION] Starting post-rotation credential validation')
    results = {}

    results['old_rsa'] = _try_snowflake_connect(
        user_name, snowflake_account, snowflake_role,
        label=f'OLD RSA (slot {old_slot})',
        private_key_der=old_private_key_der,
    )
    results['new_rsa'] = _try_snowflake_connect(
        user_name, snowflake_account, snowflake_role,
        label=f'NEW RSA (slot {new_slot})',
        private_key_der=new_private_key_der,
    )
    if old_pat_value:
        results['old_pat'] = _try_snowflake_connect(
            user_name, snowflake_account, snowflake_role,
            label='OLD PAT (4h grace period)',
            pat_value=old_pat_value,
            database=snowflake_database,
            schema=snowflake_schema,
        )
    else:
        logger.info('[VALIDATION] OLD PAT: SKIPPED (no PAT value in secret prior to this rotation)')
    results['new_pat'] = _try_snowflake_connect(
        user_name, snowflake_account, snowflake_role,
        label='NEW PAT',
        pat_value=new_pat_value,
        database=snowflake_database,
        schema=snowflake_schema,
    )

    passed = sum(1 for v in results.values() if v)
    total = len(results)
    status = 'ALL PASSED' if passed == total else f'{passed}/{total} PASSED'
    logger.info(
        '[VALIDATION] Summary: %s | %s',
        status, {k: 'PASS' if v else 'FAIL' for k, v in results.items()},
    )
```

This Python code is an AWS Lambda function designed to automatically rotate Snowflake credentials stored in AWS Secrets Manager. It handles zero-downtime rotation for two authentication methods simultaneously: RSA key pairs and Programmatic Access Tokens (PATs).

### High-Level Architecture & Lifecycle

AWS Secrets Manager uses a standard 4-step rotation process. The entry point lambda_handler routes execution based on the Step field in the AWS event:
* createSecret: Verifies that the secret exists in AWS Secrets Manager.
* setSecret: The core logic—generates new credentials, updates Snowflake via DDL, updates AWS Secrets Manager, cleans up old tokens, and runs validation tests.
* testSecret: Verifies that AWS Secrets Manager can retrieve the secret post-rotation.
* finishSecret: Marks the rotation lifecycle as complete in AWS.

### Key Technical Components

**1. Dual RSA Slot Rotation (Zero Downtime)**
* Snowflake supports two public key slots on user accounts: RSA_PUBLIC_KEY and RSA_PUBLIC_KEY_2.
* The code tracks the currently active slot (active_key_slot, 1 or 2).
* When rotating, it targets the other slot (next_slot), issues an ALTER USER ... SET RSA_PUBLIC_KEY_2 = '...' statement, and updates Secrets Manager with the new private key.
* Why this matters: Both old and new RSA keys briefly remain valid, preventing breaking client connections while applications transition to the new key.

**2. Programmatic Access Token (PAT) Management**
The handler also provisions and manages Snowflake PATs:
* Creation vs. Rotation: If pat_token_name doesn't exist on the Snowflake user, it executes ADD PROGRAMMATIC ACCESS TOKEN. If it already exists, it executes ROTATE PROGRAMMATIC ACCESS TOKEN EXPIRE_ROTATED_TOKEN_AFTER_HOURS = 4 (granting a 4-hour grace period for active applications).
* Cleanup (_cleanup_stale_tokens): Queries Snowflake for expired or inactive tokens for the user and revokes them to prevent reaching Snowflake's maximum token limit per user.

**3. Dynamic Field Resolution & Formatting Integrity**
* Secrets Manager payloads across different teams often use varied key naming conventions (e.g., USER vs. username, PRIVATE_KEY vs. snowflake.password).
* _resolve_private_key_field and resolve_required_secret_key inspect the existing secret structure and match keys using configured environment variables or smart fallbacks.
* normalize_private_key_pem detects whether the existing key was stored using multiline strings or escaped single-line strings (\n), ensuring the new key is formatted identical to the original so downstream consuming services do not break.

**4. Security & SQL Injection Prevention**
Because string interpolation is required for DDL statements (like ALTER USER), the script strictly validates raw input strings before issuing queries:
* _validate_identifier: Uses regex ^[A-Za-z_][A-Za-z0-9_$]{0,254}$ for unquoted identifiers (e.g., PAT names).
* _validate_quoted_identifier: Rejects control characters and double-quotes to secure inputs enclosed in "" (e.g., email-style usernames).

**5. Non-Blocking Post-Rotation Validation**
After updating credentials, _validate_post_rotation runs SELECT 1 queries against Snowflake using:
* Old RSA key
* New RSA key
* Old PAT token (testing the 4-hour grace period)
* New PAT token
If Lambda execution time is low (< 60,000ms remaining), it skips validation. If a validation attempt fails, it logs a warning without throwing an unhandled exception—ensuring completed rotation transactions are not mistakenly reverted.

### Summary of Environment Variables Used

| Environment Variable | Default Value | Description |
| :--- | :--- | :--- |
| `SNOWFLAKE_ACCOUNT` | *Required* | Snowflake account identifier |
| `SNOWFLAKE_ROLE` | `SELF_ADMINISTRATION` | Snowflake execution role |
| `SNOWFLAKE_DATABASE` | `DATASET_ONBOARDING_DB` | Database context for connection validation |
| `SNOWFLAKE_SCHEMA` | `USER_ADMIN` | Schema context for connection validation |
| `SECRET_USERNAME_KEY` | `USER` | Key name inside secret payload holding the username |
| `SECRET_PRIVATE_KEY_KEY` | `PRIVATE_KEY` | Key name inside secret payload holding the PEM private key |
| `SECRET_PAT_TOKEN_NAME_KEY` | `PAT_TOKEN_NAME` | Key name inside secret payload holding the PAT token name |
| `SECRET_PAT_TOKEN_VALUE_KEY` | `PAT_TOKEN_VALUE` | Key name inside secret payload holding the PAT token secret value |
| `SECRET_PAT_ROTATED_TOKEN_NAME_KEY` | `pat_rotated_token_name` | Key name inside secret payload holding the rotated PAT name |
| `SNOWFLAKE_PASSWORD_KEY` | `snowflake.password` | Key name inside secret payload pointing to password or private key fallback |












