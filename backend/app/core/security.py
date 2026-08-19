import uuid
import hashlib
import hmac
import json
import base64
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any
from app.core.config import settings

# Attempt importing passlib and PyJWT/jose; fallback to standard library hashlib+hmac+jwt if needed
try:
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    _HAS_PASSLIB = True
except ImportError:
    pwd_context = None
    _HAS_PASSLIB = False

try:
    import jwt
    _HAS_PYJWT = True
except ImportError:
    jwt = None
    _HAS_PYJWT = False


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    """Hash a plaintext password securely."""
    if _HAS_PASSLIB and pwd_context:
        return pwd_context.hash(password)
    # Standard library fallback (PBKDF2 HMAC SHA256)
    salt = settings.JWT_SECRET_KEY[:16].encode("utf-8")
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)
    return f"pbkdf2_sha256${base64.b64encode(pwd_hash).decode('utf-8')}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored password hash."""
    if not plain_password or not hashed_password:
        return False

    if _HAS_PASSLIB and pwd_context and not hashed_password.startswith("pbkdf2_sha256$"):
        try:
            return pwd_context.verify(plain_password, hashed_password)
        except Exception:
            return False

    # Standard library fallback check
    if hashed_password.startswith("pbkdf2_sha256$"):
        salt = settings.JWT_SECRET_KEY[:16].encode("utf-8")
        computed = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, 100000)
        expected = hashed_password.split("$", 1)[1]
        return hmac.compare_digest(base64.b64encode(computed).decode("utf-8"), expected)

    return False


def validate_password_policy(password: str) -> None:
    """Validate password against security policy requirements."""
    if not password or len(password.strip()) == 0:
        raise ValueError("Password cannot be empty.")
    if len(password) < settings.PASSWORD_MIN_LENGTH:
        raise ValueError(f"Password must be at least {settings.PASSWORD_MIN_LENGTH} characters long.")


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """Generate a signed JWT access token."""
    to_encode = data.copy()
    now = utc_now()

    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "jti": str(uuid.uuid4()),
    })

    if _HAS_PYJWT and jwt:
        return jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

    # Standard library fallback JWT encoder (HS256)
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode("utf-8")).rstrip(b"=").decode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(json.dumps(to_encode).encode("utf-8")).rstrip(b"=").decode("utf-8")

    signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
    signature = hmac.new(settings.JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
    signature_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("utf-8")

    return f"{header_b64}.{payload_b64}.{signature_b64}"


def decode_access_token(token: str) -> Dict[str, Any]:
    """Decode and validate a signed JWT access token."""
    if not token:
        raise ValueError("Token is missing.")

    if _HAS_PYJWT and jwt:
        try:
            return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        except jwt.ExpiredSignatureError:
            raise ValueError("Token has expired.")
        except jwt.PyJWTError as e:
            raise ValueError(f"Invalid token: {str(e)}")

    # Standard library fallback JWT decoder
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid token format.")

        header_b64, payload_b64, signature_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")

        expected_sig = hmac.new(settings.JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
        expected_sig_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b"=").decode("utf-8")

        if not hmac.compare_digest(signature_b64, expected_sig_b64):
            raise ValueError("Invalid token signature.")

        # Padding for base64 payload
        rem = len(payload_b64) % 4
        if rem > 0:
            payload_b64 += "=" * (4 - rem)

        payload_bytes = base64.urlsafe_b64decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))

        now_ts = int(utc_now().timestamp())
        if "exp" in payload and now_ts > payload["exp"]:
            raise ValueError("Token has expired.")

        return payload
    except Exception as err:
        raise ValueError(f"Invalid token: {str(err)}")
