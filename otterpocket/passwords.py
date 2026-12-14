"""Password hashing with scrypt (from Python's standard library).

scrypt is deliberately slow and memory-hungry, which makes guessing
passwords from a stolen database expensive. Each password gets its own
random salt, so two users with the same password get different hashes.
"""

import base64
import hashlib
import hmac
import os

# Cost settings. N=2**15 uses about 32 MB of memory per hash.
N, R, P = 2**15, 8, 1
SALT_BYTES = 16
HASH_BYTES = 64
MAX_MEMORY = 64 * 1024 * 1024

MIN_LENGTH = 12
MAX_LENGTH = 256  # stops someone sending a 10 MB "password" to tie up the server

# A tiny sample of the most common passwords. A real deployment should
# check against a breached-password list (e.g. the Have I Been Pwned range API).
COMMON_PASSWORDS = {
    "password1234", "123456789012", "qwertyuiopas", "letmein12345",
    "passwordpassword", "welcome12345", "iloveyou1234", "administrator",
}


def hash_password(password):
    salt = os.urandom(SALT_BYTES)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P,
                            dklen=HASH_BYTES, maxmem=MAX_MEMORY)
    return "scrypt${}${}${}${}${}".format(
        N, R, P, base64.b64encode(salt).decode(), base64.b64encode(digest).decode()
    )


def verify_password(password, stored):
    """True if `password` matches the stored hash. Uses a constant-time
    comparison so response timing doesn't leak how close a guess was."""
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt" or len(password) > MAX_LENGTH:
            return False
        digest = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64),
                                n=int(n), r=int(r), p=int(p),
                                dklen=HASH_BYTES, maxmem=MAX_MEMORY)
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except (ValueError, TypeError):
        return False


# Used when a username doesn't exist, so a login for a missing user takes
# as long as one for a real user (otherwise timing reveals valid usernames).
DUMMY_HASH = hash_password("not-a-real-password-just-for-timing")


def password_problems(password):
    """Return a list of reasons the password is too weak (empty list = fine)."""
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"Use at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        problems.append(f"Use at most {MAX_LENGTH} characters.")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("That password is too common.")
    return problems
