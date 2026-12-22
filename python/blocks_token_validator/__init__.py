"""One token validator for every 23blocks block, Python edition.

Same contract as the Ruby gem: token in, Principal out, or one
coded refusal. RS256 only, exact issuer, resource audience binding
for agent tokens, legacy generic audience for user platform
tokens, scope string and scopes array merged, agent identity from
token claims, never from a header.
"""
import hashlib
import json
import time
from dataclasses import dataclass, field

import jwt
from jwt import PyJWKClient

VERSION = "0.2.0"
LEGACY_AUDIENCES = {"client_app", "api_service"}
MAX_CLOCK_SKEW_SEC = 30


class ValidatorError(Exception):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


@dataclass
class Principal:
    user_unique_id: str
    scopes: list = field(default_factory=list)
    user_role_id: str | None = None
    agent_id: str | None = None
    agent_address: str | None = None
    agent_name: str | None = None
    token_type: str = "user"
    issuer: str | None = None
    jti: str | None = None
    expires_at: int | None = None
    grant_hash: str | None = None

    @property
    def agent(self):
        return self.token_type == "agent" or self.agent_id is not None


def grant_hash(grant):
    if grant is None:
        return None
    canonical = {
        "address": (grant.get("address") or "").lower() or None,
        "agentId": grant.get("agent_id"),
        "expiresAt": grant.get("expires_at"),
        "issuer": grant.get("issuer"),
        "permissions": "*" if grant.get("permissions") == "*"
        else sorted(grant.get("permissions") or []),
        "sponsor": grant.get("sponsor"),
    }
    return hashlib.sha256(json.dumps(canonical, separators=(",", ":")).encode()).hexdigest()


def _blank(value):
    return not isinstance(value, str) or not value.strip()


class Validator:
    def __init__(self, *, issuer, resource, api_access_key=None,
                 rsa_public_key_pem=None, jwks_uri=None,
                 legacy_agent_audience=True):
        self.issuer = issuer
        self.resource = resource
        self.api_access_key = api_access_key
        self.rsa_pem = rsa_public_key_pem
        self.jwks_client = PyJWKClient(jwks_uri, cache_keys=True, lifespan=3600) if jwks_uri else None
        self.legacy_agent_audience = legacy_agent_audience

    def validate(self, token):
        if not token:
            raise ValidatorError("invalid_token", "token is blank")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise ValidatorError("invalid_token", str(e))
        if header.get("alg") != "RS256":
            raise ValidatorError("invalid_algorithm",
                                 f"algorithm {header.get('alg')!r} refused; RS256 only")
        key = self._signing_key(token)
        try:
            payload = jwt.decode(
                token, key, algorithms=["RS256"],
                options={"verify_aud": False, "verify_iss": False,
                         "require": ["exp", "iat", "iss", "sub", "aud"]},
                leeway=MAX_CLOCK_SKEW_SEC,
            )
        except jwt.ExpiredSignatureError:
            raise ValidatorError("expired_token", "token expired")
        except jwt.PyJWTError as e:
            raise ValidatorError("invalid_token", str(e))
        except TypeError:
            raise ValidatorError("invalid_token", "token carries a malformed claim")
        if _blank(payload.get("sub")):
            raise ValidatorError("invalid_token", "token carries no subject")
        if payload.get("user_unique_id") is not None and _blank(payload.get("user_unique_id")):
            raise ValidatorError("invalid_token", "token carries a blank subject")
        if self.issuer and payload.get("iss") != self.issuer:
            raise ValidatorError("invalid_issuer", "issuer does not match this tenant")
        self._check_audience(payload)
        return self._principal(payload)

    def _signing_key(self, token):
        if self.rsa_pem:
            return self.rsa_pem
        if self.jwks_client:
            try:
                return self.jwks_client.get_signing_key_from_jwt(token).key
            except Exception as e:
                raise ValidatorError("invalid_token", f"signing key not found: {e}")
        raise ValidatorError("not_configured", "no rsa_public_key_pem or jwks_uri configured")

    def _check_audience(self, payload):
        aud = payload.get("aud")
        audiences = [aud] if isinstance(aud, str) else list(aud or [])
        audiences = [a for a in audiences if isinstance(a, str)]
        agent = payload.get("token_type") == "agent" or payload.get("agent_id")
        if self.resource in audiences:
            return
        resource_auds = [a for a in audiences if a.startswith("https://api.23blocks.com/")]
        if agent and resource_auds:
            raise ValidatorError("invalid_audience", "agent token was minted for another block")
        legacy = LEGACY_AUDIENCES | ({self.api_access_key} if self.api_access_key else set())
        if legacy & set(audiences):
            if not agent or self.legacy_agent_audience:
                return
            raise ValidatorError("invalid_audience",
                                 "agent token carries no resource audience for this block")
        raise ValidatorError("invalid_audience", "audience does not name this block")

    def _principal(self, payload):
        agent = payload.get("token_type") == "agent" or payload.get("agent_id")
        if agent and not payload.get("agent_id"):
            raise ValidatorError("invalid_token", "agent token has no agent_id")
        scopes = sorted(set(payload.get("scopes") or []) | set((payload.get("scope") or "").split()))
        return Principal(
            user_unique_id=f"agent:{payload['agent_id']}" if agent
            else payload.get("user_unique_id") or payload.get("sub"),
            scopes=scopes,
            user_role_id=payload.get("user_role_id"),
            agent_id=payload.get("agent_id"),
            agent_address=payload.get("agent_address"),
            agent_name=payload.get("agent_name"),
            token_type=payload.get("token_type") or ("agent" if agent else "user"),
            issuer=payload.get("iss"),
            jti=payload.get("jti"),
            expires_at=payload.get("exp"),
            grant_hash=payload.get("grant_hash"),
        )
