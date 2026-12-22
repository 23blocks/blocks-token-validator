import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from blocks_token_validator import Validator, ValidatorError, grant_hash

ISSUER = "https://auth.23blocks.com/acme"
RESOURCE = "https://api.23blocks.com/rag"


@pytest.fixture
def keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    return key, pem


def mint(key, claims):
    base = {"iss": ISSUER, "sub": "user-1",
            "aud": ["client_app", "api_service", "acme-key"],
            "exp": int(time.time()) + 3600, "iat": int(time.time()),
            "jti": "j-1", "user_unique_id": "user-1", "scopes": ["docs.read"]}
    return jwt.encode({**base, **claims}, key, algorithm="RS256")


def make(pem, strict=False):
    return Validator(issuer=ISSUER, resource=RESOURCE, api_access_key="acme-key",
                     rsa_public_key_pem=pem, legacy_agent_audience=not strict)


@pytest.mark.parametrize("claim", ["exp", "iat", "iss", "sub", "aud"])
def test_token_without_a_required_claim_is_refused(keys, claim):
    key, pem = keys
    claims = jwt.decode(mint(key, {}), options={"verify_signature": False})
    del claims[claim]
    with pytest.raises(ValidatorError) as e:
        make(pem).validate(jwt.encode(claims, key, algorithm="RS256"))
    assert e.value.code == "invalid_token"


@pytest.mark.parametrize("claims", [
    {"sub": ""}, {"sub": None}, {"sub": "  "}, {"user_unique_id": ""}, {"exp": [1]}, {"exp": True}])
def test_blank_identity_or_malformed_exp_is_refused(keys, claims):
    key, pem = keys
    try:
        token = mint(key, claims)
    except TypeError:
        pytest.skip("this PyJWT refuses to sign it")
    with pytest.raises(ValidatorError) as e:
        make(pem).validate(token)
    assert e.value.code in ("invalid_token", "expired_token")


def test_user_platform_token(keys):
    key, pem = keys
    p = make(pem).validate(mint(key, {}))
    assert p.user_unique_id == "user-1" and not p.agent


def test_agent_bound_to_block(keys):
    key, pem = keys
    p = make(pem, strict=True).validate(mint(key, {
        "token_type": "agent", "agent_id": "ag-1", "aud": [RESOURCE]}))
    assert p.agent and p.user_unique_id == "agent:ag-1"


def test_agent_for_another_block_fails(keys):
    key, pem = keys
    with pytest.raises(ValidatorError) as e:
        make(pem).validate(mint(key, {
            "token_type": "agent", "agent_id": "ag-1",
            "aud": ["https://api.23blocks.com/crm"]}))
    assert e.value.code == "invalid_audience"


def test_wrong_issuer_and_hs256(keys):
    key, pem = keys
    with pytest.raises(ValidatorError):
        make(pem).validate(mint(key, {"iss": "https://auth.23blocks.com/other"}))
    hs = jwt.encode({"iss": ISSUER, "exp": int(time.time()) + 60},
                    "shared-secret", algorithm="HS256")
    with pytest.raises(ValidatorError) as e:
        make(pem).validate(hs)
    assert e.value.code == "invalid_algorithm"


def test_scope_string_and_array(keys):
    key, pem = keys
    p = make(pem).validate(mint(key, {"scope": "tickets.write docs.read"}))
    assert p.scopes == ["docs.read", "tickets.write"]


def test_grant_hash():
    g = {"issuer": ISSUER, "agent_id": "ag-1", "sponsor": "ana@acme.example",
         "permissions": ["docs.read", "tickets.write"]}
    assert grant_hash(g) == grant_hash({**g, "permissions": ["tickets.write", "docs.read"]})
    assert grant_hash(g) != grant_hash({**g, "permissions": ["docs.read"]})
