# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/blocks_token_validator'

class ValidatorTest < Minitest::Test
  ISSUER = 'https://auth.23blocks.com/acme'
  RESOURCE = 'https://api.23blocks.com/jarvis'

  def setup
    @key = OpenSSL::PKey::RSA.generate(2048)
    @validator = BlocksTokenValidator::Validator.new(
      issuer: ISSUER,
      resource: RESOURCE,
      api_access_key: 'acme-key',
      rsa_public_key_pem: @key.public_key.to_pem
    )
    @strict = BlocksTokenValidator::Validator.new(
      issuer: ISSUER,
      resource: RESOURCE,
      api_access_key: 'acme-key',
      rsa_public_key_pem: @key.public_key.to_pem,
      legacy_agent_audience: false
    )
  end

  def mint(claims = {}, key: @key, alg: 'RS256', **kwargs)
    JWT.encode({
      iss: ISSUER, sub: 'user-1', aud: %w[client_app api_service acme-key],
      exp: Time.now.to_i + 3600, iat: Time.now.to_i, jti: 'j-1',
      user_unique_id: 'user-1', user_role_id: 'admin', scopes: ['docs.read']
    }.merge(claims).merge(kwargs), key, alg)
  end

  def agent_claims(extra = {})
    { token_type: 'agent', agent_id: 'ag-1', agent_address: 'helper@acme.23blocks',
      agent_name: 'Helper', user_unique_id: nil }.merge(extra)
  end

  def test_user_platform_token_passes
    p = @validator.validate(mint({}))
    assert_equal 'user-1', p.user_unique_id
    refute p.agent?
  end

  def test_agent_token_bound_to_this_block_passes
    p = @strict.validate(mint(agent_claims(aud: [RESOURCE])))
    assert p.agent?
    assert_equal 'agent:ag-1', p.user_unique_id
    assert_equal 'helper@acme.23blocks', p.agent_address
  end

  def test_agent_token_for_another_block_fails
    token = mint(agent_claims(aud: ['https://api.23blocks.com/crm']))
    err = assert_raises(BlocksTokenValidator::Error) { @validator.validate(token) }
    assert_equal 'invalid_audience', err.code
  end

  def test_legacy_agent_token_passes_in_transition_fails_when_strict
    token = mint(agent_claims)
    assert @validator.validate(token).agent?
    err = assert_raises(BlocksTokenValidator::Error) { @strict.validate(token) }
    assert_equal 'invalid_audience', err.code
  end

  def test_wrong_issuer_fails
    err = assert_raises(BlocksTokenValidator::Error) do
      @validator.validate(mint(iss: 'https://auth.23blocks.com/other'))
    end
    assert_equal 'invalid_issuer', err.code
  end

  def test_expired_fails
    err = assert_raises(BlocksTokenValidator::Error) do
      @validator.validate(mint(exp: Time.now.to_i - 3600))
    end
    assert_equal 'expired_token', err.code
  end

  def test_hs256_refused
    token = JWT.encode({ iss: ISSUER, exp: Time.now.to_i + 60 }, 'shared-secret', 'HS256')
    err = assert_raises(BlocksTokenValidator::Error) { @validator.validate(token) }
    assert_equal 'invalid_algorithm', err.code
  end

  def test_scope_string_and_array_both_read
    p = @validator.validate(mint(scopes: ['docs.read'], scope: 'tickets.write docs.read'))
    assert_equal %w[docs.read tickets.write], p.scopes.sort
  end

  def test_wrong_key_fails
    other = OpenSSL::PKey::RSA.generate(2048)
    assert_raises(BlocksTokenValidator::Error) { @validator.validate(mint({}, key: other)) }
  end

  def test_malformed_audience_is_coded_refusal_not_crash
    err = assert_raises(BlocksTokenValidator::Error) do
      @validator.validate(mint(aud: [123, nil]))
    end
    assert_equal 'invalid_audience', err.code
  end

  def test_agent_token_without_agent_id_fails
    err = assert_raises(BlocksTokenValidator::Error) do
      @strict.validate(mint(token_type: 'agent', agent_id: nil, aud: [RESOURCE]))
    end
    assert_equal 'invalid_token', err.code
  end

  def test_future_nbf_fails
    assert_raises(BlocksTokenValidator::Error) do
      @validator.validate(mint(nbf: Time.now.to_i + 3600))
    end
  end

  def test_grant_hash_binds_terms
    g = { issuer: ISSUER, agent_id: 'ag-1', sponsor: 'ana@acme.example',
          permissions: %w[docs.read tickets.write], expires_at: nil }
    reordered = g.merge(permissions: %w[tickets.write docs.read])
    assert_equal BlocksTokenValidator.grant_hash(g), BlocksTokenValidator.grant_hash(reordered)
    refute_equal BlocksTokenValidator.grant_hash(g),
                 BlocksTokenValidator.grant_hash(g.merge(permissions: %w[docs.read]))
    assert_nil BlocksTokenValidator.grant_hash(nil)
  end
end
