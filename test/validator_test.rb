# frozen_string_literal: true

require 'base64'
require 'minitest/autorun'
require 'minitest/mock'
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

  %w[exp iat iss sub aud].each do |claim|
    define_method("test_token_without_#{claim}_is_refused") do
      claims = JWT.decode(mint({}), nil, false)[0]
      claims.delete(claim)
      err = assert_raises(BlocksTokenValidator::Error) { @validator.validate(JWT.encode(claims, @key, 'RS256')) }
      assert_equal 'invalid_token', err.code
    end
  end

  def refused(claims)
    err = assert_raises(BlocksTokenValidator::Error) { @validator.validate(mint(claims)) }
    assert_equal 'invalid_token', err.code
  end

  # JWT.encode refuses to sign a malformed claim, so sign the JSON by hand.
  def signed_raw(claims)
    payload = JWT.decode(mint({}), nil, false)[0].merge(claims.transform_keys(&:to_s))
    input = [{ alg: 'RS256' }, payload].map { |part| Base64.urlsafe_encode64(JSON.generate(part), padding: false) }.join('.')
    "#{input}.#{Base64.urlsafe_encode64(@key.sign('SHA256', input), padding: false)}"
  end

  def test_blank_or_null_sub_is_refused
    refused(sub: '', user_unique_id: nil)
    refused(sub: nil)
    refused(sub: '  ')
  end

  def test_blank_user_unique_id_is_refused
    refused(user_unique_id: '')
  end

  def test_malformed_exp_is_a_coded_refusal
    [[1], true].each do |exp|
      err = assert_raises(BlocksTokenValidator::Error) { @validator.validate(signed_raw(exp: exp)) }
      assert_equal 'invalid_token', err.code
    end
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

  def test_jwks_token_passes
    jwk = JWT::JWK.new(@key.public_key, kid: 'key-1').export.transform_keys(&:to_s)
    response = Net::HTTPOK.new('1.1', '200', 'OK')
    response.define_singleton_method(:body) { JSON.generate('keys' => [jwk]) }
    http_class = Struct.new(:response) do
      def get(_uri)
        response
      end
    end
    http = http_class.new(response)
    validator = BlocksTokenValidator::Validator.new(
      issuer: ISSUER, resource: RESOURCE, api_access_key: 'acme-key',
      jwks_uri: "#{ISSUER}/.well-known/jwks.json"
    )
    token = JWT.encode({ iss: ISSUER, sub: 'user-1', aud: 'acme-key',
                         exp: Time.now.to_i + 3600, iat: Time.now.to_i },
                       @key, 'RS256', kid: 'key-1')
    Net::HTTP.stub(:start, ->(*_args, **_kwargs, &block) { block.call(http) }) do
      assert_equal 'user-1', validator.validate(token).user_unique_id
    end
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

class RailsAdapterTest < Minitest::Test
  Company = Struct.new(:auth_configuration, :rsa_public_key_pem, :api_access_key,
                       :unique_id, :auth_config, keyword_init: true)

  def test_adapter_returns_legacy_context
    key = OpenSSL::PKey::RSA.generate(2048)
    company = Company.new(
      auth_configuration: { 'key_source' => 'company_rsa',
                            'issuer' => 'https://auth.23blocks.com/apps/{url_id}' },
      rsa_public_key_pem: key.public_key.to_pem,
      api_access_key: 'acme-key', unique_id: 'co-1',
      auth_config: { 'url_id' => 'acme' }
    )
    token = JWT.encode({ iss: 'https://auth.23blocks.com/apps/acme', sub: 'agent:ag-1',
                         aud: %w[client_app api_service acme-key],
                         exp: Time.now.to_i + 3600, iat: Time.now.to_i, jti: 'j',
                         token_type: 'agent', agent_id: 'ag-1', scopes: ['docs.read'] },
                       key, 'RS256')
    ctx = BlocksTokenValidator::RailsAdapter.validate(
      token, company, resource: 'https://api.23blocks.com/jarvis')
    assert_equal 'ag-1', ctx[:user_unique_id]
    assert_equal 'co-1', ctx[:company_id]
    assert_equal ['docs.read'], ctx[:scopes]
    assert_equal 'agent', ctx[:token_type]
  end
end
