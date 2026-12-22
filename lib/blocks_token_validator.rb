# frozen_string_literal: true

require 'jwt'
require 'openssl'
require 'net/http'
require 'json'
require 'digest'
require_relative 'blocks_token_validator/version'

# One token validator for every 23blocks block.
#
# Replaces the copied lib/json_token.rb in each API repo. The copies
# drifted: 18 validators, 17 unique hashes, agent fields in half the
# fleet, generic audience everywhere. This library is the single
# implementation. Blocks depend on it at a stated version.
#
# Contract: token in, Principal out, or one coded refusal.
# Checks in fixed order: algorithm, issuer, signature, audience,
# expiry, scopes, agent fields.
#
# Audience model: user tokens are platform tokens and keep the legacy
# generic audiences. Agent tokens bind to one block through the
# resource audience (RFC 8707). An agent token minted for another
# block fails here before any controller runs.
module BlocksTokenValidator
  LEGACY_AUDIENCES = %w[client_app api_service].freeze
  MAX_CLOCK_SKEW_SEC = 30
  # A token without one of these is refused: without exp it would never end.
  REQUIRED_CLAIMS = %w[exp iat iss sub aud].freeze

  class Error < StandardError
    attr_reader :code

    def initialize(code, message)
      @code = code
      super(message)
    end
  end

  Principal = Struct.new(
    :user_unique_id, :user_role_id, :scopes,
    :agent_id, :agent_address, :agent_name, :token_type,
    :issuer, :jti, :expires_at, :grant_hash,
    keyword_init: true
  ) do
    def agent?
      token_type == 'agent' || !agent_id.nil?
    end
  end

  # SHA-256 of the canonical grant record: issuer, agent, sponsor,
  # ceiling, expiry. Audit entries carry this hash, so a config edit
  # produces a new hash and old entries stay verifiable.
  def self.grant_hash(grant)
    return nil if grant.nil?

    canonical = {
      'address' => grant[:address]&.downcase,
      'agentId' => grant[:agent_id],
      'expiresAt' => grant[:expires_at],
      'issuer' => grant[:issuer],
      'permissions' => grant[:permissions] == '*' ? '*' : Array(grant[:permissions]).sort,
      'sponsor' => grant[:sponsor]
    }
    Digest::SHA256.hexdigest(JSON.generate(canonical))
  end

  class Validator
    # config:
    #   issuer:          exact iss value for this tenant
    #   resource:        this block's resource audience,
    #                    e.g. "https://api.23blocks.com/jarvis"
    #   api_access_key:  tenant key, legacy audience value
    #   rsa_public_key_pem: tenant RSA public key (company_rsa source)
    #   jwks_uri:        JWKS endpoint (jwks source), cached
    #   legacy_agent_audience: true during transition; agent tokens
    #                    with only generic audience still pass.
    #                    Set false to enforce resource binding.
    def initialize(config)
      @issuer = config.fetch(:issuer)
      @resource = config.fetch(:resource)
      @api_access_key = config[:api_access_key]
      @rsa_pem = config[:rsa_public_key_pem]
      @jwks_uri = config[:jwks_uri]
      @legacy_agent_audience = config.fetch(:legacy_agent_audience, true)
      @jwks_cache = nil
      @jwks_fetched_at = nil
    end

    def validate(token)
      raise Error.new('invalid_token', 'token is blank') if token.nil? || token.empty?

      header = decode_header(token)
      unless header['alg'] == 'RS256'
        raise Error.new('invalid_algorithm', "algorithm #{header['alg'].inspect} refused; RS256 only")
      end

      key = signing_key(header)
      payload = decode_verified(token, key)
      check_issuer(payload)
      check_audience(payload)
      principal(payload)
    rescue JWT::ExpiredSignature
      raise Error.new('expired_token', 'token expired')
    rescue JWT::DecodeError => e
      raise Error.new('invalid_token', e.message)
    end

    private

    def decode_header(token)
      JWT.decode(token, nil, false)[1]
    rescue JWT::DecodeError => e
      raise Error.new('invalid_token', e.message)
    end

    def signing_key(header)
      if @rsa_pem
        OpenSSL::PKey::RSA.new(@rsa_pem)
      elsif @jwks_uri
        kid = header['kid']
        raise Error.new('invalid_token', 'token missing key ID') unless kid

        jwk = fetch_jwks.find { |k| k['kid'] == kid }
        # Unknown kid may mean the issuer rotated keys since the
        # cache filled. Force one refresh before refusing.
        jwk ||= fetch_jwks(force: true).find { |k| k['kid'] == kid }
        raise Error.new('invalid_token', 'signing key not found') unless jwk

        JWT::JWK.import(jwk).keypair
      else
        raise Error.new('not_configured', 'no rsa_public_key_pem or jwks_uri configured')
      end
    rescue OpenSSL::PKey::RSAError => e
      raise Error.new('invalid_key', e.message)
    end

    # JWKS cached for one hour. Unknown kid forces one refresh, so
    # key rotation with overlap works without a restart.
    def fetch_jwks(force: false)
      fresh = @jwks_cache && (Time.now - @jwks_fetched_at) < 3600
      return @jwks_cache if fresh && !force

      uri = URI(@jwks_uri)
      response = Net::HTTP.start(uri.hostname, uri.port,
                                 use_ssl: uri.scheme == 'https',
                                 open_timeout: 5, read_timeout: 5) do |http|
        http.get(uri.request_uri)
      end
      raise Error.new('jwks_unavailable', "JWKS fetch failed: #{response.code}") unless response.is_a?(Net::HTTPSuccess)

      @jwks_cache = JSON.parse(response.body)['keys'] || []
      @jwks_fetched_at = Time.now
      @jwks_cache
    rescue Error
      raise
    rescue StandardError => e
      raise Error.new('jwks_unavailable', "JWKS fetch failed: #{e.class}")
    end

    def decode_verified(token, key)
      options = {
        algorithm: 'RS256',
        verify_expiration: true,
        verify_iat: true,
        verify_not_before: true,
        required_claims: REQUIRED_CLAIMS,
        leeway: MAX_CLOCK_SKEW_SEC
      }
      JWT.decode(token, key, true, options)[0]
    rescue JWT::InvalidPayload, NoMethodError, TypeError
      # What jwt 2.x and 3.x raise for an exp that is a list or true; none is a DecodeError.
      raise Error.new('invalid_token', 'token carries a malformed claim')
    end

    def blank?(value)
      !value.is_a?(String) || value.strip.empty?
    end

    def check_issuer(payload)
      return if payload['iss'] == @issuer

      raise Error.new('invalid_issuer', 'issuer does not match this tenant')
    end

    def check_audience(payload)
      # Only string audiences count. A malformed aud claim is a
      # coded refusal, never a crash in the caller.
      audiences = Array(payload['aud']).select { |a| a.is_a?(String) }
      agent = agent_token?(payload)

      if audiences.include?(@resource)
        return
      end

      # An agent token bound to another block fails, always.
      resource_audiences = audiences.select { |a| a.start_with?('https://api.23blocks.com/') }
      if agent && !resource_audiences.empty?
        raise Error.new('invalid_audience', 'agent token was minted for another block')
      end

      legacy = LEGACY_AUDIENCES + [@api_access_key].compact
      if (audiences & legacy).any?
        return unless agent
        return if @legacy_agent_audience

        raise Error.new('invalid_audience', 'agent token carries no resource audience for this block')
      end

      raise Error.new('invalid_audience', 'audience does not name this block')
    end

    def agent_token?(payload)
      payload['token_type'] == 'agent' || !payload['agent_id'].nil?
    end

    def scopes_of(payload)
      from_array = Array(payload['scopes']).select { |s| s.is_a?(String) }
      from_string = payload['scope'].to_s.split
      (from_array + from_string).uniq
    end

    def principal(payload)
      agent = agent_token?(payload)
      if agent && (payload['agent_id'].nil? || payload['agent_id'].to_s.empty?)
        raise Error.new('invalid_token', 'agent token carries no agent_id')
      end
      if blank?(payload['sub']) || (!agent && blank?(payload['user_unique_id'] || payload['sub']))
        raise Error.new('invalid_token', 'token carries no subject')
      end
      Principal.new(
        # One identity rule in each block: agent:<id> for agent tokens.
        user_unique_id: agent ? "agent:#{payload['agent_id']}" : payload['user_unique_id'] || payload['sub'],
        user_role_id: payload['user_role_id'],
        scopes: scopes_of(payload),
        agent_id: payload['agent_id'],
        agent_address: payload['agent_address'],
        agent_name: payload['agent_name'],
        token_type: payload['token_type'] || (agent ? 'agent' : 'user'),
        issuer: payload['iss'],
        jti: payload['jti'],
        expires_at: payload['exp'],
        grant_hash: payload['grant_hash']
      )
    end
  end
end

require_relative 'blocks_token_validator/rails_adapter'
