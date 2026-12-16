# frozen_string_literal: true
require 'time'

# Adapter for 23blocks Rails blocks. Replaces JsonToken.validate_token_universal.
# Returns the same user context hash the controllers already consume.
#
#   @current_user_context = BlocksTokenValidator::RailsAdapter.validate(
#     token, company, resource: 'https://api.23blocks.com/jarvis')
#
# Company must respond to: auth_configuration, rsa_public_key_pem,
# api_access_key, unique_id, and optionally auth_config.
module BlocksTokenValidator
  module RailsAdapter
    module_function

    def validate(token, company, resource:, legacy_agent_audience: true)
      config = company.auth_configuration
      raise Error.new('not_configured', 'Auth provider not configured') unless config

      issuer = build_issuer(config['issuer'], company)
      validator = Validator.new(
        issuer: issuer,
        resource: resource,
        api_access_key: company.api_access_key,
        rsa_public_key_pem: config['key_source'] == 'company_rsa' ? company.rsa_public_key_pem : nil,
        jwks_uri: config['key_source'] == 'jwks' ? "#{issuer.chomp('/')}/.well-known/jwks.json" : nil,
        legacy_agent_audience: legacy_agent_audience
      )
      principal = validator.validate(token)
      context(principal, company)
    end

    def build_issuer(template, company)
      raise Error.new('not_configured', 'Auth provider issuer not configured') if template.nil? || template.empty?

      url = template.dup
      if company.respond_to?(:auth_config) && company.auth_config
        company.auth_config.each { |k, v| url.gsub!("{#{k}}", v.to_s) }
      end
      url
    end

    def context(principal, company)
      {
        user_unique_id: principal.agent? ? principal.agent_id : principal.user_unique_id,
        company_id: company.unique_id,
        scopes: principal.scopes,
        user_role_id: principal.user_role_id,
        issuer: principal.issuer,
        expires_at: principal.expires_at ? Time.at(principal.expires_at).utc.iso8601 : nil,
        token_type: principal.token_type,
        agent_id: principal.agent_id,
        agent_address: principal.agent_address,
        agent_name: principal.agent_name,
        grant_hash: principal.grant_hash
      }
    end
  end
end
