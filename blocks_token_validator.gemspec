# frozen_string_literal: true

require_relative 'lib/blocks_token_validator/version'

Gem::Specification.new do |spec|
  spec.name = 'blocks_token_validator'
  spec.version = BlocksTokenValidator::VERSION
  spec.authors = ['23blocks']
  spec.summary = 'One token validator for every 23blocks block'
  spec.description = 'RS256 validation with issuer, resource audience for agent tokens, scope string and array, agent principal, grant hash.'
  spec.files = Dir['lib/**/*.rb']
  spec.required_ruby_version = '>= 3.0'
  # Blocks run jwt 3.x; pinning ~> 2.0 downgraded jwt fleet-wide and
  # dragged web-push 3.1 back to 1.0 in conversations.
  spec.add_dependency 'jwt', '>= 2.7', '< 4'
end
