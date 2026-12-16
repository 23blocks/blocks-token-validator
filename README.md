# blocks_token_validator

One token validator for every 23blocks block. Replaces the copied
`lib/json_token.rb` in each API repo.

User tokens are platform tokens: legacy generic audiences pass.
Agent tokens bind to one block through the resource audience
(RFC 8707). An agent token minted for another block fails at the
door, before any controller runs.

```ruby
validator = BlocksTokenValidator::Validator.new(
  issuer: 'https://auth.23blocks.com/acme',
  resource: 'https://api.23blocks.com/jarvis',
  api_access_key: company.api_access_key,
  rsa_public_key_pem: company.rsa_public_key_pem,
  legacy_agent_audience: true # false enforces resource binding
)
principal = validator.validate(token)
principal.agent?          # true for agent tokens
principal.user_unique_id  # "agent:<id>" for agents, one rule everywhere
principal.scopes          # scope string and scopes array merged
```

Epic: 23blocks/blocks-auth-api#207
