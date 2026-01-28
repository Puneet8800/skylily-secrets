# skylily-secrets

Encrypted local secrets storage.

## Usage

```bash
sky-secrets set API_KEY "sk-xxx"   # Store encrypted
sky-secrets list                    # List keys
sky-secrets get API_KEY             # Get (masked)
sky-secrets get API_KEY --show      # Get (visible)
sky-secrets rm API_KEY              # Remove
```

## Storage

- Vault: `~/.skylily/secrets/vault.enc` (AES-256-GCM)
- Key: `~/.skylily/secrets/.key`

## License

MIT © Skylily 🌸
