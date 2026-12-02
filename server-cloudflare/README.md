# Mühür · Ücretsiz Kişisel HTTPS Sync (Cloudflare Workers + D1)

Sunucun veya VPN'in yoksa, **kendi ücretsiz Cloudflare hesabında** 2 dakikada HTTPS senkron sunucunu açabilirsin.
Veriler cihazından çıkmadan AES-256-GCM (`record_v1`) ile şifrelenir; Cloudflare yalnızca şifreli baytları saklar.

## 2 Dakikada Kurulum

```bash
cd server-cloudflare
npx wrangler login
npx wrangler d1 create muhur-sync-db
```

1. Çıktıdaki `database_id` değerini `wrangler.toml` içindeki `REPLACE_WITH_YOUR_D1_DATABASE_ID` yerine yaz.
2. Tabloları oluştur ve yayınla:

```bash
npx wrangler d1 execute muhur-sync-db --remote --file=schema.sql
npx wrangler deploy
```

3. İlk cihaz belirtecini üret (tek seferlik, sonra otomatik kilitlenir):

```bash
curl -s -X POST https://muhur-sync.<senin-alt-alanin>.workers.dev/v1/bootstrap
```

4. Dönen 43 karakterlik `token` değerini bilgisayarda `~/.config/parola-kasasi/evnode.token` (`chmod 600`) içine koy, Mühür masaüstünde **evnode** penceresine kendi `https://...workers.dev` adresini yaz ve iPhone'u **QR göster** ile tek hamlede eşleştir!
