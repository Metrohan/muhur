# Kişisel parola kasası · Uygulama planı

## Ana hedef

Fedora ve Windows'ta Zen ile, iPhone'da iOS AutoFill ile aynı kasayı kullan. Kendi sunucundan senkronize et, desteklenen cihazlarda biyometriyle aç ve cihazlarını kaybetsen bile çevrimdışı yedekten geri yükle.

## Faz 0 · Platform ve güvenlik kararları

Bu faz, ilk sürümün hangi cihazlarda hangi kilit açma güvencesini verebileceğini belirler.

- Tek kullanıcı, tek kasa. Fedora donanımı gxfp5130. Windows biyometri donanımı ve iPhone modeli uygulama öncesinde doğrulanır. Sunucu Docker Compose ile yerelde ayağa kalkar. Kalıcı barındırma adresi ve uzaktan erişim yöntemi kurulumda seçilir.
- Sunucu ve istemciler ayrı dağıtılır. Sunucu deposu, yedekleri ve günlükleri ele geçirildiğinde kayıt içeriği ve kasa anahtarı okunamamalı. TLS ağ trafiğini korur. Sunucu kayıt sayısı, boyutu ve işlem zamanları gibi senkronizasyon metadatasını görebilir. Kötü niyetli sunucu silme, geciktirme ve eski görünüm sunma gücüne sahiptir. İstemcide görülen en yeni revizyon saklanır ve geri gidiş uyarı üretir. Temiz cihaza yapılan geri yükleme için bu kontrol tek başına yeterli değildir.
- Kilidi açılmış cihazdaki kötü amaçlı yazılım ve parolanın doldurulduğu sitenin kendi betikleri tehdit modelinde açıkça belirtilir. Eklenti ve iOS paketlerinin kaynak ve güncelleme zinciri korunur.
- Fedora'da `fprintd` D-Bus üzerinden `Claim`, `VerifyStart`, `VerifyStatus`, `VerifyStop` ve `Release` akışını gerçek sensörle dene. Eşleşme sonucunu, kasa anahtarına erişimin zorunlu koşulu haline getirebilen mekanizmayı ayrıca araştır. Kullanıcı oturumunun zaten erişebildiği anahtarın önüne yalnızca bir uygulama kontrolü koymak bu kabulü karşılamaz. Uygun yol bulunana kadar Fedora kasa kilidi ana parolayla açılır.
- Windows'ta Hello doğrulaması ve cihazda korunan anahtarın kullanım politikası ayrı test edilir. PIN/yüz/parmak izi seçenekleri kullanıcının Hello yapılandırmasına bağlıdır. WebAuthn PRF değerlendirilecekse gerçek Zen/Hello sürümünde uzantı çıktısını doğrula. Başarılı oturum açma yanıtı tek başına anahtar çözme malzemesi sağlamaz.
- iOS'ta erken bir boş test uygulamasıyla AutoFill yetkisini ve imzalamayı doğrula. Fiziksel veya uzaktan erişilen macOS/Xcode ortamı ve iPhone kurulumu bu işin bağımlılığıdır. Masaüstü ve sunucu işi paralel ilerleyebilir.
- Kabul kanıtı: her platform için paket türü, tarayıcı/OS sürümü, mevcut doğrulama yöntemi, anahtar saklama adayı ve çalıştırılmış test sonucunu içeren kısa karar kaydı.

Kaynaklar: [fprintd Device](https://fprint.freedesktop.org/fprintd-dev/Device.html) · [Windows Hello](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello) · [WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension) · [Xcode gereksinimleri](https://developer.apple.com/xcode/system-requirements/)

## Faz 1 · Kasa biçimi ve yerel kurtarma

Bu faz, cihazların aynı kasa dosyasını açabilmesini ve yedekten dönüşü sağlar.

- Başlangıç yığını Rust senkronizasyon servisi ve SQLite, Zen için TypeScript, iOS için SwiftUI/Swift. Kripto biçimi istemciler arası test vektörleriyle sabitlenir. Rust/WASM ve iOS bağlayıcıları ancak ayrı istemci kütüphanelerinin uyumluluğunu sağlamak maliyetli çıkarsa değerlendirilir.
- Cihazda kriptografik rastgele oluşturulan 256 bit kasa anahtarı. Ana paroladan Argon2id ile anahtar sarmalama anahtarı türetilir. Salt, KDF parametreleri ve format sürümü saklanır. Başlangıç profili RFC 9106 §4'teki bellek kısıtlı profil üzerinden ölçülür. Alt ve üst sınırlarla bozuk girdinin aşırı bellek/CPU istemesi engellenir. iOS uzantısının bellek sınırı fiziksel cihazda ayrı ölçülür.
- Kayıtlar Python ve Web Crypto üzerinden AES-256-GCM ile doğrulamalı şifrelenir. Her şifrelemede yeni rastgele nonce. Kasa kimliği, kayıt kimliği, revizyon kimliği, format sürümü belirlenimci biçimde doğrulamaya bağlanır. Başlık, adres, kullanıcı adı, parola ve not kayıt gövdesinin içinde kalır.
- Kasa anahtarı ana parola ve rastgele kurtarma anahtarı için ayrı şifreli paketlerde saklanır. Yedek dosyası şifreli kayıtları ve anahtar paketlerini içerir. Kurtarma anahtarı ayrı ve çevrimdışı tutulur. Ana parola değişiminde sarmalama yenilenir. Kasa anahtarı sızıntısı için ayrıca anahtar yenileme ve yeniden şifreleme prosedürü gerekir. Eski yedekler eski açma bilgileriyle açılabilir.
- Kabul: iki bağımsız istemci aynı test dosyasını açar. Yanlış parola, değiştirilmiş kayıt, kayıtlar arası taşıma, desteklenmeyen format ve şişirilmiş KDF girdisi kontrollü hata verir. Sunucusuz geri yükleme temiz profilde çalışır.

Kaynaklar: [RFC 9106 §4–5](https://www.rfc-editor.org/rfc/rfc9106.html) · [libsodium XChaCha20-Poly1305](https://libsodium.gitbook.io/doc/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)

## Faz 2 · Self-host ve cihaz senkronizasyonu

Bu faz, aynı kasayı Fedora, Windows ve iPhone arasında taşır.

- Tek süreçli Rust servisi ve SQLite kalıcı birimi. İlk cihaz yerel yönetici kurulumuyla kaydedilir. Sonraki cihaz mevcut cihazda oluşturulan süreli, tek kullanımlık eşleştirme koduyla sunucu erişimi alır. Kasa ana parolası istemcide girilir. Cihaz başına iptal edilebilir rastgele erişim belirteci verilir, sunucu belirtecin özetini saklar.
- Temel protokol cihaz kaydı/iptali, şifreli değişiklik gönderme ve sunucu imlecinden sonraki değişiklikleri çekme. Her işlem kimliği tekil. Aynı isteğin tekrarı bir kez uygulanır. Kayıt ve revizyon kabulü tek SQLite işlemi içinde. İstemcide yerel şifreli önbellek ve gönderim kuyruğu.
- Her düzenleme ebeveyn revizyonuna bağlanır. İki cihaz aynı eski sürümü düzenlerse iki dal korunur. Kullanıcı çözümü yeni bir revizyonla kaydeder. Silme işaretleri çevrimdışı cihaz nedeniyle kaydın geri gelmesini önler. Silme ile düzenleme yarışında düzenleme kurtarılabilir kalır.
- HTTPS, istek boyutu sınırı, eşleştirme deneme sınırı, sağlık uç noktası, içeriksiz operasyon günlükleri. Ters vekil günlüklerine yetkilendirme başlığı yazılmaz. Canlı SQLite yedeği tutarlı snapshot yöntemiyle alınır, restore boş bir sistemde denenir.
- Cihaz iptali yeni sunucu erişimini keser. Daha önce cihaza inmiş kopya yerelde kalabilir. Fiziksel kayıp veya sızıntıda kasa anahtarı yenileme ile hassas site parolalarını değiştirme prosedürü belgelenir.
- Kabul: kesintili ağ, tekrar gönderim, eşzamanlı düzenleme, silme/düzenleme, iptal edilmiş cihaz, sunucu yeniden başlatma ve temiz yedek geri yükleme testleri geçer.

## Faz 3 · Zen arayüzü ve otomatik doldurma

Bu faz, Fedora ve Windows'ta günlük parola kullanımını mümkün kılar.

- Eklenti arayüzü kasa açma, arama, kayıt ekleme/düzenleme, parola üretme ve seçerek doldurma sunar. Şifreli önbellek kalıcıdır. Açık anahtar yalnız kilit açıkken bellekte tutulur. Eklenti arka planı kapanırsa kasa tekrar kilitli başlar. Elle kilit ve zaman aşımı bulunur.
- Varsayılan eşleşme tam origin üzerinden yapılır. HTTPS ve kullanıcı eylemi gerekir. Site eşleşmesi, hedef sekme ve gezinme durumu doldurmadan hemen önce tekrar kontrol edilir. Üçüncü taraf iframe'ler kapsam dışıdır. Sayfa betiği yalnız seçilen form verisini alır. Kasa listesi, ana parola ve anahtar eklentinin ayrıcalıklı bağlamında kalır.
- Asgari izinler, sabit eklenti kimliği, paket içi kod ve sürüm başına bağımlılık kilidi. Kalıcı yükleme için imzalama ve güncelleme kanalı Zen'in gerçek dağıtımlarında doğrulanır.
- Kabul: iki Zen kurulumu arasında kayıt akışı. Benzer alan adı, farklı port, HTTP, sekme gezinmesi, iframe ve kilitli kasa senaryolarında doldurma gerçekleşmez. Oturum kapatıp açınca şifreli önbellekten ana parolayla erişim çalışır.

Kaynak: [Zen eklenti belgeleri](https://docs.zen-browser.app/user-manual/extensions)

## Faz 4 · Masaüstü biyometrisi

Bu faz, doğrulama desteği olan bilgisayarlarda günlük ana parola girişini azaltır.

- Gerekirse eklenti `runtime.connectNative()` ile işletim sistemine özgü yardımcıyla konuşur. Yardımcı manifesti sabit eklenti kimliğini `allowed_extensions` ile sınırlar. Linux manifest yolu, Windows kayıt defteri yolu ve Zen paketinin yardımcıyı çalıştırabilmesi ayrı doğrulanır. Yardımcı yalnız dar kilit açma işlemlerini sunar.
- Biyometrik kurulumu açık kasadan ve ana parola yeniden doğrulandıktan sonra etkinleştir. Cihazda korunan anahtar, kasa anahtarının cihaz kopyasını açar. Parmak izi verisi veya şablonu işletim sistemi tarafında kalır. Ağ kesintisinde yerel açma yolu çalışır.
- Kabul: doğru doğrulama ile açma, iptal/yanlış parmak/zaman aşımı ile kilitli kalma, uyku ve yeniden başlatma, sensör yokluğu ve ana parola ile geri dönüş. Anahtarın kasa arayüzü dışından normal kullanıcı yetkisiyle doğrudan okunamadığı doğrulanır. Yalnız bir başarı bildirimi alan uygulama demosu, gerçek anahtar koruması olarak kabul edilmez.

Kaynaklar: [Mozilla Native Messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging) · [Mozilla manifest konumları](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests)

## Faz 5 · iPhone ve sistem AutoFill

Bu faz, aynı kasayı Safari'de ve iPhone uygulamalarında otomatik doldurabilir hale getirir.

- SwiftUI uygulaması eşleştirme, senkronizasyon, arama ve düzenleme sağlar. `ASCredentialProviderViewController` tabanlı uzantı kullanıcı seçimine göre kimlik bilgisi döndürür. AutoFill Credential Provider hakkı uygulama ve uzantıda tanımlanır. Ortak şifreli önbellek App Group'ta, cihazda korunan anahtar uygun Keychain erişim grubunda tutulur.
- Face ID veya Touch ID için Apple Keychain örneğindeki SecAccessControlCreateWithFlags, SecItemAdd ve SecItemCopyMatching akışını cihazla sınırlı erişim ve .biometryCurrentSet ile uygula. Kasa kilitliyken prepareInterfaceToProvideCredential(for:) üzerinden etkileşimli açmayı kullan. Biyometri kaydı değişince yeniden ana parola isteyen akış doğrulanır. İlk sürümde site ve kullanıcı adı metadatasını kalıcı sistem öneri indeksine yazmadan, sağlayıcı içindeki hesap seçiciyi kullan. Doldurma, yerel şifreli önbellekle çevrimdışı çalışır. Senkronizasyonun ana yolu normal uygulama üzerinden yürür.
- Kabul: gerçek iPhone'da kurulum, Ayarlar'dan sağlayıcıyı seçme, Safari ve bir uygulamada doldurma, çevrimdışı doldurma, biyometri iptali, yeniden başlatma ve yanlış site eşleşmesi testleri. iOS uygulaması ile uzantı arasındaki Keychain erişimi ve bellek kullanımı fiziksel cihazda ölçülür.

Kaynaklar: [Apple Credential Provider](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller/) · [Biyometriyle Keychain erişimi](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id) · [Keychain paylaşımı](https://developer.apple.com/documentation/xcode/configuring-keychain-sharing) · [Cihaza dağıtım](https://developer.apple.com/documentation/xcode/distributing-apps-to-your-development-devices)

## Faz 6 · Yayın öncesi doğrulama

Bu faz, gerçek parolalar taşınmadan önce üç cihazın, yedeğin ve kurtarmanın birlikte çalıştığını kanıtlar.

1. Fedora Zen'de deneme kaydı oluştur. Windows Zen ve iPhone Safari'de doldur.
2. Windows ve Fedora'yı çevrimdışı bırakıp aynı kaydı değiştir. Yeniden bağla, iki sürümün korunduğunu ve çözümün tüm cihazlara yayıldığını göster.
3. Üç cihazda kilit açma, elle kilitleme ve otomatik kilitlemeyi sınayarak gerçek davranışı sürüm kaydına yaz.
4. Sunucu veritabanı, eklenti depolaması, yerel dosyalar, ağ trafiği ve günlüklerde örnek parolanın ve kasa anahtarının açık metin olmadığını kontrol et.
5. Yeni bir sunucu ve temiz istemci profiliyle şifreli yedekten dön. Kurtarma anahtarıyla aç, bozuk yedeğin reddedildiğini de göster. Eski yedeğe dönmenin sonraki değişikliklere etkisini belgeye yaz.
6. Kasa biçimi, anahtar yaşam döngüsü, eşleştirme ve otomatik doldurma izinlerini gözden geçir. Kurulum, yükseltme ve geri yükleme komutlarını bir işletim kılavuzunda topla. Gerçek parola aktarımını bu kontroller ve platform kabul testleri tamamlanınca yap.

## İlk sürüm sınırı ve çalışma sırası

İlk sürüm kişisel web ve uygulama parolalarına odaklanır. Paylaşımlı kasalar, TOTP, passkey sağlayıcısı, dosya ekleri ve ayrı web kasa arayüzü sonraki sürüme kalır. İlk somut iş Fedora biyometrik anahtar erişimi ve iOS imzalama denemesiyle birlikte, iki istemcinin ortak test kasasını açtığı yerel prototipi hazırlamaktır.
