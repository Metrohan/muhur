# Senkronizasyon deposu

`SyncStore` tek kasa için SQLite kullanır. Yerel operatör ilk cihazı oluşturur. Yetkili cihaz beş dakika geçerli bir eşleştirme kodu üretir. Kullanılan kod aynı işlemde tüketilir. SQLite yalnız belirteç ve kod özetlerini, revizyon kimliklerini ve şifreli zarfları saklar.

Aynı revizyon ve zarfın yeniden gönderilmesi mevcut sıra numarasını döndürür. Aynı revizyon kimliğine farklı içerik yazılması reddedilir. İstemci son gördüğü sıra numarasından itibaren en fazla 100 revizyon çeker. Aynı kayda ait bağımsız revizyonlar korunur.

Bu geliştirme dilimi Python API'sidir. HTTP, işletim sistemi izinleriyle korunan kalıcı dağıtım, başka cihazı iptal etme, anahtar paketlerini dağıtma ve istemci çatışma çözümü sonraki dilimlerdir. Deneme verisiyle çalıştırmak için proje kökünde `python3 -B -m unittest -v test_sync_store`.
