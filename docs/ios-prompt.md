# SafeDPI iOS: Claude için başlangıç promptu

Mac'te boş bir `SafeDPI-iOS` klasörü oluşturun. Klasörde Claude Code'u açın ve aşağıdaki çizginin altındaki metnin tamamını yapıştırın. iOS sürümü ayrı bir git deposu olacak.

---

Windows için yazılmış **SafeDPI** şu adreste: https://github.com/aphlox/SafeDPI (`safedpi.cpp`, `README.md`). SafeDPI, Türkiye'deki DPI engelini yalnızca Discord için aşan, GoodbyeDPI benzeri bir araç. Aynı işi yapan bir **iOS uygulaması** yazmanı istiyorum. Uygulama Swift ile, **bu klasörde ayrı bir git deposu** olarak yazılacak; adı `SafeDPI-iOS`. Kod Windows sürümüyle paylaşılmayacak, gereken parçaları Swift'te yeniden yaz: SNI ayrıştırma, alan adı eşleştirme, DNS cevabı ayrıştırma. Önce Windows deposunu salt okunur başvuru olarak `../SafeDPI-windows-ref` klasörüne klonla, `safedpi.cpp` ve `README.md` dosyalarını oku, mantığı oradan al. Bu klasörü yeni depoya ekleme. Bu klasörde `git init` yap. İlk çalışan sürümden sonra bana sorarak GitHub'da `aphlox/SafeDPI-iOS` deposunu oluştur ve gönder. Lisans: MIT.

## Engelin nasıl çalıştığı (Windows'ta ölçüldü)
1. **DNS zehirleme:** Türk Telekom DNS'i `discord.com` için sahte bir adres döndürüyor: `195.175.254.2`. Doğru cevabı almak için DNS sorgularını standart dışı porttaki bir sunucuya gönderiyoruz: **77.88.8.8:1253** (Yandex, UDP). DoH da kullanılabilir.
2. **SNI DPI:** TLS ClientHello'da SNI `discord.com` görülürse bağlantı RST ile kesiliyor. Çözüm, ClientHello'yu **2. bayttan bölüp iki ayrı TCP segmenti** olarak göndermek. Windows'ta ters sırada gönderiyoruz; iOS'ta normal sıra da muhtemelen yeter, test edilmeli.
3. DNS düzeltmesi tek başına yetmiyor, bölme şart. Bölme de tek başına yetmiyor, DNS düzeltmesi de şart.
4. Alan adı listesi: `discord.com, discord.gg, discordapp.com, discordapp.net, discord.media, discord.co, discordcdn.com, discord.new, dis.gd, discordstatus.com` (alt alan adları dahil, son ek eşleşmesiyle).

## Mimari
- **Ana uygulama (SwiftUI):** Aç/kapat düğmesi, durum, basit bir kayıt görünümü. `NETunnelProviderManager` ile VPN profilini kurar ve başlatır.
- **Network Extension, Packet Tunnel Provider:** Uzak sunucu yok. Trafik telefonun içinde işlenip doğrudan internete çıkıyor. Kullanıcı oyun oynuyor ve gecikme istemiyor, bu yüzden **yalnızca Discord trafiği tünele girmeli**:
  - `NEDNSSettings` ile `matchDomains` = yukarıdaki alan adları. Yalnızca bu alan adlarının DNS sorguları tünele gelsin. Tünelin DNS sunucusu olarak sahte bir iç adres kullan, örneğin 10.66.0.1.
  - Tünel bu sorguları 77.88.8.8:1253'e (ya da DoH'a) iletsin, cevabı geri yazsın. Cevaptaki A ve AAAA adreslerini **öğrensin** ve `includedRoutes`'a ekleyip `setTunnelNetworkSettings` ile güncellesin. Başlangıç rotaları olarak Discord'un bilinen Cloudflare aralıkları da (162.159.0.0/16) eklenebilir. Geri kalan bütün trafik tünelin dışında kalsın.
- **Tünele gelen TCP bağlantıları:** Paketleri ayrıştırmak için hafif bir userspace TCP/IP yığını kullan. Seçenekler lwIP ya da gVisor tabanlı **tun2socks** kütüphaneleri; Swift Package olarak eklenebilen ve bakımı süren birini seç. Her bağlantıyı hedefe `NWConnection` ya da BSD soketiyle yeniden kur.
  - Hedefe ilk gönderilen veri TLS ClientHello ise (0x16 0x03 ...), **ilk 2 baytı ayrı, kalanını ayrı** gönder. `TCP_NODELAY` açık olsun, iki gönderim ayrı segment olarak çıksın. Bunu Android'deki **ByeDPI** (`hufrea/byedpi`, `split` modu) yaklaşımına bakarak yap.
  - İsteğe bağlı ikinci yöntem, ByeDPI'daki `disorder`: ilk parçayı `IP_TTL=1` ile göndermek. iOS sokette `setsockopt(IP_TTL)` izin veriyorsa ayar olarak ekle.
- **UDP (Discord sesli sohbeti):** Varsayılan olarak tünele alınmasın. Discord sesi `discord.media` sunucularına UDP ile gidiyor ve muhtemelen DPI'a takılmıyor. Ses çalışmazsa ikinci aşamada ele alınır.

## İstekler ve kısıtlar
- Swift 5.9+, iOS 16+. Xcode projesi: uygulama ve extension hedefleri, App Group, `packet-tunnel-provider` entitlement'ı. Geliştirici hesabım var; Team ID'yi Xcode'da ben seçeceğim. Bundle ID önerisi: `com.aphlox.safedpi` ve `com.aphlox.safedpi.tunnel`.
- Pil dostu olsun: yalnızca Discord trafiği işlensin, gereksiz kopyalama ve zamanlayıcı olmasın.
- Hiçbir veri uzak bir sunucuya gönderilmesin. 77.88.8.8 DNS sorguları dışında uygulamanın kendi ağ trafiği olmasın.
- Arayüz metinleri Türkçe olsun.
- `README.md`: derleme, imzalama, telefona kurma, TestFlight ile dağıtma. iPhone'da aynı anda yalnızca bir VPN çalışabildiği için Tailscale ile birlikte kullanılamayacağını da yaz.
- Önce derlenen, en küçük çalışan sürümü çıkar: yalnızca DNS ile bölme. Sonra test edip iyileştir.

## Test
Telefonda Safari'de `https://discord.com/api/v9/gateway` adresi `{"url": ...}` döndürmeli. Ardından Discord uygulaması açılmalı, mesajlar ve resimler yüklenmeli. Uygulama kapalıyken aynı istek başarısız olmalı; bu, engelin gerçekten var olduğunu gösteren kontrol testi. Telefon Türkiye'deki bir mobil ya da ev bağlantısında olmalı.
