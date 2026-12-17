# SafeDPI

**[Türkçe](#türkçe) | [English](#english)**

---

## Türkçe

SafeDPI, GoodbyeDPI tarzı bir DPI aşma aracıdır. **WinDivert yerine [WinpkFilter (ndisrd)](https://github.com/wiresock/ndisapi) sürücüsünü** kullanır.

### Neden?
PS Remote Play 9.x (Windows) bir koruma katmanıyla geliyor. Bu katman bilgisayarda yasaklı bir sürücü ya da program görürse uygulamayı bilerek kapatıyor. Belirti: açıldıktan birkaç saniye sonra çökme ve `%TEMP%\RemotePlayCrashInfo_*.txt` dosyasında `0xE06709xx` kodu.

GoodbyeDPI ve zapret'in kullandığı **WinDivert** sürücüsü bu listede (kod `0xE0670929`). Hizmeti durdurmak yetmiyor, çünkü sürücü bellekte yüklü kalıyor. WinpkFilter ise listede değil. Bu yüzden SafeDPI açıkken Discord da Remote Play 9.x de çalışıyor.

### Ne yapar
- **TLS ClientHello (TCP 443):** Bağlantının ilk veri paketini 2. bayttan ikiye böler ve parçaları ters sırada gönderir (GoodbyeDPI `-e 2 --reverse-frag` ile aynı mantık).
- **DNS (UDP 53):** Sorguları yakalayıp Cloudflare `1.1.1.1` sunucusuna şifreli (DoH) gönderir, böylece sağlayıcı cevabı değiştiremez. Şifreli DNS cevap vermezse ya da 0,7 saniyeyi aşarsa sorgu yedek olarak Yandex `77.88.8.8:1253` sunucusuna gider.
- **`--domains`:** Yalnızca listedeki alan adlarına dokunur. Site adı (SNI) ilk pakette görünmüyorsa, örneğin büyük post-quantum ClientHello'larda, sunucu IP'si bu alan adlarının DNS cevaplarından öğrenilir. Liste verilmezse bütün HTTPS bağlantılarına uygulanır.
- **Diğer her şey:** Oyunlar, UDP ve diğer portlar sürücünün çekirdekteki filtresinden doğrudan geçer, programa hiç uğramaz. Trafik başka bir sunucuya yönlendirilmez.
- **İsteğe bağlı sahte ClientHello:** `--fake ttl` (düşük TTL, otomatik hesaplanır) ya da `--fake badseq`.

### Kurulum
1. GoodbyeDPI ya da zapret varsa **durdurun ve otomatik başlamasını kapatın**. WinDivert yüklüyken Remote Play kapanır, ayrıca ikisi aynı anda çalışmamalı.
2. [Releases](../../releases) sayfasından **`SafeDPI-x.y.z.msi`** dosyasını indirip çalıştırın. Başka bir şey kurmanız gerekmez (Windows 10/11, 64 bit). Kurulum şunları yapar:
   - **WinpkFilter sürücüsü** yoksa kurar. Sürücü MSI'nin içindedir, internet gerekmez.
   - **SafeDPI** Windows hizmetini kurar ve başlatır. Hizmet açılışta otomatik başlar ve Discord alan adlarıyla çalışır.
   - **Sistem tepsisine (tray) simge** ekler. Simge her oturum açılışında başlar. Yeşil açık, gri kapalı demektir. Sağ tık menüsünden ya da çift tıkla, UAC sormadan açılıp kapatılabilir. Kapatmak geçicidir: her oturum açılışında SafeDPI yeniden açılır (Hızlı Başlatma açıkken bile).
   - Kayıt dosyası: `C:\ProgramData\SafeDPI\safedpi.log`.

Kaldırmak için: Ayarlar → Uygulamalar → SafeDPI. Sürücüyü SafeDPI kurduysa o da kaldırılır; daha önce ayrıca kurulmuşsa yerinde kalır.

1.0.1 veya 1.0.2'yi `SafeDPI-Setup.exe` ile kurduysanız önce onu kaldırın, sonra yeni MSI'yi kurun.

**Elle kurulum (MSI olmadan):** [WinpkFilter'ı](https://github.com/wiresock/ndisapi/releases) ayrıca kurun, sonra yönetici olarak `safedpi.exe --install --domains discord.com,discord.gg,... --log C:\ProgramData\SafeDPI\safedpi.log`. Kaldırmak için `safedpi.exe --uninstall`.

### Ayarlar (tray menüsü)
Simgeye sağ tıklayın → **Ayarlar**. Seçim hemen uygulanır: SafeDPI bir iki saniyeliğine yeniden başlar, UAC sormaz.

| Ayar | Seçenekler |
|---|---|
| Kapsam | yalnızca Discord (varsayılan), tüm HTTPS siteleri |
| DNS yönlendirme | Cloudflare `1.1.1.1` şifreli, yedeği Yandex (varsayılan), Yandex `77.88.8.8:1253`, OpenDNS `208.67.222.222:443`, kapalı |
| Bölme konumu | 1, 2 (varsayılan), 3, 5. bayt |
| Sahte ClientHello | kapalı (varsayılan), düşük TTL, hatalı sıra numarası |
| Parçaları ters sırada gönder | açık (varsayılan) |
| HTTP (port 80) isteklerini de böl | kapalı (varsayılan) |
| Ayrıntılı kayıt | kapalı (varsayılan) |
| Güncellemeleri günde bir denetle | açık (varsayılan) |

**Kapsam yalnızca bağlantı bölmeyi sınırlar.** DNS yönlendirme açıkken bütün sitelerin DNS sorguları seçilen sunucuya gider. İstemiyorsanız DNS yönlendirmeyi kapatın.

Ayarlar `C:\ProgramData\SafeDPI\config.ini` dosyasında durur ve hizmetin komut satırındaki değerlerin önüne geçer. Hizmet yalnızca bu tablodaki değerleri kabul eder. Başka bir DNS sunucusu ya da alan adı listesi için aşağıdaki komut satırı seçeneklerini kullanın.

### Güncelleme
Tray, yeni sürüm olup olmadığına günde bir GitHub'dan bakar ve varsa bir kez bildirir. Kurmak için menüden **… sürümüne güncelle** deyip UAC'yi onaylamanız yeterli. Dosya indirilir, GitHub'ın verdiği SHA256 özetiyle karşılaştırılır ve kurulur; ayarlar korunur. Siz istemeden hiçbir şey kurulmaz. Hemen bakmak için **Güncellemeleri denetle** seçeneğini kullanın. Denetim GitHub'a yapılan sıradan bir web isteğidir, başka veri gönderilmez.

1.3.0'dan eski sürümlerde bu özellik yoktur, 1.3.0'ı bir kez elle kurun.

### Komut satırı seçenekleri
| Seçenek | Açıklama |
|---|---|
| `--split N` | bölme konumu, bayt (varsayılan 2, 0 = bölme yok) |
| `--no-reverse` | parçaları normal sırada gönder |
| `--fake none\|ttl\|badseq` | sahte ClientHello (varsayılan none) |
| `--fake-ttl N` | `--fake ttl` için sabit TTL (0 = otomatik) |
| `--http` | port 80 HTTP isteklerini de böl |
| `--no-dns` | DNS yönlendirme kapalı |
| `--dns IP:PORT` | şifreli 1.1.1.1 yerine bu düz DNS sunucusu (ör. 77.88.8.8:1253) |
| `--domains a,b,c` | yalnızca bu alan adları |
| `--log DOSYA` | kayıt dosyası |
| `-v` | her değiştirilen paketi kaydet |
| `--install` / `--uninstall` | hizmet kur / kaldır |
| `--stop` | konsolda çalışan örneği düzgünce durdur |

Konsolda denemek için yönetici olarak `safedpi.exe -v --domains ...` komutunu çalıştırın, Ctrl+C ile durdurun.

### Derleme
- Sürüm numarası `VERSION` dosyasındadır. Yayımlarken etiket `vX.Y.Z`, dosya adı `SafeDPI-X.Y.Z.msi` olmalıdır; uygulama içi güncelleme bunlara bakar.
- **Programlar:** Visual Studio 2022/2026 C++ araçlarıyla `build.cmd` dosyasını çalıştırın. Çıktılar `bin\safedpi.exe` (hizmet) ve `bin\safedpi-tray.exe` (tray simgesi) olur.
- **MSI:** `installer\build_msi.cmd` dosyasını çalıştırın. WiX 5 gerekir: `dotnet tool install --global wix --version 5.0.2`. Çıktı `bin\SafeDPI-x.y.z.msi` olur.
- `ndis\` klasörü [wiresock/ndisapi](https://github.com/wiresock/ndisapi) v3.6.2 kaynaklarıdır (MIT, `ndis\LICENSE`) ve programın içine statik olarak derlenir.
- WinpkFilter sürücüsü (`ndisrd`) NT KERNEL'e aittir ve SafeDPI'nin MIT lisansı kapsamında **değildir**; [kendi lisansı](https://www.ntkernel.com/windows-packet-filter/licensing/) geçerlidir. Bu depoda yer almaz, MSI derlenirken resmi paketten değiştirilmeden alınır.

### Notlar
- Koruma yazılımları (banka, anti-cheat, Sony'nin koruması) yüklü sürücüleri listeleyebilir. WinpkFilter bugün listelerde değil, ama ileride eklenmeyeceğinin garantisi yok.
- Yalnızca IPv4 işlenir, IPv6 trafiği olduğu gibi geçer.
- Sorumluluk kullanıcıdadır. Bulunduğunuz yerin yasalarına uyun.

---

## English

SafeDPI is a GoodbyeDPI-style DPI bypass that uses the **WinpkFilter (ndisrd) driver instead of WinDivert**.

**Why:** PS Remote Play 9.x for Windows ships a protector that deliberately kills the app when it sees a blacklisted driver or tool. **WinDivert**, which GoodbyeDPI and zapret use, is on that list (crash code `0xE0670929` in `%TEMP%\RemotePlayCrashInfo_*.txt`), and stopping the service is not enough because the driver stays loaded. WinpkFilter is not on the list, so SafeDPI and Remote Play 9.x can run side by side.

**What it does:**
- Splits the first TLS ClientHello segment at byte 2 and sends the pieces in reverse order.
- Answers DNS queries over encrypted DNS (DoH) from Cloudflare `1.1.1.1`. If that fails or takes longer than 0.7 s, the query goes to Yandex `77.88.8.8:1253` instead.
- With `--domains` it only touches the listed domains. When the SNI is not in the first segment, it matches on server IPs learned from DNS answers for those domains.
- Everything else is passed in the kernel by a static filter and never reaches user mode.

**Install:**
1. Stop and disable GoodbyeDPI/zapret.
2. Run `SafeDPI-x.y.z.msi` from Releases (Windows 10/11 x64). It installs the WinpkFilter driver if it is missing, the auto-start service, and a tray icon (green = on, grey = off) that turns it on and off without a UAC prompt. If you installed 1.0.1 or 1.0.2 with `SafeDPI-Setup.exe`, uninstall that first.

**Settings:** right-click the tray icon → *Ayarlar* to change scope, DNS, split position, fake ClientHello, order, HTTP and verbose logging. They apply at once without UAC. Scope limits only the ClientHello split; while DNS redirect is on, DNS queries for all sites go to the chosen server. The service accepts only this fixed set of values from `%ProgramData%\SafeDPI\config.ini`.

**Updates (1.3.0+):** the tray checks GitHub once a day (can be turned off) and shows one notification per new version. Choosing *… sürümüne güncelle* downloads the MSI, checks its SHA256 against GitHub's value and installs it after one UAC prompt. Nothing is installed unless you ask for it.

For a manual install, install WinpkFilter yourself and run `safedpi.exe --install [options]` as administrator.

**Build:** run `build.cmd` (MSVC). For the MSI, run `installer\build_msi.cmd` (WiX 5). Bundled [ndisapi](https://github.com/wiresock/ndisapi) v3.6.2 sources are MIT licensed. The WinpkFilter driver inside the MSI belongs to NT KERNEL and is covered by [its own license](https://www.ntkernel.com/windows-packet-filter/licensing/), not by SafeDPI's MIT license.

Use at your own risk and in line with your local laws.
