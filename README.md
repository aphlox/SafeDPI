# SafeDPI

Windows için DPI aşma aracı. Discord gibi engellenen sitelere erişimi açar, PS Remote Play 9.x ile birlikte çalışır. VPN ya da proxy değildir: oyun trafiğinize dokunmaz.

**[⬇ Son sürümü indir](https://github.com/aphlox/SafeDPI/releases/latest)** · Windows 10/11, 64 bit

**[Türkçe](#türkçe) | [English](#english)**

---

## Türkçe

### Kurulum
1. Başka bir DPI aşma aracı kullanıyorsanız durdurun ve otomatik başlamasını kapatın. İkisi aynı anda çalışmamalı.
2. [Son sürümden](https://github.com/aphlox/SafeDPI/releases/latest) **`SafeDPI-x.y.z.msi`** dosyasını indirip çalıştırın.

Hepsi bu kadar. Gereken ağ sürücüsü dosyanın içindedir, ayrıca bir şey kurmanız gerekmez. SafeDPI hemen çalışmaya başlar ve bilgisayarla birlikte açılır. Dosya imzalı olmadığı için Windows SmartScreen uyarı gösterebilir.

**Kaldırmak için:** Ayarlar → Uygulamalar → SafeDPI. Sürücüyü SafeDPI kurduysa o da kaldırılır.

### Kullanım
Saatin yanındaki simge SafeDPI'nin durumunu gösterir: **yeşil açık, gri kapalı**.

- **Açıp kapatmak:** Simgeye çift tıklayın ya da sağ tık menüsünü kullanın. Yönetici onayı istemez.
- **Kapatmak geçicidir:** Oturumu bir sonraki açışınızda SafeDPI yeniden açılır.
- **Simgeyi kapatmak** SafeDPI'yi kapatmaz, yalnızca simgeyi gizler.

### Ayarlar
Simgeye sağ tıklayın → **Ayarlar**. Değişiklik hemen uygulanır. Emin değilseniz varsayılanları değiştirmeyin; **Varsayılanlara dön** hepsini geri alır.

| Ayar | Seçenekler |
|---|---|
| Kapsam | **yalnızca Discord**, tüm HTTPS siteleri |
| DNS yönlendirme | **Cloudflare `1.1.1.1`, şifreli**; Yandex `77.88.8.8:1253`; OpenDNS `208.67.222.222:443`; kapalı |
| Bölme konumu | 1, **2**, 3, 5. bayt |
| Sahte ClientHello | **kapalı**, düşük TTL, hatalı sıra numarası |
| Parçaları ters sırada gönder | **açık** |
| HTTP (port 80) isteklerini de böl | **kapalı** |
| Ayrıntılı kayıt | **kapalı** |
| Güncellemeleri günde bir denetle | **açık** |

Kalın yazılanlar varsayılandır. **Kapsam yalnızca bağlantı bölmeyi sınırlar:** DNS yönlendirme açıkken bütün sitelerin DNS sorguları seçilen sunucuya gider.

### Güncelleme
SafeDPI günde bir yeni sürüm olup olmadığına bakar ve varsa bir kez bildirir. Kurmak için menüden **… sürümüne güncelle** deyip yönetici onayını verin. İndirilen dosya GitHub'ın verdiği SHA256 özetiyle doğrulanır, ayarlarınız korunur. Siz istemeden hiçbir şey kurulmaz.

1.3.0'dan eski bir sürüm kullanıyorsanız son MSI'yi bir kez elle indirip kurun. 1.0.x'i `SafeDPI-Setup.exe` ile kurduysanız önce onu kaldırın.

### Sık sorulanlar

**SafeDPI kapalıyken site tarayıcıda yine açılıyor, neden?**
Chrome ve Brave gibi tarayıcılar kendi şifreli DNS'leriyle engeli bazen kendileri aşabiliyor. SafeDPI'nin çalıştığını PowerShell'de şu komutla deneyin. Engelli bir hatta açıkken `200`, kapalıyken `000` görmelisiniz:

```powershell
curl.exe -s -o NUL -w "%{http_code}\n" -m 10 https://discord.com/api/v9/gateway
```

**SafeDPI'yi sonradan açtım, Discord "Starting..." ekranında bekliyor.**
Yaklaşık bir dakika bekleyin ya da Discord'u tamamen kapatıp yeniden açın.

**Oyunlarda gecikme yapar mı?**
Oyun trafiği başka bir sunucuya yönlendirilmez ve SafeDPI'ye uğramaz. Yalnızca DNS sorguları yönlendirilir. DNS sunucusu değişince bazı siteler daha uzak bir sunucudan açılabilir; yavaşlık fark ederseniz DNS ayarını değiştirip deneyin.

**Çalışmıyorsa ne yapmalıyım?**
Önce kapsamı ve DNS ayarını denetleyin, sonra bölme konumunu ya da sahte ClientHello seçeneğini değiştirip deneyin. Menüdeki **Kayıt dosyasını aç** nedeni gösterebilir (`C:\ProgramData\SafeDPI\safedpi.log`).

### PS Remote Play ile neden çalışıyor?
PS Remote Play 9.x, bilgisayarda yasaklı bir sürücü görürse kendini kapatır. Belirti: açıldıktan birkaç saniye sonra çökme ve `%TEMP%\RemotePlayCrashInfo_*.txt` dosyasında `0xE06709xx` kodu. Benzer araçların çoğunun kullandığı **WinDivert** sürücüsü bu listededir (`0xE0670929`). SafeDPI onun yerine listede olmayan [WinpkFilter](https://github.com/wiresock/ndisapi) sürücüsünü kullanır.

### Nasıl çalışır
- **TLS (TCP 443):** Bağlantının ilk paketini (ClientHello) 2. bayttan böler ve parçaları ters sırada gönderir. Böylece engelleme sistemi site adını okuyamaz.
- **DNS (UDP 53):** Sorguları `1.1.1.1` sunucusuna şifreli (DoH) gönderir, sağlayıcı cevabı değiştiremez. 0,7 saniyede cevap gelmezse sorgu yedek olarak Yandex'e gider.
- **Alan adı seçimi:** Site adı ilk pakette görünmüyorsa sunucu, DNS cevaplarından öğrenilen IP adresiyle tanınır.
- **Diğer her şey** sürücünün çekirdekteki filtresinden doğrudan geçer.

### Bilinmesi gerekenler
- Yalnızca IPv4 işlenir, IPv6 trafiği olduğu gibi geçer.
- Banka, anti-cheat ve benzeri koruma yazılımları yüklü sürücüleri denetleyebilir. WinpkFilter'ın ileride bir listeye eklenmeyeceğinin garantisi yoktur.
- Sorumluluk kullanıcıdadır. Bulunduğunuz yerin yasalarına uyun.

<details>
<summary><b>İleri düzey: komut satırı ve elle kurulum</b></summary>

Konsolda denemek için yönetici olarak `safedpi.exe -v --domains discord.com` çalıştırın, Ctrl+C ile durdurun. Önce tray menüsünden SafeDPI'yi kapatın.

| Seçenek | Açıklama |
|---|---|
| `--split N` | bölme konumu, bayt (varsayılan 2, 0 = bölme yok) |
| `--no-reverse` | parçaları normal sırada gönder |
| `--fake none\|ttl\|badseq` | sahte ClientHello (varsayılan none) |
| `--fake-ttl N` | `--fake ttl` için sabit TTL (0 = otomatik) |
| `--http` | port 80 HTTP isteklerini de böl |
| `--no-dns` | DNS yönlendirme kapalı |
| `--dns IP:PORT` | şifreli 1.1.1.1 yerine bu düz DNS sunucusu (ör. 77.88.8.8:1253) |
| `--domains a,b,c` | yalnızca bu alan adları (verilmezse bütün HTTPS) |
| `--log DOSYA` | kayıt dosyası |
| `-v` | her değiştirilen paketi kaydet |
| `--install` / `--uninstall` | hizmeti kur / kaldır |
| `--stop` | konsolda çalışan örneği düzgünce durdur |

**MSI olmadan kurulum:** [WinpkFilter'ı](https://github.com/wiresock/ndisapi/releases) ayrıca kurun, sonra yönetici olarak `safedpi.exe --install --domains discord.com,discord.gg,... --log C:\ProgramData\SafeDPI\safedpi.log` çalıştırın.

Tray ayarları `C:\ProgramData\SafeDPI\config.ini` dosyasında durur ve hizmetin komut satırı değerlerinin önüne geçer. Hizmet bu dosyadan yalnızca ayarlar tablosundaki değerleri kabul eder.
</details>

<details>
<summary><b>Geliştiriciler: derleme ve yayımlama</b></summary>

- **Programlar:** Visual Studio 2022/2026 C++ araçlarıyla `build.cmd`. Çıktılar `bin\safedpi.exe` (hizmet) ve `bin\safedpi-tray.exe` (simge).
- **MSI:** `installer\build_msi.cmd`. WiX 5 gerekir: `dotnet tool install --global wix --version 5.0.2`. Çıktı `bin\SafeDPI-x.y.z.msi`.
- **Yayımlama:** Sürüm numarası `VERSION` dosyasındadır. Etiket `vX.Y.Z`, dosya adı `SafeDPI-X.Y.Z.msi` olmalıdır; uygulama içi güncelleme bunlara bakar.
</details>

### Lisans
SafeDPI MIT lisanslıdır. `ndis\` klasörü [wiresock/ndisapi](https://github.com/wiresock/ndisapi) v3.6.2 kaynaklarıdır (MIT, `ndis\LICENSE`). MSI'nin içindeki WinpkFilter sürücüsü (`ndisrd`) NT KERNEL'e aittir ve MIT kapsamında **değildir**; [kendi lisansı](https://www.ntkernel.com/windows-packet-filter/licensing/) geçerlidir. Sürücü bu depoda yer almaz, MSI derlenirken resmi paketten değiştirilmeden alınır.

---

## English

SafeDPI is a DPI bypass for Windows. It restores access to blocked sites such as Discord and works alongside PS Remote Play 9.x. It is not a VPN or proxy and does not touch game traffic.

### Install
1. Stop and disable any other DPI bypass tool.
2. Download **`SafeDPI-x.y.z.msi`** from the [latest release](https://github.com/aphlox/SafeDPI/releases/latest) and run it (Windows 10/11 x64).

The network driver is included. SafeDPI starts right away and with Windows. The file is not code-signed, so SmartScreen may show a warning. Uninstall from Settings → Apps; the driver is removed too if SafeDPI installed it.

### Use
The tray icon is green when SafeDPI is on and grey when it is off. Double-click it to switch, no UAC prompt. Turning it off lasts until the next sign-in. The menu is in Turkish:

| Menu (*Ayarlar* = Settings) | Options, default in bold |
|---|---|
| *Kapsam* (scope) | **Discord only**, all HTTPS sites |
| *DNS yönlendirme* (DNS redirect) | **Cloudflare `1.1.1.1`, encrypted**; Yandex; OpenDNS; off |
| *Bölme konumu* (split position) | byte 1, **2**, 3, 5 |
| *Sahte ClientHello* (fake ClientHello) | **off**, low TTL, bad sequence number |
| *Parçaları ters sırada gönder* (reverse order) | **on** |
| *HTTP (port 80) isteklerini de böl* (split HTTP too) | **off** |
| *Ayrıntılı kayıt* (verbose log) | **off** |
| *Güncellemeleri günde bir denetle* (daily update check) | **on** |

Scope limits only the ClientHello split. While DNS redirect is on, DNS queries for all sites go to the chosen server.

### Updates
SafeDPI checks GitHub once a day and shows one notification per new version. *… sürümüne güncelle* downloads the MSI, checks its SHA256 and installs it after one UAC prompt. Nothing is installed unless you ask. Versions before 1.3.0 need one manual install; if you used `SafeDPI-Setup.exe` (1.0.x), uninstall that first.

### Good to know
- **Sites may open in a browser even with SafeDPI off.** Chrome and Brave use their own encrypted DNS and can sometimes get past the block themselves. Test with `curl.exe` instead, as shown in the Turkish section.
- **Why it works with PS Remote Play 9.x:** Remote Play closes itself when it finds a blacklisted driver. **WinDivert**, which most similar tools use, is on that list (`0xE0670929`). SafeDPI uses [WinpkFilter](https://github.com/wiresock/ndisapi), which is not.
- Only IPv4 is handled. Protection software may start to object to WinpkFilter in the future.

### How it works
- Splits the first TLS ClientHello segment at byte 2 and sends the pieces in reverse order.
- Answers DNS queries over DoH from `1.1.1.1`. Without an answer in 0.7 s, the query goes to Yandex `77.88.8.8:1253`.
- Passes everything else through a filter in the kernel.

### Build and licence
Run `build.cmd` (MSVC), then `installer\build_msi.cmd` (WiX 5) for the MSI. SafeDPI and the bundled [ndisapi](https://github.com/wiresock/ndisapi) v3.6.2 sources are MIT licensed. The WinpkFilter driver inside the MSI belongs to NT KERNEL and is covered by [its own licence](https://www.ntkernel.com/windows-packet-filter/licensing/).

Use at your own risk and in line with your local laws.
