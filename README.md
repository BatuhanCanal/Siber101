# Siber101 — Göndermeden Gidenler

Bir veri mahremiyeti farkındalık demosu. Dinleyiciler sunumda bir QR kodu okutuyor ve
telefonlarında bir “fiş” açılıyor. Fişte, hiçbir izin vermeden ve hiçbir şeye
tıklamadan tarayıcılarının bir web sitesine neler söylediği yazıyor. Aynı anda
projeksiyondaki “Salonun Z raporu” ekranında salonun anonim toplamı canlı olarak
güncelleniyor.

Gazi Siber Güvenlik Araştırma ve Geliştirme Topluluğu'nun Siber101 sunumu için
hazırlandı.

<p align="center">
  <img src="docs/onay.png" width="260" alt="Onay ekranı">
  <img src="docs/fis.png" width="260" alt="Telefonda açılan fiş">
</p>
<p align="center">
  <img src="docs/ekran.png" width="480" alt="Projeksiyondaki Salonun Z raporu, 75 ziyaretle">
  <br><sub>Projeksiyon ekranı, gerçek verilerle: Siber101 sunumlarında, arkadaşlarımın verdiği eğitimlerde ve site açıkken kendiliğinden giren 75 kişi.</sub>
</p>

## İlk sunumdan

İlk sunumda QR kodunu 16 kişi okuttu:

- **16 kişinin 16'sı** çerez kullanılmadan, sadece tarayıcı parmak iziyle tek tek ayırt edilebildi.
- **16 kişinin hiçbirinde** reklam engelleyici yoktu.
- Kutuya bir şey yazan 3 kişiden sadece 1'i gönder'e bastı. Diğerlerinin yazdıkları da sayfa tarafından harf harf görüldü.
- 8 telefonun hareket sensörleri izin istenmeden okundu.

## Onay

Sayfa açıldığında önce bir onay kutusu çıkar. Butona basılana kadar hiçbir şey
ölçülmez, tarayıcıya hiçbir şey yazılmaz ve sunucuya istek gitmez. Onaydan sonra
fişin başında şu not görünür: sayfayı açmak bile IP adresini ve tarayıcı bilgisini
sunucuya ulaştırmaya yetti. Gerçek siteler onay beklemeden toplamaya başlar; bu
demo bekler.

## Fişte neler var?

| Bölüm | Ne gösteriyor | Gerçek hayatta kim kullanıyor |
|---|---|---|
| Cihaz bilgileri | Marka/model, işletim sistemi, ekran, dil, saat dilimi, pil, grafik çipi, operatör, şehir | Her web sitesi, analitik araçları |
| Parmak izi | Bu bilgilerin ve bir canvas çiziminin SHA-256 özeti. Çerez olmadan da kişiyi ayırt eder | Reklam ağları, dolandırıcılık tespiti |
| Tahmini profil | Cihaza, saate ve pile bakarak çıkarılan reklam profili (ör. “premium cihaz”) | Orbitz, Uber gibi fiyatlandırma örnekleri |
| Reklam engelleyici | Gerçek EasyList kurallarıyla engelleyici tespiti | Reklam engelleyici duvarı gösteren siteler |
| Hareket sensörleri | Android'de izin istemeden okunan ivmeölçer ve jiroskop | Reklam ve analitik betikleri |
| “Yazdın ama göndermedin” | Gönderilmeyen bir kutuya yazılanların ve silinenlerin harf harf zaman çizelgesi | Form analitiği araçları |
| Oturum kaydı | Sayfadaki dokunma, kaydırma ve yazma hareketlerinin video gibi tekrar oynatılması | Hotjar, Microsoft Clarity, Yandex Metrica |

`#detay` ile açılırsa (`/#detay`) parmak izinin hangi parçasının değiştiği tek tek
görülebilir. Gizli sekmede parmak izinin değişip değişmediğini denemek için kullanışlı.

## Hangi veri nereye gidiyor?

Projenin amacı veri toplamanın ne kadar kolay olduğunu göstermek. Demonun kendisi ise
mümkün olduğunca az veri işleyecek şekilde tasarlandı:

- **Telefonda kalanlar:** Yazılan metin, dokunuşlar, oturum kaydı ve sensör
  değerleri sunucuya hiç gönderilmez. Bunların hepsi sadece kişinin kendi ekranında
  gösterilir.
- **Sunucuya gidenler:** Marka, işletim sistemi, pil seviyesi, koyu tema ve parmak
  izinin 16 karakterlik özeti. Ayrıca “yazdı mı, sildi mi, sensör okundu mu” gibi
  evet/hayır olayları. Sunucu bunları kişi bazında saklamaz, sadece sayaçlara ekler.
- **Üçüncü taraflar:** Operatör bilgisi için IP adresi
  [ipinfo.io](https://ipinfo.io)'ya sorulur. Şehir, Cloudflare'in ziyaretçi konumu
  başlıklarından alınır.
- **Saklama:** Her şey sadece bellekte tutulur. Diske yazılmaz ve istek logu
  tutulmaz. `/api/reset` ile ya da servis kapanınca hepsi silinir.
- **Büyük ekran:** `/ekran` sadece toplamları gösterir: kaç Android, kaç farklı
  parmak izi, hangi operatör, vb.

## Güvenlik

Sunucu herkese açık olarak çalıştığı için şu önlemler alındı:

- Sadece Python standart kütüphanesi kullanılır, dış bağımlılık yoktur.
- Satır içi betik ve stillerden otomatik üretilen hash tabanlı **Content-Security-Policy**.
  Ayrıca COOP, CORP, HSTS, `X-Frame-Options` ve `Permissions-Policy` başlıkları.
- CSRF koruması: POST istekleri sadece `application/json` ve aynı siteden
  (`Sec-Fetch-Site`) kabul edilir.
- IP başına token bucket ile istek sınırlama. Sıfırlama denemeleri ayrıca sınırlıdır.
  Ziyaretçi sayısı, önbellek boyutu ve eş zamanlı bağlantı sayısı için üst sınırlar.
- Gelen verilerin hepsi beyaz listeyle doğrulanır: işletim sistemi, marka, 81 il
  listesi, operatör adı temizleme.
- Proxy başlıklarına (`CF-Connecting-IP` vb.) sadece yerel bağlantıdan gelince güvenilir.
- Sıfırlama anahtarı sabit zamanlı karşılaştırılır (`hmac.compare_digest`).
- systemd sertleştirmesi: `DynamicUser`, boş yetki kümesi, `ProtectSystem=strict`,
  sistem çağrısı filtresi, bellek sınırı. `systemd-analyze security` puanı: 1.2.

## Çalıştırma

```bash
python3 app.py
# fiş:        http://127.0.0.1:8765/
# büyük ekran: http://127.0.0.1:8765/ekran
```

Ortam değişkenleri:

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `HOST` | `127.0.0.1` | Dinlenecek adres |
| `PORT` | `8765` | Dinlenecek port |
| `RESET_TOKEN` | boş | `/api/reset` için anahtar. Boşsa sıfırlama kapalıdır |
| `IPINFO_TOKEN` | boş | İsteğe bağlı ipinfo Lite anahtarı |

Telefonda denemek için `HOST=0.0.0.0` ile çalıştırıp aynı ağdan bilgisayarın IP
adresine bağlanılabilir. Hareket sensörleri ve bazı API'ler sadece HTTPS'te
çalışır, bu yüzden tam deneyim için bir tünel (ör. Cloudflare Tunnel) gerekir.

### Sunucuda

`siber101.service` örnek bir systemd birimidir. Dosyalar `/opt/siber101` altına
konur, anahtarlar sadece root'un okuyabildiği `/etc/siber101.env` dosyasına yazılır:

```bash
sudo install -m 600 /dev/null /etc/siber101.env
echo "RESET_TOKEN=$(openssl rand -hex 24)" | sudo tee /etc/siber101.env >/dev/null
sudo cp siber101.service /etc/systemd/system/
sudo systemctl enable --now siber101
```

Sayaçları sıfırlamak için:

```bash
curl -s -X POST -H "X-Reset-Token: $(sudo grep -oP '^RESET_TOKEN=\K.*' /etc/siber101.env)" \
  http://127.0.0.1:8765/api/reset
```

`qr.svg` kendi alan adınla yeniden üretilmelidir.

## Lisans

[MIT](LICENSE)
