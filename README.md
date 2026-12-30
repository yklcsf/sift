# Sift

**Açılmayan siteler açılsın, gerisi olduğu gibi kalsın.**

<img src="assets/window.png" width="380" alt="Sift'in penceresi: açık durumda, altında bağlantı denetimi, siteler ve ayarlar">

Windows 11 için küçük bir bağlantı aracı. Bağlantısı yarıda kesildiği için açılmayan siteleri fark eder ve açılmalarını sağlar. Diğer sitelere, bankalara ve resmî sitelere dokunmaz.

VPN değildir: trafiğiniz başka bir sunucudan geçmez.

## Kurulum

1. [Son sürümü indirin](https://github.com/yklcsf/sift/releases/latest): `sift-27.2-setup.exe`
2. Dosyayı açın ve **Kur** düğmesine basın. Windows yönetici izni isteyebilir.

Program imzalı olmadığı için "Windows bilgisayarınızı korudu" uyarısı çıkabilir. **Ek bilgi → Yine de çalıştır** ile açılır.

Kaldırmak için: **Windows Ayarları → Uygulamalar → Yüklü uygulamalar → Sift**.

## Kullanım

Sift bilgisayarla birlikte başlar ve arka planda çalışır. Simgesi saatin yanındadır.

- Açılmayan bir siteyi kendisi fark eder. İlk seferinde sayfayı yenilemeniz gerekebilir, sonra hatırlar.
- Yine açılmayan bir sitenin adresini pencereden ekleyebilirsiniz.
- DNS sunucunuz şifreli bağlantıyı desteklemiyorsa Cloudflare kullanılır. İstemezseniz **Şifreli DNS** ayarını kapatın.
- **Bağlantı denetimi**, bir site açılmadığında sorunun sitede mi, bağlantınızda mı olduğunu anlamanıza yardım eder.
- Yeni sürüm çıkınca pencerede haber verir. Bunun için günde bir kez GitHub'dan son sürümün numarasına bakar, başka bilgi göndermez.
- Benzer programları Sift ile aynı anda çalıştırmayın.

## Derleme

Rust ve Visual Studio Derleme Araçları gerekir. [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) arşivini `third_party` klasörüne açın, sonra:

```powershell
.\build.ps1
```

## Lisans

[MIT](LICENSE). Kullanılan bileşenlerin lisansları: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
