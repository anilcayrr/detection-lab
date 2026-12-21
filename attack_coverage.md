# MITRE ATT&CK Kapsama Tablosu

Bu sayfa, `detection-lab` reposunun hangi ATT&CK tekniklerini tespit ettiğini ve nerede boşluk olduğunu gösterir. Yeni bir dedektör veya kural eklediğinde bu tabloyu da güncelle.

Durum: **Hazır** = kod, test ve örnek veri var. **Planlandı** = henüz yazılmadı.

## Kapsanan teknikler

| Taktik | Teknik | Tespit | Log kaynağı | Sigma kuralı | Test | Durum |
|---|---|---|---|---|---|---|
| Credential Access | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | `detectors/ssh_bruteforce_detector.py` | Linux `auth.log` (sshd) | `ssh_failed_password.yml`, `ssh_bruteforce_correlation.yml` | `test_ssh_bruteforce.py` | Hazır |
| Credential Access | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | `detectors/windows_failed_logon.py` | Windows Security 4625 | `win_failed_logon.yml`, `win_bruteforce_correlation.yml` | `test_windows_failed_logon.py` | Hazır |
| Credential Access | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | `detectors/windows_failed_logon.py` | Windows Security 4625 | `win_bruteforce_correlation.yml` (value_count) | `test_windows_failed_logon.py` | Hazır |

## Boşluklar ve yol haritası

| Taktik | Teknik | Planlanan tespit | Log kaynağı | Durum |
|---|---|---|---|---|
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) Command and Scripting Interpreter | Şüpheli komut satırı (ör. kodlanmış PowerShell) | Windows 4688 / Sysmon 1 | Planlandı |
| Initial Access | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | Başarısız girişlerin ardından gelen başarılı giriş | Windows 4624 + 4625, auth.log | Planlandı |
| Credential Access | [T1110.002](https://attack.mitre.org/techniques/T1110/002/) Password Cracking | Kapsam dışı (çevrimdışı teknik, log üretmez) | - | Kapsam dışı |

## Tespit mantığı ve bilinen sınırlamalar

| Tespit | Mantık | Yanlış pozitif riski | Yanlış negatif riski |
|---|---|---|---|
| SSH brute force | Aynı IP'den pencere içinde N başarısız giriş | NAT arkasındaki ortak IP, hatalı otomasyon | Yavaş ve dağıtık (çok IP'li) saldırılar |
| Windows password guessing | Aynı IP'den pencere içinde N başarısız 4625 | Eski kimlik bilgisiyle çalışan servisler | Eşiğin altında kalan düşük hızlı denemeler |
| Windows password spraying | Aynı IP'den pencere içinde N farklı hesaba başarısız giriş | Güvenlik ekibinin tarayıcıları | Tek denemeyi saatlere yayan sprey saldırıları |

Genel notlar:

- Eşik ve pencere değerleri örnek amaçlıdır, gerçek ortamda baz çizgiye göre ayarlanmalıdır.
- Sigma korelasyon kuralları, kaynak adres alanının (`src_ip`, `IpAddress`) log hattında ayrıştırılmış olmasını gerektirir.
- Tüm örnek veriler sentetiktir.

## Bu tabloyu güncelleme

1. Yeni dedektörü `detectors/`, testini `tests/`, örnek verisini `sample_logs/`, kuralını `sigma_rules/` altına ekle.
2. Teknik kimliğini [attack.mitre.org](https://attack.mitre.org) üzerinden doğrula.
3. Bu sayfaya satır ekle, README'deki kapsam tablosunu ve `docs/index.html` içindeki `COV` listesini güncelle.
