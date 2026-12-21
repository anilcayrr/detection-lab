# detection-lab

MITRE ATT&CK tekniklerine eşlenmiş, Python ile yazılmış log tabanlı tespit araçları koleksiyonu.

> Bu repodaki tüm örnek loglar sentetiktir. Gerçek kurum verisi içermez.

## Amaç

SOC analistlerinin günlük işinde karşılaştığı saldırı davranışlarını loglardan tespit eden, küçük, anlaşılır ve test edilebilir dedektörler geliştirmek. Her dedektör bir ATT&CK tekniğine eşlenir ve nasıl çalıştığı belgelenir.

## Kapsam (ATT&CK Coverage)

| Dedektör | Taktik | Teknik | Log kaynağı | Durum |
|---|---|---|---|---|
| `ssh_bruteforce_detector.py` | Credential Access | T1110 Brute Force | Linux auth.log | Hazır |
| `windows_failed_logon.py` | Credential Access | T1110 Brute Force | Windows Event 4625 | Planlandı |
| `suspicious_process_creation.py` | Execution | T1059 Command and Scripting Interpreter | Windows Event 4688 | Planlandı |

## Nasıl çalışır?

Örnek: SSH brute force dedektörü auth.log içindeki başarısız girişleri okur, kaynak IP başına kayan zaman penceresinde sayar ve eşik aşıldığında uyarı üretir.

```
python detectors/ssh_bruteforce_detector.py sample_logs/auth.log --threshold 5 --window 60
```

Örnek çıktı:

```
[ALERT] 203.0.113.5 | T1110 Brute Force (Credential Access) | 7 failures in 60s | users: admin, root, test
```

(Buraya kendi çalıştırdığın çıktının ekran görüntüsünü ekle.)

## Kurulum

```
git clone https://github.com/<kullanici-adin>/detection-lab.git
cd detection-lab
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Testler

```
pytest tests/
```

## Tasarım kararları ve sınırlamalar

- Eşik ve pencere değerleri ortama göre ayarlanmalıdır, varsayılanlar örnek amaçlıdır.
- Yanlış pozitifler: NAT arkasındaki ortak IP'ler veya şifresini sık yanlış giren kullanıcılar uyarı tetikleyebilir.
- Yanlış negatifler: Yavaş ve dağıtık (düşük hızlı, çok IP'li) saldırılar bu basit yöntemle yakalanmaz.

## Yol haritası

- [ ] Windows Event ID 4625 ve 4688 dedektörleri
- [ ] Aynı tespitlerin Sigma kuralı olarak yazılması
- [ ] Sentetik log üreteci
- [ ] Uyarıların JSON olarak dışa aktarılması

## Kaynaklar

- [MITRE ATT&CK](https://attack.mitre.org)
- [Sigma Rules](https://github.com/SigmaHQ/sigma)

## Lisans

MIT
