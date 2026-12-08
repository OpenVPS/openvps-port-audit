# openvps-port-audit

أداة صغيرة تعرض كل البورتات اللي السيرفر سامع عليها، وتقول لك أنهي واحد منها مفتوح للإنترنت فعلاً. بتقرا `/proc/net/tcp` و`/proc/net/tcp6`، ولو مش متاحين بترجع لـ `ss -ltn`. بايثون 3 بدون مكتبات.

Lists every listening port on the server and flags the ones exposed to the internet. It reads `/proc/net/tcp` and `/proc/net/tcp6`, and falls back to `ss -ltn` when `/proc` is not readable. Pure Python 3, no dependencies.

البورت اللي سامع على `0.0.0.0` أو `::` أو على IP مش loopback بيتحسب **عام**. لو فيه بورت عام مش في قائمة `--allow`، الأداة بترجع كود خروج 1، فتقدر تحطها في cron بعد أي تغيير في الفايروول أو الخدمات.

A socket bound to `0.0.0.0`, `::`, or a non-loopback address counts as **public**. Any public port that is not in `--allow` makes the tool exit 1, so it works as a check after firewall or service changes.

## التثبيت / Install

```bash
git clone https://github.com/OpenVPS/openvps-port-audit.git
cd openvps-port-audit
```

## الاستخدام / Usage

```bash
# اعرض كل البورتات العامة وقارنها بالمسموح
python3 port_audit.py --allow 22,80,443

# اعرض حتى اللي على loopback
python3 port_audit.py --allow 22,80,443 --all

# نتيجة JSON للربط مع نظام مراقبة
python3 port_audit.py --allow 22,80,443 --json
```

- `--allow`: البورتات اللي مسموح تكون عامة، مفصولة بفواصل / public ports you expect, comma separated.
- `--all`: يعرض sockets الـ loopback كمان (افتراضي بيخفيها) / also list loopback sockets.
- `--json`: يطبع JSON / print JSON.

المخرجات / Output:

```
port-audit: 3 listening socket(s) from /proc/net/tcp
PUBLIC   0.0.0.0:22              ssh
PUBLIC   0.0.0.0:443             https
PUBLIC   0.0.0.0:6379            redis      redis-server(812)
UNEXPECTED public port(s): 6379
RESULT  PROBLEM
```

كل سطر فيه العنوان والبورت، واسم الخدمة المعروف للبورت، واسم العملية اللي ماسكة الـ socket لو كان عندك صلاحية تقرا `/proc/<pid>/fd`.

Each line shows the address and port, the well-known service name, and the process holding the socket when you have permission to read `/proc/<pid>/fd`.

أكواد الخروج / Exit codes:

- `0`: مفيش بورت عام غير اللي في `--allow` / nothing unexpected is public.
- `1`: فيه بورت عام مش متوقع / an unexpected public port.
- `2`: وسائط غلط أو مش قادر يقرا sockets / bad arguments or unreadable socket tables.

## كل يوم بـ cron / Daily cron

```bash
0 7 * * * python3 /opt/openvps-port-audit/port_audit.py --allow 22,80,443 || echo "unexpected open port" | mail -s "port audit" you@example.com
```

## ملحوظة / Note

الأداة بتقرا حالة اللحظة بس. لو عايز تعرف البورت مفتوح من برّه فعلاً، لازم تختبره من جهاز تاني. اسم العملية بيظهر بس لو المستخدم اللي بيشغّل الأداة عنده صلاحية على `/proc` بتاعها، وغالبًا محتاج تشغلها بـ root عشان تشوف كل حاجة.

The tool reports the local state only. To prove a port is reachable from outside, test it from another machine. Process names show up only when the user running the tool can read that process's `/proc` entries, so run it as root to see everything.

## الترخيص / License

MIT
