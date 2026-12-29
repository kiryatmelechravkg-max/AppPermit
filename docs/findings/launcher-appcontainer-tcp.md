# בדיקת TCP מתוך AppContainer באמצעות ה-Launcher החדש

תאריך: 2026-12-29. מצב: מחקר ובדיקות בלבד. אין דרייבר, אין שינוי במדיניות אבטחה גלובלית, אין שינוי בארכיטקטורת המוצר.
גולמי הראיות: `docs/findings/launcher-tcp/<os>/` (`launcher-tcp.txt` = שורה לכל בדיקה, `attempts.json` = כל הניסיונות, `raw/` = פלט כל תהליך, תשובות ה-Launcher, וקבצי הלכידה של WFP).

## 1. מסקנה בקצרה

- **ה-Launcher מסוגל להפעיל תוכנית בתוך AppContainer, בהקשר המשתמש האינטראקטיבי, ותוכנית כזו מבצעת TCP אמיתי**, בתנאים שמפורטים בסעיף 8. הוכח על Windows Server 2022 ו-2025 בצורה זהה.
- **חיבור חיצוני (IPv4) עובד רק עם היכולת `internetClient`.** בלעדיה החיבור נחסם (שגיאה 10013, חסימה של Windows עצמו, "UWP Default Outbound Block Rule"). עם `privateNetworkClientServer` בלבד הוא עדיין נחסם.
- **חיבורים מקומיים (loopback, כתובת IP של המחשב עצמו) מתוך AppContainer נחסמים בכל צירוף יכולות** בגלל בידוד loopback של Windows. לא הופעלה פטירת loopback (שינוי מערכת קבוע), ולכן זה לא נבדק מעבר לזה.
- **כלל החסימה של AppPermit אכן נאכף על תהליך שרץ ב-AppContainer** (וגם מחוץ לו), בהיקף של תוכנה + כתובת + פורט. ההוכחה: חסימה בפועל (10013), ולכידת WFP שבה אירוע ה-drop נושא את מזהה המסנן שלנו.
- **ממצא חשוב על ה-POC הישן:** הפקודה `hold-block` (שלב 3.3) יוצרת מסנן שמוגבל לכתובת `127.0.0.1` בלבד. מסנן כזה לא חוסם יעד חיצוני או כתובת IP של המחשב. זו תכונה של הכלי, לא של Windows. כדי לבדוק חסימה חיצונית הוספתי פקודת בדיקה חדשה (`hold-block-addr`, תוספת בלבד).
- **שילוב שלא נבדק:** כלל AppPermit על loopback בתוך AppContainer. הוא דורש פטירת loopback, ולכן NOT TESTED.

## 2. מה פורש כ-"Launcher החדש"

אין ברפו רכיב בשם Launcher מוגמר. פירשתי כך את השרשרת שהוכחה במחקר הקודם ושהורחבה כאן: משימה מתוזמנת תחת SYSTEM (כמו שירות) → תהליך Launcher בסשן המשתמש האינטראקטיבי (נוצר עם `WTSQueryUserToken` + `CreateProcessAsUser`) → ה-Launcher יוצר את תהליך ה-AppContainer בעצמו עם `CreateProcessW` ו-`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`. הקוד: `tools/research/lt-start.ps1` (שלב SYSTEM) ו-`tools/research/lt-launcher.ps1` (ה-Launcher). אם הכוונה הייתה לרכיב אחר, יש לציין זאת.

הסיבה לשרשרת: יצירה ישירה מתוך שירות SYSTEM עם מאפיין AppContainer נכשלה קודם (שגיאה 2), ויצירה מתוך סשן המשתמש עובדת.

## 3. סביבת הבדיקה המדויקת

| פריט | ערך |
|---|---|
| ריצה | GitHub Actions, `windows-2022` (Server 2022 Datacenter, build 20348) ו-`windows-2025` (Server 2025 Datacenter, build 26100) |
| משתמש | `runneradmin` (חשבון מנהל, ממוצע, סשן 2 אינטראקטיבי, explorer רץ) |
| .NET | SDK 8.0.x; כלי הבדיקה פורסמו כ-self-contained single-file (win-x64) |
| AppContainer | פרופיל `mg.launcher.tcp`, SID `S-1-15-2-3460628542-…-954858694` (זהה בשתי המערכות) |
| שרתי בדיקה | `tests/NetServer` (קלט עצמאי: לוג קבלת חיבורים בצד השרת) על 127.0.0.1, ‎::1, 0.0.0.0 (פורטים דינמיים) |
| יעד חיצוני | 1.1.1.1:443 (ו-1.1.1.1:80 כפורט אחר), IPv6: 2606:4700:4700::1111:443 |
| WFP | `tools/MgWfp` (סשן דינמי, מסנן חסימה אחד בשכבת ALE_AUTH_CONNECT_V4), `netsh wfp capture`, `netsh wfp show filters/state` |

## 4. פקודות ותצורה

- Workflow: `.github/workflows/launcher-tcp.yml` (דחיפה לענף `research3/**`).
- בנייה: `dotnet build tools/MgWfp`; `dotnet publish` ל-`ProbeApp`, `NetServer`, `tools/research/TokenDump` (כלי חדש, קריאה בלבד, מדפיס את פרטי הטוקן).
- תזמור: `tools/research/launcher-tcp.ps1` (מתחיל ב-baseline, מסיים בבדיקות ניקוי S1–S9).
- יצירת תהליך AppContainer: `CreateProcessW`, דגלים `EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW`, מאפיין `0x20009`, מערך יכולות של `SID_AND_ATTRIBUTES` עם `attrs=4`. פלט נלכד דרך ידית stdout שה-Launcher פותח ומעביר בירושה.
- קבוצות יכולות שנבדקו: ללא; `internetClient` (S-1-15-3-1); `privateNetworkClientServer` (S-1-15-3-3); שתיהן יחד.
- לקוח TCP: `ProbeApp net connect --host H --port P --timeout-ms 4000` (מחזיר קוד שגיאה ונקודות קצה).
- חסימת AppPermit: `MgWfp hold-block-addr <exe> <ip> <port>` (חדש). מסנן דינמי יחיד על עותק `ProbeApp.exe` ב-`C:\mg-test-wfp-lt\blocked\`. עותק נוסף ב-`...\allowed\` משמש כתוכנית שלא צריכה להיחסם.
- שיוך סיבה: `netsh wfp capture start/stop` סביב כל שלב, חילוץ אירועי `CLASSIFY_DROP`, מיפוי מזהי מסננים לשמות לפי `netsh wfp show filters` בלתי תלוי.

## 5. תוצאות — Launcher וטוקן (זהה בשתי המערכות)

| # | בדיקה | תוצאה | ראיה |
|---|---|---|---|
| L0 | ה-Launcher הופעל מתוך משימת SYSTEM | PASS | `systemCaller=NT AUTHORITY\SYSTEM`, Launcher עלה בסשן 2 |
| L1 | ה-Launcher רץ כמשתמש האינטראקטיבי ולא כ-SYSTEM | PASS | בעלים `runneradmin`, סשן 2 = סשן explorer, `UserInteractive=True` |
| L2 | ה-Launcher יצר תהליך AppContainer | PASS | `ok`, קוד יציאה 0 |
| L3 | הטוקן הוא AppContainer עם ה-SID שלנו | PASS | `TokenIsAppContainer=1`, `TokenAppContainerSid` זהה לפרופיל; רמת תקינות Low (`S-1-16-4096`) |
| L4 | יכולות בטוקן = יכולות שהתבקשו | PASS | ללא → ריק; `internetClient` → `S-1-15-3-1`; שתיים → `S-1-15-3-1,S-1-15-3-3` |
| L5 | הקשר המשתמש | PASS | `userSid` = SID של `runneradmin` (לא S-1-5-18), טוקן בסשן 2 |
| L6 | שרשרת אב | PASS | `parentPid` של התהליך = pid של ה-Launcher (יצירה ישירה) |
| L7 | בקרה: תהליך רגיל | INFO | לא AppContainer, תקינות High, אותו משתמש וסשן |

הערה על רשומה אחת בטוקן: `TokenElevation=1` בתהליך ה-AppContainer. לא חקרתי למה (ייתכן שהטוקן נגזר מטוקן המנהל המורם; לא נבדק). ברמת התקינות Low התהליך מוגבל בכל זאת, אבל ההשלכה על הגבלות המוצר לא נבדקה.

## 6. תוצאות TCP (זהה בשתי המערכות; מספרים: שרת 2022 / 2025 כשיש הבדל)

כל יעד נבדק קודם מחוץ ל-AppContainer (בקרה). כל התוצאות שלהלן לגבי IPv4 אלא אם צוין.

| יעד | בקרה (מחוץ ל-AC) | AC ללא יכולות | AC + internetClient | AC + privateNetwork | AC + שתיהן |
|---|---|---|---|---|---|
| 127.0.0.1 (שרת מקומי) | מתחבר, השרת רשם חיבור | נכשל: timeout 4 ש', השרת לא ראה כלום | נכשל: timeout | נכשל: timeout | נכשל: timeout |
| ::1 | מתחבר | נכשל: timeout | נכשל: timeout | נכשל: timeout | נכשל: timeout |
| IP של המחשב (10.x) | מתחבר | נכשל: timeout | נכשל: timeout | נכשל: timeout | נכשל: timeout |
| 1.1.1.1:443 | מתחבר (~1.0 ש') | **נכשל 10013 (AccessDenied)** | **מתחבר (~1.0 ש')** | נכשל 10013 | מתחבר |
| IPv6 חיצוני | נכשל 10051 (אין ניתוב IPv6 ברנר) | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |

**שיוך הסיבה לכל כשל (לפי לכידת WFP, לא לפי ניחוש):**

- חיבור חיצוני בלי `internetClient` (10013): אירוע drop בשכבת ALE_AUTH_CONNECT, ה-Filter הסופי `UWP Default Outbound Block Rule` (BLOCK). זה בידוד היכולות של AppContainer, לא WFP של AppPermit.
- loopback וכתובת IP של המחשב (timeout): אירוע drop בשכבת ALE_AUTH_RECV_ACCEPT עם `filterOrigin=AppContainer Loopback`; בין מסנני ה-BLOCK: `AppContainerLoopback` ו-`Query User`. זה בידוד loopback. החיבור לא מגיע לשרת (`srvAcceptDelta=0`), ולכן שגיאת `Timeout` היא השגיאה בצד הלקוח ולא 10013.
- IPv6 חיצוני: `NetworkUnreachable` (10051) גם מחוץ ל-AC, כלומר מגבלת הרשת של הרנר ולא AppContainer.

הוכחת TCP אמיתי: חיבור 1.1.1.1:443 מתוך AC עם `internetClient` החזיר `success=true` עם נקודות קצה אמיתיות (`local 10.1.x.x:5xxxx → remote 1.1.1.1:443`). **מגבלה:** ליעד החיצוני אין לוג צד-שרת. ההוכחה היא לחיצת ידיים שהושלמה בצד הלקוח, ו-AC ללא יכולות נחסם על אותו יעד באותה הרצה.

פטירת loopback (`CheckNetIsolation LoopbackExempt`): **NOT TESTED בכוונה**. זה שינוי מערכת קבוע (כלל 4). לכן לא ידוע אם AC עם פטירה היה מגיע לשרת המקומי.

## 7. תוצאות WFP וייצוב (זהה בשתי המערכות)

כלל AppPermit: חסימת `blocked\ProbeApp.exe` ל-1.1.1.1:443 (מסנן יחיד). בקרה מקבילה: `allowed\ProbeApp.exe` וגם פורט אחר (1.1.1.1:80).

| # | בדיקה | תוצאה | ראיה |
|---|---|---|---|
| W0 | לפני הכלל: כל העותקים והפורטים מתחברים מתוך AC | PASS | |
| W1–2 | הכלל הותקן ומופיע במצב המנוע הבלתי תלוי | PASS | `filters_ours=1`, ספק ושכבת-משנה קיימים |
| W3 | עותק חסום בתוך AC נחסם | PASS | 10013 תוך ~15ms |
| W4 | שיוך: אירוע ה-drop נושא את מזהה המסנן שלנו | PASS | 2 אירועים, שניהם עם package SID של ה-AC; ברשימה גם `InternetClient Default Rule` (PERMIT) — כלומר היכולת אישרה והכלל שלנו חסם |
| W5 | אותו עותק מחוץ ל-AC נחסם | PASS | 10013 |
| W6 | עותק אחר בתוך AC לא מושפע (אין דליפה) | PASS | מתחבר |
| W7 | עותק אחר מחוץ ל-AC לא מושפע | PASS | מתחבר |
| W8–9 | העותק החסום על פורט אחר מתחבר (בתוך AC ומחוצה לו) | PASS | |
| W10 | הרג תהליך האחזקה → הכלל נעלם | PASS | `filters_ours=0`, ספק ושכבת-משנה נעלמו (תצוגה בלתי תלויה) |
| W11 | העותק החסום מתחבר שוב אחרי הסרה | PASS | |
| X | בדיקות אבחון ל-`hold-block` המקורי (מחוץ ל-AC) | INFO | יעד חיצוני וכתובת IP של המחשב: **לא נחסמים**; 127.0.0.1: נחסם 10013. דמפ של המסנן מראה תנאי `IP_REMOTE_ADDRESS = 127.0.0.1` (`raw/x-dump-ext80.txt`) |
| W0-own4 | מחזור WFP מול כתובת IP של המחשב מתוך AC | NOT TESTED | AC לא מגיע אליה גם בלי כלל (בידוד loopback) |
| W12 | חסימת IPv6 | NOT TESTED | הכלי מתקין רק שכבת V4 |
| W13 | מסנן PERMIT מפורש | NOT TESTED | ה-POC יוצר רק חסימות; "הרשאה" נמדדה כהיעדר חסימה תואמת |

הערה על ההבדל מבדיקות קודמות: בלכידה, ה-`filterId` העליון באירוע הוא של שכבת ה-discard (`Default Outbound`, PERMIT). המסנן שחסם בפועל מופיע ברשימת ה-terminating filters של האירוע. סקריפט שמחפש רק את ה-`filterId` העליון ימצא אירוע ללא שיוך.

**יציבות וניקוי (S1–S9, PASS בשתי המערכות):** ה-Launcher נעצר נקי; אין אובייקטי AppPermit ב-WFP; אין סשן ETW של לכידה; רשימת פטורי loopback זהה; מספר כללי חומת האש זהה; המשימה המתוזמנת נמחקה; פרופיל ה-AppContainer נמחק (אין מיפוי ברישום); תיקיות הזמניות נמחקו; אין תהליכים שנשארו.

## 8. תנאים שבהם ה-Launcher מפעיל תוכנית AppContainer עם TCP

1. יצירת התהליך חייבת להתבצע מתוך סשן המשתמש (לא ישירות משירות SYSTEM).
2. חיבור חיצוני דורש `internetClient`. בלי יכולת — 10013.
3. תוכנית שצריכה לדבר עם שרת מקומי (loopback או IP של המחשב) לא תעבוד ב-AC בלי פטירת loopback. זה דורש שינוי מערכת קבוע לכל אפליקציה; מחוץ לגבולות המשימה, ולכן לא נבדק.
4. **הפעלה דרך `cmd.exe /c` בתוך ה-AC נכשלה** (אפילו `cmd /c ver`: "Access is denied.", קוד 1), בשתי המערכות. הפעלה ישירה של התוכנית עם ידית stdout בירושה, ללא `cmd.exe`, עובדת (גם עם `CREATE_NO_WINDOW` וגם עם `DETACHED_PROCESS`). סיבת הכשל של `cmd.exe` לא נחקרה; ייתכן שתוכניות שמפעילות תהליכי משנה דרך cmd ייפגעו. מחקר קודם הראה גם ש-`curl.exe` ו-`powershell.exe` בתוך ה-AC נכשלו באותה שגיאה בדרך הפעלה דרך cmd; לא נבדק שוב בהפעלה ישירה.
5. כללי AppPermit חייבים לכלול כתובת יעד אמיתית (או להשמיט את תנאי הכתובת). כלל שהוגבל ל-127.0.0.1 לא נוגע בתעבורה חיצונית.

## 9. מגבלות הסביבה (CI) ומה לא הוכח

- Windows Server בלבד, לא Windows 10/11 לקוח. מנהל מורם ב-VM זמני; לא התחברות אמיתית של משתמש רגיל (ה-Launcher הופעל על סשן שכבר קיים).
- Defender, AV ו-EDR לא פעילים/לא מייצגים; HVCI כבוי; Secure Boot כבוי.
- יעד חיצוני יחיד (1.1.1.1:443) ללא לוג צד-שרת; אין IPv6 חיצוני ברנר.
- כלל WFP הוא בסשן דינמי: מתנהג כ-fail-open כשהתהליך שיצר אותו מת (הוכח ב-W10). לא נבדקו כללים מתמידים בתוך AC, הפעלה מחדש של BFE, ואתחול.
- לא נבדקו: האזנה (שרת) מתוך AC (`internetClientServer`), יישומי GUI עם TCP, כמה AppContainers במקביל, ביצועים תחת עומס.
- הריצה הראשונה נתקעה בגלל `netsh wfp capture` (המשיך להחזיק את צינור הפלט) ונהרגה ב-25 דקות; הרנר זמני ולא נותר דבר. תוקן בהפעלה עם ממתין עם זמן קצוב. הריצות הסופיות לא סבלו מזה.
- שינויים שנעשו תוך כדי המשימה, ללא ניסוח מחדש של תוצאות: (א) הפעלה ישירה במקום דרך `cmd.exe` (סעיף 8); (ב) פקודת `hold-block-addr` חדשה ב-`tools/MgWfp/Program.cs` (תוספת בלבד, הפקודות הקיימות לא שונו); (ג) שיוך drops לפי כל מזהי המסננים באירוע. ריצות שנכשלו בגלל (א)–(ג) נשמרו בהיסטוריית ה-git של הענף.

## 10. סיכום סטטוסים (לפי שורות `launcher-tcp.txt`, לכל מערכת)

- PASS: 44. FAIL: 0. NOT TESTED: 6 (IPv6 חיצוני ×2, פטירת loopback, מחזור WFP מול IP מקומי, חסימת IPv6, מסנן PERMIT). INFO: 36 (בקרות, פרטים ובדיקות אבחון ללא ציפייה מוגדרת).
