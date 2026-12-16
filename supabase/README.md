# חיבור ל-Supabase

כשהאפליקציה מחוברת ל-Supabase, כל הנתונים נשמרים במקום אחד, וכל המכשירים רואים את אותו סידור: הסידור, ההערות, ההגדרות, קודי העובדים וסיסמת המנהל.
האפליקציה עצמה (`index.html`) מתארחת בחינם ב-GitHub Pages: https://erangedasy.github.io/coffee-shift-app/

## מה נוצר ב-Supabase
- **סכמה פרטית בשם `coffee`**: אין אליה גישה ישירה מבחוץ. Row Level Security מופעל בה, בלי אף policy.
  - `schedule`: הסידור כולו כמסמך JSON אחד, באותו פורמט של `schedule.json`, עם מספר גרסה.
  - `backups`: גיבוי אחד לכל יום.
  - `managers`: משתמשי Supabase Auth שהם מנהלים.
  - `pins`: קודי העובדים, שמורים כ-bcrypt (לא כטקסט).
  - `emp_sessions`: חיבורי עובדים, 30 יום.
  - `login_fails`: מגביל ניסיונות כניסה. 8 קודים שגויים חוסמים את אותו עובד לרבע שעה.
- **פונקציות `cs_*` בסכמה `public`**: האפליקציה ניגשת לנתונים רק דרכן, וכל אחת בודקת מי פונה אליה.
  - עובד מקבל רק שבועות שפורסמו ורק את העמדות שבחרתם. הוא לא מקבל הערות פנימיות, טלפונים או עמדות מוסתרות.

שום דבר אחר בפרויקט ה-Supabase שלכם לא משתנה.

## הקמה (פעם אחת, כ-10 דקות)

**1. יצירת הטבלאות**
Supabase ← SQL Editor ← New query ← מדביקים את כל התוכן של [`schema.sql`](schema.sql) ← Run.
אפשר להריץ אותו שוב בעתיד, למשל אחרי עדכון גרסה. הנתונים נשארים.

**2. משתמש מנהל**
1. Authentication ← Users ← Add user ← Create new user.
2. מזינים אימייל וסיסמה, ומסמנים **Auto Confirm User**.
3. ב-SQL Editor מריצים את השורה הבאה, עם האימייל שבחרתם:
   ```sql
   insert into coffee.managers (user_id) select id from auth.users where email = 'האימייל-שלכם' on conflict do nothing;
   ```

אפשר להגדיר יותר ממנהל אחד: חוזרים על שלב 2 לכל מנהל.

**3. חסימת הרשמה חופשית (מומלץ)**
Authentication ← Sign In / Providers ← מכבים את **Allow new users to sign up**.
גם בלי הצעד הזה, משתמש שנרשם לבד לא רואה כלום. עדיף בכל זאת לחסום.

**4. כתובת ומפתח**
Project Settings ← API Keys, או Data API, תלוי בגרסת הממשק:
- **Project URL**: נראה כמו `https://abcd1234.supabase.co`.
- **המפתח הציבורי**: `anon public`, או `publishable` שמתחיל ב-`sb_publishable_`.

**לא** את `service_role` ולא את ה-`secret`. אותם לא שמים באפליקציה אף פעם.

את שניהם מכניסים בראש `index.html`, בשורה הזו. בפרויקט הזה הם כבר מוכנסים:
```js
const SB_URL='', SB_KEY='';
```
המפתח הציבורי נועד להיות בתוך הדף. ההגנה על הנתונים היא בפונקציות שב-Supabase, לא בהסתרת המפתח.

**5. אירוח ב-GitHub Pages (חינם)**
1. ב-GitHub, במאגר: Settings ← Pages ← Source: **Deploy from a branch**, ענף `main`, תיקייה `/ (root)`.
2. כל `git push` מעדכן את האתר תוך דקה-שתיים.
3. את הכתובת https://erangedasy.github.io/coffee-shift-app/ שולחים לכולם. בנייד אפשר להוסיף אותה למסך הבית.

GitHub Pages מפרסם את כל הקבצים שבמאגר, לא רק את `index.html`, ולכן מי שיודע את הכתובות יכול לקרוא גם את `server.js` ואת `supabase/schema.sql`.
- זה בסדר, כי אין בהם סודות. ההגנה על הנתונים נמצאת ב-Supabase.
- `schedule.json` ותיקיית `data/` לא נמצאים במאגר, ולכן לא מתפרסמים.

**6. כניסה ראשונה והעברת הנתונים**
1. נכנסים כמנהל, עם אימייל וסיסמה. בכניסה הראשונה נוצרים נתוני דוגמה.
2. כדי להעביר את הנתונים האמיתיים: באפליקציה הישנה, הגדרות ← קובץ נתונים ← ייצוא. באתר החדש, הגדרות ← ייבוא ← החלף. אפשר לייבא גם את `schedule.json`.
3. מגדירים קוד לכל עובד: הגדרות ← עובדים ← "הגדר קוד".

## תחזוקה
- **שחזור מגיבוי:** טבלת `coffee.backups` ב-Table Editor. מעתיקים את ה-`data` של היום הרצוי, שומרים כקובץ `.json`, ומייבאים באפליקציה.
- **החלפת סיסמת מנהל:** בתוך האפליקציה, הגדרות ← חשבון מנהל. אם שכחתם אותה: Authentication ← Users ← Send password recovery, או מוחקים את המשתמש ויוצרים אותו מחדש (שלב 2).
- **הסרת מנהל:**
  ```sql
  delete from coffee.managers where user_id = (select id from auth.users where email = '...');
  ```
